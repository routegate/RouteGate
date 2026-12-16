"""Explicit recovery operation for a stopped, independently fenced Manager."""

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess

from scripts import rg140_pin_writer as pin_state

_LOCK = 'run/lock/routegate-update.lock'
_MIGRATOR = '/usr/local/bin/routegate-migrate'
_ENV_LINE = re.compile(rb'(ROUTEGATE_[A-Z0-9_]+)="([^"\\\x00-\x1f\x7f]*)"')


def _require_shared_lock(root_fd, lock_fd):
    expected = os.stat(_LOCK, dir_fd=root_fd, follow_symlinks=False)
    actual = os.fstat(lock_fd)
    if (not os.path.samestat(expected, actual) or not stat.S_ISREG(actual.st_mode) or
            actual.st_uid != 0 or actual.st_nlink != 1 or actual.st_mode & 0o022):
        raise PermissionError('invalid RouteGate host lock')
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _verified_runtime_url(root_fd, pin):
    # Restrict completion to the installer's unambiguous EnvironmentFile
    # syntax. Multiline/escaped values and duplicate assignments are refused.
    with pin_state._open_protected_file(root_fd, pin_state.MANAGER_ENV) as fd:
        with open(f'/proc/self/fd/{fd}', 'rb') as stream:
            content = stream.read(64 * 1024 + 1)
    if len(content) > 64 * 1024 or hashlib.sha256(content).hexdigest().encode() != pin.environment_digest:
        raise ValueError('installed Manager environment differs from pin')
    entries = {}
    for line in content.split(b'\n'):
        if not line:
            continue
        match = _ENV_LINE.fullmatch(line)
        if match is None or match[1] in entries:
            raise ValueError('ambiguous Manager environment')
        entries[match[1]] = match[2]
    runtime_url = entries.get(b'ROUTEGATE_DATABASE_URL')
    if entries.get(b'ROUTEGATE_DATABASE_MIGRATION_MODE') != b'external' or not runtime_url:
        raise ValueError('installed Manager requires an explicit external database connection')
    try:
        return runtime_url.decode('utf-8')
    except UnicodeError:
        raise ValueError('invalid Manager database connection encoding') from None


def _verify_database(root_fd, pin, admin_url):
    runtime_url = _verified_runtime_url(root_fd, pin)
    with pin_state._open_protected_directory(root_fd, ('opt', 'routegate-manager')) as work_fd:
        with pin_state._open_protected_directory(work_fd, ('migrations',)):
            with pin_state._open_protected_file(root_fd, _MIGRATOR, executable=True) as migrator_fd:
                try:
                    subprocess.run(
                        [f'/proc/self/fd/{migrator_fd}', '--check-conversion-target'],
                        cwd=f'/proc/self/fd/{work_fd}', pass_fds=(work_fd, migrator_fd),
                        env={'ROUTEGATE_MIGRATOR_DATABASE_URL': admin_url, 'ROUTEGATE_DATABASE_URL': runtime_url},
                        input=json.dumps(pin.target._asdict(), ensure_ascii=False).encode(),
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=35, check=True,
                    )
                except (OSError, subprocess.SubprocessError):
                    raise ValueError('credential conversion database verification failed') from None


def complete_pending_conversion(root_fd, lock_fd, admin_url):
    """Verify the host and database, then durably admit normal Manager startup.

    The caller retains the shared host lock and excludes older binaries and
    concurrent administrative changes. This operation does not start services.
    """
    pin_state._require_trusted_parent(root_fd)
    _require_shared_lock(root_fd, lock_fd)
    with pin_state._open_protected_directory(root_fd, ('var', 'lib')) as parent_fd:
        directory_fd = pin_state._open_conversion_directory(parent_fd, pin_state.DIRECTORY, 0o700, 0o711)
        try:
            pin = pin_state._read_pin(directory_fd, recovery=True)
            pin_state._verify_installation(root_fd, pin)
            _verify_database(root_fd, pin, admin_url)
            # Exclude a concurrent exec of the attested Manager while the
            # final directory mode is visible but its sync is still pending.
            with pin_state._open_protected_file(root_fd, pin_state.MANAGER_BINARY, executable=True) as inode:
                writer = os.open(f'/proc/self/fd/{inode}', os.O_RDWR)
                try:
                    pin_state.require_idle_manager_account()
                    _release(directory_fd)
                finally:
                    os.close(writer)
        finally:
            os.close(directory_fd)


def _release(directory_fd):
    marker_exists = pin_state.PENDING in os.listdir(directory_fd)
    if not marker_exists and stat.S_IMODE(os.fstat(directory_fd).st_mode) == 0o711:
        os.fsync(directory_fd)
        return

    # Make the pin-only state durable while Manager still cannot traverse
    # the directory. A later recovery can repeat every check in this state.
    os.fchmod(directory_fd, 0o700)
    os.fsync(directory_fd)
    if marker_exists:
        os.rmdir(pin_state.PENDING, dir_fd=directory_fd)
    os.fsync(directory_fd)
    os.fchmod(directory_fd, 0o711)
    try:
        os.fsync(directory_fd)
    except OSError:
        os.fchmod(directory_fd, 0o700)
        os.fsync(directory_fd)
        raise
