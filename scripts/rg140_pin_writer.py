"""Credential conversion state and recovery primitives.

Caller must validate credentials, effective service configuration and binary,
stop services, and hold the host transaction lock before using this primitive.
The parent descriptor must identify the trusted /var/lib directory. Tests use
an isolated directory. No path discovery, credential access or role repair.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
from typing import NamedTuple

DIRECTORY = 'routegate-credential-mode'
PENDING = 'conversion.pending'
PIN = 'restore.pin'
MANAGER_UNIT = '/etc/systemd/system/routegate-manager.service'
MANAGER_ENV = '/etc/routegate/manager.env'
MANAGER_BINARY = '/usr/local/bin/routegate-manager'
_MAX_PIN_BYTES = 1024
_FORMAT = re.compile(
    rb'FORMAT_VERSION=2\nMODE=external\n'
    rb'ENV_SHA256=([a-f0-9]{64})\n'
    rb'UNIT_SHA256=([a-f0-9]{64})\n'
    rb'BINARY_SHA256=([a-f0-9]{64})\n'
    rb'PG_SYSTEM_IDENTIFIER=(-?[1-9][0-9]{0,18})\n'
    rb'PG_DATABASE_OID=([1-9][0-9]{0,9})\n'
    rb'PG_DATABASE_NAME_HEX=((?:[a-f0-9]{2}){1,63})\n'
    rb'PG_OLD_ROLE_OID=([1-9][0-9]{0,9})\n'
    rb'PG_OLD_ROLE_NAME_HEX=((?:[a-f0-9]{2}){1,63})\n'
    rb'PG_RUNTIME_ROLE_OID=([1-9][0-9]{0,9})\n'
    rb'PG_RUNTIME_ROLE_NAME_HEX=((?:[a-f0-9]{2}){1,63})\n'
)


class PostgreSQLTarget(NamedTuple):
    system_identifier: str
    database_oid: int
    database_name: str
    old_role_oid: int
    old_role_name: str
    runtime_role_oid: int
    runtime_role_name: str


class RestorePin(NamedTuple):
    environment_digest: bytes
    unit_digest: bytes
    binary_digest: bytes
    target: PostgreSQLTarget

    def encode(self):
        target = self.target
        data = (
            b'FORMAT_VERSION=2\nMODE=external\n' +
            b'ENV_SHA256=' + self.environment_digest + b'\n' +
            b'UNIT_SHA256=' + self.unit_digest + b'\n' +
            b'BINARY_SHA256=' + self.binary_digest + b'\n' +
            (f'PG_SYSTEM_IDENTIFIER={target.system_identifier}\n'
             f'PG_DATABASE_OID={target.database_oid}\n'
             f'PG_DATABASE_NAME_HEX={target.database_name.encode().hex()}\n'
             f'PG_OLD_ROLE_OID={target.old_role_oid}\n'
             f'PG_OLD_ROLE_NAME_HEX={target.old_role_name.encode().hex()}\n'
             f'PG_RUNTIME_ROLE_OID={target.runtime_role_oid}\n'
             f'PG_RUNTIME_ROLE_NAME_HEX={target.runtime_role_name.encode().hex()}\n').encode()
        )
        _parse_restore_pin(data)
        return data


def _parse_restore_pin(payload):
    if isinstance(payload, bytes) and payload.startswith(b'FORMAT_VERSION=1\n'):
        raise ValueError('legacy pin lacks PostgreSQL target identity')
    match = _FORMAT.fullmatch(payload) if isinstance(payload, bytes) else None
    if match is None:
        raise ValueError('invalid pin bytes')

    env, unit, binary, identifier, database_oid, database, old_oid, old, runtime_oid, runtime = match.groups()
    # PostgreSQL reports the control-file identifier as signed bigint. OIDs
    # are unsigned 32-bit values. Hex preserves exact UTF-8 identifier bytes
    # on a single line, including names that require quoting in PostgreSQL.
    oids = tuple(map(int, (database_oid, old_oid, runtime_oid)))
    if not -(2**63) <= int(identifier) < 2**63 or max(oids) >= 2**32:
        raise ValueError('PostgreSQL target identifiers are out of range')
    try:
        names = tuple(bytes.fromhex(value.decode()).decode('utf-8') for value in (database, old, runtime))
    except UnicodeError:
        raise ValueError('invalid PostgreSQL target names') from None
    if any('\0' in name for name in names) or oids[1] == oids[2] or names[1] == names[2]:
        raise ValueError('invalid PostgreSQL target role or name')
    target = PostgreSQLTarget(identifier.decode(), oids[0], names[0], oids[1], names[1], oids[2], names[2])
    return RestorePin(env, unit, binary, target)


def require_idle_manager_account(proc=Path('/proc')):
    """Conservative host preflight. A snapshot cannot exclude a later launch."""
    uid = pwd.getpwnam('routegate').pw_uid
    if uid == 0:
        raise PermissionError('Manager service account must be unprivileged')
    if (proc / 'self/uid_map').read_bytes().split() != [b'0', b'0', b'4294967295']:
        raise PermissionError('host UID mapping required for Manager process inspection')
    mounts = []
    for line in (proc / 'self/mountinfo').read_bytes().splitlines():
        mount, filesystem = line.split(b' - ', 1)
        fields = mount.split()
        if fields[4] == b'/proc':
            mounts.append((fields, filesystem.split()))
    if len(mounts) != 1:
        raise PermissionError('expected one host proc mount')
    fields, filesystem = mounts[0]
    options = fields[5].split(b',') + filesystem[2].split(b',')
    if (fields[3] != b'/' or filesystem[0] != b'proc' or
            any(opt.startswith(b'hidepid=') and opt not in (b'hidepid=0', b'hidepid=off')
                for opt in options)):
        raise PermissionError('unrestricted proc visibility required')

    saw_init = False
    for entry in proc.iterdir():
        if not entry.name.isascii() or not entry.name.isdecimal():
            continue
        try:
            status = (entry / 'status').read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            # Processes can exit after enumeration. A still-present PID with
            # missing metadata is not evidence that the account is idle.
            try:
                entry.stat()
            except FileNotFoundError:
                continue
            raise
        rows = [line.split()[1:] for line in status.splitlines() if line.startswith(b'Uid:')]
        if len(rows) != 1 or len(rows[0]) != 4 or not all(v.isdigit() for v in rows[0]):
            raise ValueError('incomplete process UID information')
        if entry.name == '1':
            saw_init = True
        if uid in map(int, rows[0]):
            raise PermissionError(f'Manager service account still in use by PID {entry.name}')
    if not saw_init:
        raise PermissionError('cannot inspect PID 1 in host process view')


def _require_trusted_parent(parent_fd):
    if os.geteuid() != 0:
        raise PermissionError('root required')
    parent = os.fstat(parent_fd)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise PermissionError('unsafe parent descriptor')


def _open_conversion_directory(parent_fd, name, *allowed_modes):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    info = os.fstat(fd)
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) not in allowed_modes:
        os.close(fd)
        raise PermissionError(f'unsafe conversion directory: {name}')
    return fd


def read_pending_pin(parent_fd):
    """Read the exact first-publication state under the caller's host lock.

    The caller still has to compare the pin with the installed files,
    effective service configuration and live PostgreSQL identities. This
    function leaves the latch intact.
    """
    _require_trusted_parent(parent_fd)
    directory_fd = _open_conversion_directory(parent_fd, DIRECTORY, 0o700, 0o711)
    try:
        return _read_pin(directory_fd)
    finally:
        os.close(directory_fd)


def _read_pin(directory_fd, *, recovery=False):
    entries = set(os.listdir(directory_fd))
    if entries == {PIN, PENDING}:
        marker_fd = _open_conversion_directory(directory_fd, PENDING, 0o700)
        try:
            if os.listdir(marker_fd):
                raise ValueError('pending marker directory must be empty')
        finally:
            os.close(marker_fd)
    elif not (recovery and entries == {PIN}):
        raise ValueError('expected only pending marker and published pin')

    inode = os.open(PIN, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory_fd)
    try:
        info = os.fstat(inode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PermissionError('unsafe published pin')
        with open(f'/proc/self/fd/{inode}', 'rb') as stream:
            return _parse_restore_pin(stream.read(_MAX_PIN_BYTES + 1))
    finally:
        os.close(inode)


@contextmanager
def _open_protected_directory(root_fd, components):
    with ExitStack() as directories:
        fd = root_fd
        _require_trusted_parent(fd)
        for name in components:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            directories.callback(os.close, fd)
            _require_trusted_parent(fd)
        yield fd


def _sha256(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        digest.update(chunk)
    return digest.hexdigest().encode()


@contextmanager
def _open_protected_file(root_fd, path, *, executable=False):
    *directories, name = path.lstrip('/').split('/')
    with _open_protected_directory(root_fd, directories) as parent_fd:
        inode = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            info = os.fstat(inode)
            mode = stat.S_IMODE(info.st_mode)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    mode & 0o7022 or info.st_nlink != 1 or
                    (path == MANAGER_ENV and mode != 0o600) or
                    (executable and not mode & 0o111)):
                raise PermissionError(f'unsafe installed Manager file: {path}')
            yield inode
        finally:
            os.close(inode)


def _protected_file_digest(root_fd, path):
    with _open_protected_file(root_fd, path, executable=path == MANAGER_BINARY) as inode:
        with open(f'/proc/self/fd/{inode}', 'rb') as stream:
            return _sha256(stream)


_UNIT_PROPERTIES = {
    'ActiveState': 'inactive',
    'SubState': 'dead',
    'LoadState': 'loaded',
    'NeedDaemonReload': 'no',
    'FragmentPath': MANAGER_UNIT,
    'DropInPaths': '',
    'User': 'routegate',
    'Group': 'routegate',
    'WorkingDirectory': '/opt/routegate-manager',
    'EnvironmentFiles': MANAGER_ENV + ' (ignore_errors=no)',
    'UnsetEnvironment': '',
}


def _read_systemd_properties(unit):
    # Never inherit alternate bus addresses, locale or SYSTEMD_* overrides.
    try:
        result = subprocess.run(
            ['/usr/bin/systemctl', '--system', '--no-pager', '--all',
             '--property=' + ','.join((*_UNIT_PROPERTIES, 'ExecStart')), 'show', unit],
            check=True, capture_output=True, timeout=10, env={'LC_ALL': 'C'},
        )
        properties = {}
        for line in result.stdout.decode('utf-8').splitlines():
            key, separator, value = line.partition('=')
            if not separator or key in properties:
                raise ValueError('invalid systemd property response')
            properties[key] = value
        return properties
    except (OSError, subprocess.SubprocessError, UnicodeError):
        # systemctl can report service configuration. Do not log raw output.
        raise ValueError('could not inspect loaded Manager unit') from None


def _require_loaded_manager_unit(properties):
    for key, expected in _UNIT_PROPERTIES.items():
        if properties.get(key) != expected:
            raise ValueError(f'loaded Manager unit refused: {key}')
    prefix = '{ path=' + MANAGER_BINARY + ' ; argv[]=' + MANAGER_BINARY + ' ; '
    command = properties.get('ExecStart', '')
    # The rest of this record is systemd's process metadata. Braces mark
    # records, so any additional command or unrecognized shape is refused.
    if not command.startswith(prefix) or not re.fullmatch('[^{}]* }', command[len(prefix):]):
        raise ValueError('loaded Manager unit refused: ExecStart')


def verify_pending_installation(root_fd):
    """Match the pending pin to the stopped Manager on the locked host.

    Caller supplies the trusted root descriptor and must hold the shared host
    update lock throughout this observation and any follow-up changes. This
    check returns the stored target to verify against PostgreSQL. It does
    not establish PostgreSQL or service readiness.
    """
    with _open_protected_directory(root_fd, ('var', 'lib')) as parent_fd:
        pin = read_pending_pin(parent_fd)
    _verify_installation(root_fd, pin)
    return pin.target


def _verify_installation(root_fd, pin):
    for path, expected in ((MANAGER_ENV, pin.environment_digest),
                           (MANAGER_UNIT, pin.unit_digest),
                           (MANAGER_BINARY, pin.binary_digest)):
        if _protected_file_digest(root_fd, path) != expected:
            raise ValueError(f'installed Manager file differs from pin: {path}')
    _require_loaded_manager_unit(_read_systemd_properties('routegate-manager.service'))


def publish_first_pin(parent_fd, payload, *, manager_binary=MANAGER_BINARY):
    """Publish once; never adopt, overwrite, rotate or remove an existing latch.

    Publication never completes the conversion: conversion.pending is retained
    even on success, preventing automatic rollback until explicit recovery.
    Any exception after mkdir retains the directory. A final fsync error has an
    uncertain durability outcome even when a complete pin is visible. Callers
    must not start services after any error or blindly retry by deleting state.
    The caller must keep the approved installed binary and its ancestors stable.
    """
    _require_trusted_parent(parent_fd)
    pin = _parse_restore_pin(payload)
    # Pin the inode without opening a device or following a final symlink.
    # Linux excludes exec and a write-open on the same native executable.
    # O_RDWR (without O_TRUNC) provides that exclusion. The Python stream
    # permits only reads. Hold it until all publication/fsync work unwinds.
    inode = os.open(manager_binary, os.O_PATH | os.O_NOFOLLOW)
    try:
        info = os.fstat(inode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                info.st_mode & 0o022 or not info.st_mode & 0o111):
            raise PermissionError('unsafe Manager executable')
        fd = os.open(f'/proc/self/fd/{inode}', os.O_RDWR)
        with os.fdopen(fd, 'rb') as executable:
            if not os.path.samestat(info, os.fstat(fd)):
                raise PermissionError('Manager executable identity changed')
            if pin.binary_digest != _sha256(executable):
                raise ValueError('Manager executable differs from pinned bytes')
            require_idle_manager_account()
            _publish_locked(parent_fd, payload)
    finally:
        os.close(inode)


def _publish_locked(parent_fd, payload):
    # Exclusive mkdir arbitrates first publication. Never remove this latch,
    # including after a write/fsync failure or a competing writer's refusal.
    os.mkdir(DIRECTORY, 0o700, dir_fd=parent_fd)
    os.fsync(parent_fd)
    directory_fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                           dir_fd=parent_fd)
    try:
        # Persist intent before any complete pin can become visible. Never clear
        # it here: successful file publication is not a completed conversion.
        os.mkdir(PENDING, 0o700, dir_fd=directory_fd)
        os.fsync(directory_fd)
        # Recheck after intent is durable. A latch-aware copy admitted before
        # mkdir is now visible to this scan if still live; later starts see
        # the latch. Refusal or inspection failure must retain pending state.
        require_idle_manager_account()
        fd = os.open('pending.pin', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory_fd)
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename('pending.pin', PIN, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
