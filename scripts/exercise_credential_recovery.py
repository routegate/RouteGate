"""Disposable end-to-end credential recovery invoked by the PostgreSQL tests."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from unittest.mock import patch

from scripts import rg140_credential_recovery as recovery
from scripts import rg140_pin_writer as pin


def exercise(data):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        lock_path = root / 'run/lock/routegate-update.lock'
        lock_path.parent.mkdir(parents=True)
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        parent = root / 'var/lib'
        parent.mkdir(parents=True)
        working = root / 'opt/routegate-manager'
        shutil.copytree('backend/migrations', working / 'migrations')
        migrator = root / 'usr/local/bin/routegate-migrate'
        migrator.parent.mkdir(parents=True)
        shutil.copyfile(data['migrator'], migrator)
        migrator.chmod(0o755)

        digests = []
        for name, content, mode in (
            (pin.MANAGER_ENV, ('ROUTEGATE_DATABASE_MIGRATION_MODE="external"\n'
                               f'ROUTEGATE_DATABASE_URL="{data["runtime_url"]}"\n').encode(), 0o600),
            (pin.MANAGER_UNIT, Path('deploy/systemd/routegate-manager.service').read_bytes(), 0o644),
            (pin.MANAGER_BINARY, b'disposable executable fixture', 0o755),
        ):
            path = root / name.lstrip('/')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(mode)
            digests.append(hashlib.sha256(content).hexdigest().encode())
        original = pin.RestorePin(*digests, pin.PostgreSQLTarget(**data['target'])).encode()
        state = parent / pin.DIRECTORY

        def complete(admin_url):
            recovery.complete_pending_conversion(root_fd, lock_fd, admin_url)

        def refuse_database():
            try:
                complete(data['wrong_admin_url'])
            except ValueError as err:
                assert str(err) == 'credential conversion database verification failed'
            else:
                raise AssertionError('another PostgreSQL cluster released Manager')

        try:
            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                pin.publish_first_pin(fd, original, manager_binary=root / pin.MANAGER_BINARY.lstrip('/'))
            finally:
                os.close(fd)
            other_lock = os.open(lock_path, os.O_RDWR)
            try:
                fcntl.flock(other_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    complete(data['admin_url'])
                except BlockingIOError:
                    pass
                else:
                    raise AssertionError('recovery bypassed a held host lock')
            finally:
                os.close(other_lock)

            refuse_database()
            assert (state / pin.PENDING).is_dir()
            assert stat.S_IMODE(state.stat().st_mode) == 0o700

            sync = os.fsync
            calls = 0

            def interrupt_after_marker_removal(fd):
                nonlocal calls
                sync(fd)
                calls += 1
                if calls == 2:
                    os._exit(83)

            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(recovery.os, 'fsync', side_effect=interrupt_after_marker_removal):
                        complete(data['admin_url'])
                finally:
                    os._exit(84)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 83
            assert stat.S_IMODE(state.stat().st_mode) == 0o700
            assert set(p.name for p in state.iterdir()) == {pin.PIN}

            refuse_database()
            assert stat.S_IMODE(state.stat().st_mode) == 0o700

            def fail_final_mode_sync(fd):
                if stat.S_IMODE(os.fstat(fd).st_mode) == 0o711:
                    raise OSError('injected final directory sync failure')
                sync(fd)

            with patch.object(recovery.os, 'fsync', side_effect=fail_final_mode_sync):
                try:
                    complete(data['admin_url'])
                except OSError as err:
                    assert str(err) == 'injected final directory sync failure'
                else:
                    raise AssertionError('failed fsync was treated as successful completion')
            assert stat.S_IMODE(state.stat().st_mode) == 0o700

            complete(data['admin_url'])
            complete(data['admin_url'])
            assert stat.S_IMODE(state.stat().st_mode) == 0o711
            assert (state / pin.PIN).read_bytes() == original
            assert stat.S_IMODE((state / pin.PIN).stat().st_mode) == 0o600
            assert not (state / pin.PENDING).exists()
        finally:
            os.close(lock_fd)
            os.close(root_fd)


if __name__ == '__main__':
    # Only PID inspection and the already separately exercised live systemd
    # snapshot are substituted. The installed helper, lock and PG are real.
    properties = dict(pin._UNIT_PROPERTIES)
    properties['ExecStart'] = ('{ path=/usr/local/bin/routegate-manager ; '
                               'argv[]=/usr/local/bin/routegate-manager ; pid=0 }')
    with patch.object(pin, 'require_idle_manager_account'), \
            patch.object(pin, '_read_systemd_properties', return_value=properties):
        exercise(json.load(sys.stdin))
    print('credential recovery preserved the host fence on refusal and resumed after process loss')
