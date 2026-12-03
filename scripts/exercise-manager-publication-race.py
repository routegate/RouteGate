"""Exercise the real publisher and Manager in the startup-latch test's chroot."""
import errno
import hashlib
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

import rg140_pin_writer as writer


def exercise(root, manager_command, enter_service=None):
    binary = root / 'manager'
    parent = root / 'var/lib'
    latch = parent / writer.DIRECTORY
    pristine = hashlib.sha256(binary.read_bytes()).digest()
    target = writer.PostgreSQLTarget('7766111222333444', 16384, 'routegate', 16385,
                                     'routegate', 16386, 'routegate_runtime')
    payload = writer.RestorePin(b'a'*64, b'b'*64, pristine.hex().encode(), target).encode()

    def publish():
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            writer.publish_first_pin(fd, payload, manager_binary=binary)
        finally:
            os.close(fd)

    # A real TCP accept is the barrier: the Manager has passed its latch check
    # and is still alive, waiting for the PostgreSQL handshake.
    for case in ('installed', 'renamed', 'replaced'):
        alternate = root / 'renamed-worker'
        command = manager_command
        if case != 'installed':
            shutil.copy2(binary, alternate)
        if case == 'renamed':
            command = [str(pathlib.Path(manager_command[0]).with_name(alternate.name))]
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(10)
            url = f'postgres://fixture@127.0.0.1:{listener.getsockname()[1]}/fixture?sslmode=disable'
            process = subprocess.Popen(command, env=dict(os.environ, ROUTEGATE_DATABASE_URL=url),
                                       preexec_fn=enter_service)
            try:
                connection, _ = listener.accept()
                with connection:
                    if case == 'replaced':
                        os.replace(alternate, binary)
                    try:
                        publish()
                    except OSError as err:
                        if case == 'installed':
                            assert err.errno == errno.ETXTBSY, err
                        else:
                            assert isinstance(err, PermissionError), err
                            assert str(err) == f'Manager service account still in use by PID {process.pid}', err
                    else:
                        raise AssertionError(f'published with live {case} Manager')
                    assert not latch.exists()
            finally:
                process.kill()
                process.wait(timeout=5)
                alternate.unlink(missing_ok=True)

    # Launch a distinct inode immediately after the real preflight returns.
    # Keep its PostgreSQL handshake open across the durable intent boundary.
    alternate = root / 'late-copy'
    shutil.copy2(binary, alternate)
    copy_command = [str(pathlib.Path(manager_command[0]).with_name(alternate.name))]
    scan = writer.require_idle_manager_account
    process = connection = None
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(10)
        url = f'postgres://fixture@127.0.0.1:{listener.getsockname()[1]}/fixture?sslmode=disable'
        def launch_after_scan():
            nonlocal process, connection
            scan()
            if process is None:
                process = subprocess.Popen(copy_command, env=dict(os.environ, ROUTEGATE_DATABASE_URL=url),
                                           preexec_fn=enter_service)
                connection, _ = listener.accept()
        try:
            with patch.object(writer, 'require_idle_manager_account', side_effect=launch_after_scan):
                try:
                    publish()
                except PermissionError as err:
                    assert process is not None and str(err).endswith(f'PID {process.pid}'), err
                else:
                    raise AssertionError('published while copy admitted after preflight remained live')
            assert {p.name for p in latch.iterdir()} == {writer.PENDING}
        finally:
            if process is not None:
                process.kill()
                process.wait(timeout=5)
            if connection is not None:
                connection.close()
    # Reset only this disposable fixture for the independent success case.
    (latch / writer.PENDING).rmdir()
    latch.rmdir()

    # Stop at the actual first mkdir, with publication admitted but no visible
    # marker. The kernel must refuse exec on that inode, before main runs.
    mkdir = os.mkdir
    observed = []
    def before_mkdir(name, *args, **kwargs):
        if name == writer.DIRECTORY:
            assert not latch.exists()
            try:
                subprocess.run(manager_command, check=True, timeout=5, preexec_fn=enter_service,
                               env=dict(os.environ, ROUTEGATE_DATABASE_URL='postgres://%'))
            except OSError as err:
                if err.errno != errno.ETXTBSY:
                    raise
            else:
                raise AssertionError('Manager executed during publication')
            observed.append(name)
        return mkdir(name, *args, **kwargs)

    def launch_after_final_scan():
        scan()
        if (latch / writer.PENDING).exists():
            result = subprocess.run(copy_command, env=dict(os.environ, ROUTEGATE_DATABASE_URL='postgres://%'),
                                    preexec_fn=enter_service, capture_output=True, timeout=5)
            assert result.returncode == 1 and b'inspect credential conversion marker' in result.stdout, result
            assert b'cannot parse' not in result.stdout
            observed.append('late-copy withheld')

    with patch.object(writer.os, 'mkdir', side_effect=before_mkdir), \
         patch.object(writer, 'require_idle_manager_account', side_effect=launch_after_final_scan):
        # ETXTBSY can briefly survive waitpid during kernel teardown. Only
        # retry this pre-publication refusal; never adopt a partial latch.
        deadline = time.monotonic() + 5
        while True:
            try:
                publish()
                break
            except OSError as err:
                if err.errno != errno.ETXTBSY or latch.exists() or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
    assert observed == [writer.DIRECTORY, 'late-copy withheld']
    assert (latch / writer.PENDING).is_dir()
    assert (latch / 'restore.pin').read_bytes() == payload
    assert hashlib.sha256(binary.read_bytes()).digest() == pristine


if __name__ == '__main__':
    root = pathlib.Path(sys.argv[1])
    fixture_uid = 62042
    def enter_service():
        os.chroot(root)
        os.chdir('/')
        os.setgroups([])
        os.setgid(fixture_uid)
        os.setuid(fixture_uid)
    # Only account resolution is substituted. The host procfs, UIDs and
    # service processes are real. No account is created on the runner.
    with patch.object(writer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=fixture_uid)):
        exercise(root, ['/manager'], enter_service)
    print('Manager/publication exclusion passed in both orders')
