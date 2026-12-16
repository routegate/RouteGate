"""Check the pending pin against disposable files and a stopped systemd unit."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts import rg140_pin_writer as writer
from scripts.test_pin_writer import TARGET


class PendingInstallationTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0, 'run via sudo')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        parent = self.root / 'var/lib'
        parent.mkdir(parents=True)
        self.pending = parent / writer.DIRECTORY / writer.PENDING
        self.files = {}
        digests = []
        for key, path, mode, value in (
            ('ENV', writer.MANAGER_ENV, 0o600, b'ROUTEGATE_DATABASE_MIGRATION_MODE="external"\n'),
            ('UNIT', writer.MANAGER_UNIT, 0o644, b'fixture unit'),
            ('BINARY', writer.MANAGER_BINARY, 0o755, b'fixture executable'),
        ):
            target = self.root / path.lstrip('/')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(value)
            target.chmod(mode)
            self.files[key] = target
            digests.append(hashlib.sha256(value).hexdigest().encode())
        pin = writer.RestorePin(*digests, TARGET).encode()
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with mock.patch.object(writer, 'require_idle_manager_account'):
                writer.publish_first_pin(parent_fd, pin, manager_binary=self.files['BINARY'])
        finally:
            os.close(parent_fd)
        self.properties = {
            **writer._UNIT_PROPERTIES,
            'ExecStart': '{ path=/usr/local/bin/routegate-manager ; argv[]=/usr/local/bin/routegate-manager ; pid=0 }',
        }
        inspector = mock.patch.object(writer, '_read_systemd_properties', return_value=self.properties)
        self.inspect = inspector.start()
        self.addCleanup(inspector.stop)

    def test_matching_installation_preserves_pending_state(self):
        self.assertEqual(writer.verify_pending_installation(self.fd), TARGET)
        self.inspect.assert_called_once_with('routegate-manager.service')
        self.pending.parent.chmod(0o711)
        self.assertEqual(writer.verify_pending_installation(self.fd), TARGET)
        self.assertTrue(self.pending.is_dir())

    def test_each_changed_file_blocks_before_systemd(self):
        for key, path in self.files.items():
            with self.subTest(key=key):
                original = path.read_bytes()
                path.write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'differs from pin'):
                    writer.verify_pending_installation(self.fd)
                path.write_bytes(original)
        self.inspect.assert_not_called()
        self.assertTrue(self.pending.is_dir())

    def test_unsafe_environment_links_and_directory(self):
        env = self.files['ENV']
        env.chmod(0o640)
        with self.assertRaisesRegex(PermissionError, 'unsafe installed Manager file'):
            writer.verify_pending_installation(self.fd)
        env.chmod(0o600)
        twin = env.with_name('twin')
        os.link(env, twin)
        with self.assertRaisesRegex(PermissionError, 'unsafe installed Manager file'):
            writer.verify_pending_installation(self.fd)
        env.unlink()
        env.symlink_to(twin.name)
        with self.assertRaisesRegex(PermissionError, 'unsafe installed Manager file'):
            writer.verify_pending_installation(self.fd)
        env.unlink()
        twin.rename(env)
        directory = env.parent
        relocated = directory.with_name('relocated')
        directory.rename(relocated)
        directory.symlink_to(relocated.name)
        with self.assertRaises(OSError):
            writer.verify_pending_installation(self.fd)
        directory.unlink()
        relocated.rename(directory)
        directory.chmod(0o775)
        with self.assertRaisesRegex(PermissionError, 'unsafe parent descriptor'):
            writer.verify_pending_installation(self.fd)
        self.inspect.assert_not_called()

    def test_unloaded_or_different_effective_unit_refuses(self):
        good = dict(self.properties)
        for key, value in (
            ('ActiveState', 'active'),
            ('SubState', 'failed'),
            ('LoadState', 'not-found'),
            ('NeedDaemonReload', 'yes'),
            ('FragmentPath', '/run/systemd/system/another.service'),
            ('DropInPaths', '/run/systemd/system/service.d/test.conf'),
            ('EnvironmentFiles', writer.MANAGER_ENV + ' (ignore_errors=yes)'),
            ('WorkingDirectory', '/tmp'),
            ('User', 'root'),
            ('Group', 'root'),
            ('ExecStart', good['ExecStart'] + ' ' + good['ExecStart']),
            ('ExecStart', good['ExecStart'].replace(' ; pid=', ' --extra ; pid=')),
            ('ExecStart', good['ExecStart'].replace(' ; argv[]=', ' --extra ; argv[]=')),
        ):
            with self.subTest(key=key, value=value):
                self.properties[key] = value
                with self.assertRaisesRegex(ValueError, f'unit refused: {key}'):
                    writer.verify_pending_installation(self.fd)
                self.properties[key] = good[key]
        self.properties.pop('DropInPaths')
        with self.assertRaisesRegex(ValueError, 'unit refused: DropInPaths'):
            writer.verify_pending_installation(self.fd)
        self.assertTrue(self.pending.is_dir())


@unittest.skipUnless(os.environ.get('ROUTEGATE_TEST_PIN_SYSTEMD') == '1', 'requires a disposable systemd host')
class LoadedUnitTests(unittest.TestCase):
    def test_canonical_unit_properties_and_real_dropin(self):
        source = Path(__file__).resolve().parents[1] / 'deploy/systemd/routegate-manager.service'
        with tempfile.NamedTemporaryFile(prefix='routegate-pin-fixture-', suffix='.service',
                                         dir='/run/systemd/system') as unit:
            unit_path = Path(unit.name)
            unit_path.write_bytes(source.read_bytes())
            unit_path.chmod(0o644)
            dropins = unit_path.with_name(unit_path.name + '.d')
            try:
                self.reload()
                state = writer._read_systemd_properties(unit_path.name)
                # The disposable fragment is the sole intentional difference
                # from the production unit. It is loaded but never started.
                with mock.patch.dict(writer._UNIT_PROPERTIES, FragmentPath=unit.name):
                    writer._require_loaded_manager_unit(state)
                    dropins.mkdir()
                    (dropins / 'override.conf').write_text('[Service]\nUser=root\n')
                    self.reload()
                    state = writer._read_systemd_properties(unit_path.name)
                    with self.assertRaisesRegex(ValueError, 'unit refused: DropInPaths'):
                        writer._require_loaded_manager_unit(state)
            finally:
                if dropins.is_dir():
                    (dropins / 'override.conf').unlink(missing_ok=True)
                    dropins.rmdir()
                unit.close()
                self.reload()

    def reload(self):
        subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True, timeout=15)
