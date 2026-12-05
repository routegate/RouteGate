"""Root-only isolated first-publication and failure tests."""
import concurrent.futures
import hashlib
import os
import pathlib
import tempfile
import unittest
from unittest import mock
from scripts import rg140_pin_writer as writer

TARGET = writer.PostgreSQLTarget('7766111222333444', 16384, 'routegate', 16385, 'routegate', 16386, 'routegate_runtime')
PIN = writer.RestorePin(b'a'*64, b'b'*64, hashlib.sha256(b'fixture executable').hexdigest().encode(), TARGET)
PAYLOAD = PIN.encode()


class PinWriterTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0, 'run via sudo')
        idle = mock.patch.object(writer, 'require_idle_manager_account')
        idle.start()
        self.addCleanup(idle.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.binary = self.root / 'manager'
        self.binary.write_bytes(b'fixture executable')
        self.binary.chmod(0o755)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.directory = self.root / writer.DIRECTORY

    def publish(self, fd, payload):
        writer.publish_first_pin(fd, payload, manager_binary=self.binary)

    def test_wrong_executable_refuses_before_publication(self):
        self.binary.write_bytes(b'different executable')
        with self.assertRaisesRegex(ValueError, 'differs from pinned bytes'):
            self.publish(self.fd, PAYLOAD)
        self.assertFalse(self.directory.exists())

    def test_unsafe_executable_refuses_before_publication(self):
        for mode in (0o644, 0o777):
            with self.subTest(mode=mode):
                self.binary.chmod(mode)
                with self.assertRaises(PermissionError):
                    self.publish(self.fd, PAYLOAD)
        self.binary.chmod(0o755)
        link = self.root / 'candidate-link'
        link.symlink_to(self.binary)
        with self.assertRaises(PermissionError):
            writer.publish_first_pin(self.fd, PAYLOAD, manager_binary=link)
        self.assertFalse(self.directory.exists())

    def test_publication_and_refusal_to_overwrite(self):
        self.publish(self.fd, PAYLOAD)
        pin = self.directory / 'restore.pin'
        self.assertEqual(pin.read_bytes(), PAYLOAD)
        self.assertEqual(writer.read_pending_pin(self.fd), PIN)
        self.assertEqual(pin.stat().st_mode & 0o777, 0o600)
        self.assertEqual(pin.stat().st_nlink, 1)
        self.assertEqual(pin.stat().st_uid, 0)
        self.assertEqual({p.name for p in self.directory.iterdir()}, {'restore.pin', writer.PENDING})
        self.assertTrue((self.directory / writer.PENDING).is_dir())
        with self.assertRaises(FileExistsError):
            self.publish(self.fd, PAYLOAD.replace(b'a'*64, b'd'*64))
        self.assertEqual(pin.read_bytes(), PAYLOAD)

    def test_pending_reader_refuses_interrupted_or_untrusted_layout(self):
        with self.assertRaises(FileNotFoundError):
            writer.read_pending_pin(self.fd)
        self.publish(self.fd, PAYLOAD)
        pin = self.directory / 'restore.pin'
        pending = self.directory / writer.PENDING
        pending.rmdir()
        with self.assertRaisesRegex(ValueError, 'expected only'):
            writer.read_pending_pin(self.fd)
        pending.symlink_to(self.root)
        with self.assertRaises(OSError):
            writer.read_pending_pin(self.fd)
        pending.unlink()
        pending.mkdir(0o700)
        unknown = pending / 'unknown'
        unknown.touch()
        with self.assertRaisesRegex(ValueError, 'must be empty'):
            writer.read_pending_pin(self.fd)
        unknown.unlink()
        pin.rename(self.directory / 'pending.pin')
        with self.assertRaisesRegex(ValueError, 'expected only'):
            writer.read_pending_pin(self.fd)
        (self.directory / 'pending.pin').rename(pin)
        self.directory.chmod(0o711)
        self.assertEqual(writer.read_pending_pin(self.fd), PIN)
        pending.chmod(0o711)
        with self.assertRaisesRegex(PermissionError, 'unsafe conversion directory'):
            writer.read_pending_pin(self.fd)
        pending.chmod(0o700)
        self.directory.chmod(0o755)
        with self.assertRaisesRegex(PermissionError, 'unsafe conversion directory'):
            writer.read_pending_pin(self.fd)

    def test_pending_reader_refuses_unsafe_pin_and_noncanonical_bytes(self):
        self.publish(self.fd, PAYLOAD)
        pin = self.directory / 'restore.pin'
        outside = self.root / 'other-pin'
        os.link(pin, outside)
        with self.assertRaisesRegex(PermissionError, 'unsafe published pin'):
            writer.read_pending_pin(self.fd)
        pin.unlink()
        pin.symlink_to(outside)
        with self.assertRaisesRegex(PermissionError, 'unsafe published pin'):
            writer.read_pending_pin(self.fd)
        pin.unlink()
        outside.rename(pin)
        pin.chmod(0o644)
        with self.assertRaisesRegex(PermissionError, 'unsafe published pin'):
            writer.read_pending_pin(self.fd)
        pin.chmod(0o600)
        for payload in (PAYLOAD[:-1], PAYLOAD+b'\0', PAYLOAD+b'\n', PAYLOAD*100):
            with self.subTest(size=len(payload)), self.assertRaisesRegex(ValueError, 'invalid pin bytes'):
                pin.write_bytes(payload)
                writer.read_pending_pin(self.fd)
        self.assertTrue((self.directory / writer.PENDING).is_dir())

    def test_read_after_publisher_process_exits(self):
        # Simulate process loss after syncing the final publication. Reopen
        # the directory so the reader uses only durable state.
        sync = os.fsync
        calls = 0

        def crash_after_commit(fd):
            nonlocal calls
            sync(fd)
            calls += 1
            if calls == 4:
                os._exit(73)

        pid = os.fork()
        if pid == 0:
            try:
                with mock.patch.object(writer.os, 'fsync', side_effect=crash_after_commit):
                    self.publish(self.fd, PAYLOAD)
            finally:
                os._exit(74)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 73)
        reopened = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertEqual(writer.read_pending_pin(reopened), PIN)
        finally:
            os.close(reopened)
        self.assertTrue((self.directory / writer.PENDING).is_dir())

    def test_legacy_pending_record_cannot_supply_a_database_target(self):
        legacy = PAYLOAD.split(b'PG_SYSTEM_IDENTIFIER=', 1)[0].replace(b'VERSION=2', b'VERSION=1')
        with self.assertRaisesRegex(ValueError, 'lacks PostgreSQL target identity'):
            self.publish(self.fd, legacy)
        self.assertFalse(self.directory.exists())
        self.publish(self.fd, PAYLOAD)
        (self.directory / writer.PIN).write_bytes(legacy)
        with self.assertRaisesRegex(ValueError, 'lacks PostgreSQL target identity'):
            writer.read_pending_pin(self.fd)
        self.assertTrue((self.directory / writer.PENDING).is_dir())

    def test_target_fields_refuse_noncanonical_or_ambiguous_values(self):
        for target in (
            TARGET._replace(system_identifier='0'),
            TARGET._replace(system_identifier='0922337203685477580'),
            TARGET._replace(system_identifier='9223372036854775808'),
            TARGET._replace(system_identifier='1\nPG_OLD_ROLE_OID=9'),
            TARGET._replace(database_oid=0),
            TARGET._replace(database_oid=2**32),
            TARGET._replace(database_name='a'*64),
            TARGET._replace(database_name='a\0b'),
            TARGET._replace(runtime_role_oid=TARGET.old_role_oid),
            TARGET._replace(runtime_role_name=TARGET.old_role_name),
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                PIN._replace(target=target).encode()
        for payload in (
            PAYLOAD.replace(b'PG_DATABASE_OID=16384\n', b''),
            PAYLOAD + b'PG_DATABASE_OID=1\n',
            PAYLOAD.replace(b'PG_DATABASE_NAME_HEX=726f75746567617465', b'PG_DATABASE_NAME_HEX=ff'),
            PAYLOAD.replace(b'PG_DATABASE_NAME_HEX=726f75746567617465', b'PG_DATABASE_NAME_HEX=726F75746567617465'),
        ):
            with self.assertRaises(ValueError):
                self.publish(self.fd, payload)
            self.assertFalse(self.directory.exists())

    def test_target_round_trip_preserves_long_and_quoted_names(self):
        record = PIN._replace(target=TARGET._replace(
            system_identifier='-9223372036854775808',
            database_oid=2**32 - 1,
            database_name='db\né' + 'x'*58,
            old_role_name='a'*63,
            runtime_role_name='b'*63,
        ))
        payload = record.encode()
        self.assertGreater(len(payload), 512)
        self.publish(self.fd, payload)
        self.assertEqual(writer.read_pending_pin(self.fd), record)

    def test_pending_intent_precedes_pin_publication(self):
        real_fsync = os.fsync
        seen = []
        def checkpoint(fd):
            seen.append({p.name for p in self.directory.iterdir()})
            real_fsync(fd)
        with mock.patch.object(writer.os, 'fsync', side_effect=checkpoint):
            self.publish(self.fd, PAYLOAD)
        self.assertEqual(seen, [set(), {writer.PENDING},
                               {writer.PENDING, 'pending.pin'},
                               {writer.PENDING, 'restore.pin'}])

    def test_late_scan_error_retains_durable_intent_before_pin_write(self):
        events = []
        fsync = os.fsync
        def record_sync(fd):
            fsync(fd)
            events.append('synced')
        def scan():
            events.append('scan')
            if self.directory.exists():
                raise PermissionError('late inspection failed')
        with mock.patch.object(writer.os, 'fsync', side_effect=record_sync), \
             mock.patch.object(writer, 'require_idle_manager_account', side_effect=scan):
            with self.assertRaisesRegex(PermissionError, 'late inspection failed'):
                self.publish(self.fd, PAYLOAD)
        self.assertEqual(events, ['scan', 'synced', 'synced', 'scan'])
        self.assertEqual({p.name for p in self.directory.iterdir()}, {writer.PENDING})
        with self.assertRaises(FileExistsError):
            self.publish(self.fd, PAYLOAD)

    def test_invalid_payload_does_not_create_latch(self):
        for payload in (PAYLOAD[:-1], PAYLOAD+b'\0', PAYLOAD+b'\n', b''):
            with self.subTest(payload=payload[:10]), self.assertRaises(ValueError):
                self.publish(self.fd, payload)
            self.assertFalse(self.directory.exists())

    def test_existing_partial_directory_is_not_adopted(self):
        self.directory.mkdir()
        with self.assertRaises(FileExistsError):
            self.publish(self.fd, PAYLOAD)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_symlink_is_not_followed(self):
        target = self.root / 'outside'
        target.mkdir()
        self.directory.symlink_to(target)
        with self.assertRaises(FileExistsError):
            self.publish(self.fd, PAYLOAD)
        self.assertEqual(list(target.iterdir()), [])

    def test_unsafe_parent(self):
        self.root.chmod(0o777)
        with self.assertRaises(PermissionError):
            self.publish(self.fd, PAYLOAD)
        self.assertFalse(self.directory.exists())

    def test_failure_at_each_durability_boundary_retains_latch(self):
        real_fsync = os.fsync
        for fail_at in (1, 2, 3, 4):
            with self.subTest(fail_at=fail_at), tempfile.TemporaryDirectory() as tmp:
                fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
                calls = 0
                def fail(f):
                    nonlocal calls
                    calls += 1
                    if calls == fail_at:
                        raise OSError('injected fsync failure')
                    real_fsync(f)
                try:
                    with mock.patch.object(writer.os, 'fsync', side_effect=fail):
                        with self.assertRaises(OSError):
                            self.publish(fd, PAYLOAD)
                    directory = pathlib.Path(tmp) / writer.DIRECTORY
                    self.assertTrue(directory.is_dir())
                    pin = directory / 'restore.pin'
                    if fail_at == 4:
                        self.assertEqual(pin.read_bytes(), PAYLOAD)
                    else:
                        self.assertFalse(pin.exists())
                    with self.assertRaises(FileExistsError):
                        self.publish(fd, PAYLOAD)
                finally:
                    os.close(fd)

    def test_concurrent_first_writers_have_one_winner(self):
        def publish(payload):
            try:
                self.publish(self.fd, payload)
                return payload
            except FileExistsError:
                return None
        other = PAYLOAD.replace(b'a'*64, b'd'*64)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(publish, (PAYLOAD, other)))
        winners = [r for r in results if r is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual((self.directory / 'restore.pin').read_bytes(), winners[0])

    def test_failed_rename_never_publishes(self):
        with mock.patch.object(writer.os, 'rename', side_effect=OSError('rename failure')):
            with self.assertRaises(OSError):
                self.publish(self.fd, PAYLOAD)
        self.assertTrue(self.directory.is_dir())
        self.assertFalse((self.directory / 'restore.pin').exists())
        self.assertEqual((self.directory / 'pending.pin').read_bytes(), PAYLOAD)


class ManagerAccountTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.proc = pathlib.Path(self.tmp.name)
        (self.proc / 'self').mkdir()
        (self.proc / 'self/uid_map').write_text('0 0 4294967295\n')
        self.mountinfo = self.proc / 'self/mountinfo'
        self.mountinfo.write_text('10 9 0:3 / /proc rw - proc proc rw\n')
        (self.proc / '1').mkdir()
        self.status = self.proc / '1/status'
        self.status.write_bytes(b'Uid:\t0 0 0 0\n')
        lookup = mock.patch.object(writer.pwd, 'getpwnam')
        self.account = lookup.start()
        self.addCleanup(lookup.stop)
        self.account.return_value.pw_uid = 1234

    def test_checks_all_uid_fields_and_refuses_incomplete_status(self):
        writer.require_idle_manager_account(self.proc)
        for i in range(4):
            values = ['0'] * 4
            values[i] = '1234'
            self.status.write_text('Uid:\t' + ' '.join(values) + '\n')
            with self.assertRaisesRegex(PermissionError, 'still in use'):
                writer.require_idle_manager_account(self.proc)
        self.status.write_bytes(b'Uid:\t0 0 0\n')
        with self.assertRaises(ValueError):
            writer.require_idle_manager_account(self.proc)
        self.status.unlink()
        with self.assertRaises(FileNotFoundError):
            writer.require_idle_manager_account(self.proc)

    def test_requires_service_account_and_unrestricted_proc(self):
        self.account.side_effect = KeyError('routegate')
        with self.assertRaises(KeyError):
            writer.require_idle_manager_account(self.proc)
        self.account.side_effect = None
        self.mountinfo.write_text('10 9 0:3 / /proc rw - proc proc rw,hidepid=2\n')
        with self.assertRaisesRegex(PermissionError, 'visibility'):
            writer.require_idle_manager_account(self.proc)
        (self.proc / 'self/uid_map').write_text('0 100000 65536\n')
        with self.assertRaisesRegex(PermissionError, 'mapping'):
            writer.require_idle_manager_account(self.proc)
