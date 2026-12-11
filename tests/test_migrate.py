"""Use isolated filesystem fixtures and mocked router commands. Never run opkg."""
import fcntl
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / 'tools/migrate-r7.py'


class Migration(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('migrate', SOURCE)
        self.m = m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = m.ROOT = Path(folder.name)
        self.etc = self.root / 'etc'
        self.stage = self.etc / 'iproxy-migrate-r7'
        self.old, self.new = self.etc / 'config/istar', self.etc / 'config/iproxy'
        self.cache = self.etc / 'istar/cache'
        self.run = self.root / 'var/run/istar'
        for p in (self.run, self.cache, self.old.parent):
            p.mkdir(parents=True)
        self.old.write_bytes(b"config main 'main'\n option enabled '0'\n option schema '4'\n option custom 'istar text'\n")
        self.encoded = self.old.read_bytes()
        self.node = 'a'*64 + '.json'
        (self.cache / self.node).write_text('{"node_schema":5,"nodes":[]}')
        (self.cache / 'summary').write_text('[]')
        (self.run / 'core.log').write_text('test')
        self.pkg = self.root / m.IPK
        self.pkg.write_bytes(b'test')
        m.SHA256 = hashlib.sha256(b'test').hexdigest()
        self.state = {m.OLD: '1.6.0-r7'}
        self.status = 'installed'
        self.fail = self.active = self.guard = self.enabled = self.conflict = self.dirty = False
        self.calls = []
        m.query = self.query
        m.change = self.change
        no_sync = patch.object(m.os, 'sync')
        no_sync.start()
        self.addCleanup(no_sync.stop)
        blocked = patch.object(m.subprocess, 'run', side_effect=AssertionError('unexpected process'))
        blocked.start()
        self.addCleanup(blocked.stop)

    def query(self, *args):
        m = self.m
        if args == ('opkg', 'list-installed'):
            return '\n'.join([f'{k} - {v} - description' for k, v in self.state.items()] + ['unrelated - 1'])
        if args[:2] == ('opkg', 'status'):
            return 'Status: install user ' + self.status
        if args[:3] == ('uci', '-q', 'changes'):
            return 'dirty' if self.dirty else ''
        if args[:3] == ('uci', '-q', 'get'):
            return '4' if args[3].endswith('.schema') else str(int(self.enabled))
        if args[:3] == ('ubus', 'call', 'service'):
            return json.dumps({'istar': {'instances': {'main': {}} if self.active else {}}})
        if args == ('nft', '-j', 'list', 'tables'):
            return json.dumps({'nftables': [{'table': {'family': 'inet', 'name': self.guard or 'fw4'}}]})
        if args[:4] == ('ip', '-j', '-4', '-N'):
            return json.dumps([{'table': 17531 if self.conflict else 354, 'fwmark': '0x162'}])
        raise AssertionError(args)

    def change(self, *args):
        m = self.m
        self.calls.append(args)
        if args == ('remove', m.OLD):
            del self.state[m.OLD]
            shutil.rmtree(self.cache)
        elif args == ('install', str(self.pkg)):
            if self.fail:
                raise m.Stop('mock install failure')
            self.state[m.NEW] = m.VERSION
            default = self.root / 'usr/share/iproxy/default-config'
            default.parent.mkdir(parents=True)
            default.write_bytes(b'default')
            self.new.write_bytes(default.read_bytes())
        else:
            raise AssertionError(args)

    def test_success(self):
        self.m.migrate(self.pkg)
        self.assertEqual(self.new.read_bytes(), self.encoded)
        self.assertEqual(self.new.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.etc / 'iproxy/cache' / self.node).read_text(), '{"node_schema":5,"nodes":[]}')
        self.assertFalse(any(p.exists() for p in (self.stage, self.old, self.run)))
        self.assertEqual(self.state, {self.m.NEW: self.m.VERSION})

    def test_resume(self):
        self.fail = True
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        self.assertEqual((self.stage / 'config').read_bytes(), self.encoded)
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o700)
        self.fail = False
        self.test_success()
        self.assertEqual([c[0] for c in self.calls], ['remove', 'install', 'install'])

    def test_tampered_stage(self):
        self.fail = True
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        (self.stage / 'config').write_bytes(b'changed')
        self.fail = False
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        self.assertFalse(self.new.exists())

    def test_busy_or_guarded(self):
        for name, value in [('active', True), ('enabled', True), ('dirty', True), ('conflict', True),
                            ('guard', 'istar'), ('guard', 'istar_monitor'), ('guard', 'iproxy')]:
            with self.subTest(name=name, value=value):
                setattr(self, name, value)
                with self.assertRaises(self.m.Stop):
                    self.m.migrate(self.pkg)
                setattr(self, name, False)
        for job in ('supervisor', 'sync', 'standalone', 'cache'):
            with (self.run / (job + '.lock')).open('w') as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                with self.assertRaises(self.m.Stop):
                    self.m.migrate(self.pkg)
        self.assertFalse(self.calls)

    def test_unsafe_inputs(self):
        self.new.write_bytes(b'unrelated')
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        self.assertEqual(self.new.read_bytes(), b'unrelated')
        self.new.unlink()
        unknown = self.cache / 'other.json'
        unknown.write_bytes(b'private')
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        unknown.unlink()
        link = self.cache / self.node
        link.unlink()
        link.symlink_to(self.old)
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        link.unlink()
        self.pkg.write_bytes(b'wrong')
        with self.assertRaises(self.m.Stop):
            self.m.migrate(self.pkg)
        self.assertFalse(self.calls)

    def test_empty_legacy_directories(self):
        regions=self.root/'usr/share/istar/regions'
        regions.mkdir(parents=True)
        self.test_success()
        self.assertFalse(regions.parent.exists())

    def test_wrong_package(self):
        for state in ({}, {self.m.OLD: '1.0.0-r1'}, {self.m.NEW: self.m.VERSION},
                      {self.m.OLD: '1.6.0-r7', self.m.NEW: self.m.VERSION}):
            self.state = state
            with self.assertRaises(self.m.Stop):
                self.m.migrate(self.pkg)
        self.assertFalse(self.calls)

    def test_partial_status(self):
        for self.status in ('config-files', 'not-installed', 'unpacked'):
            with self.assertRaises(self.m.Stop):
                self.m.migrate(self.pkg)
        self.assertFalse(self.calls)

    def test_opkg_can_report_success_but_leave_old_files(self):
        leftover = self.root / 'usr/share/luci/menu.d/luci-app-istar.json'
        leftover.parent.mkdir(parents=True)
        leftover.write_text('original')
        for attempt in range(2):
            with self.assertRaises(self.m.Stop):
                self.m.migrate(self.pkg)
            self.assertEqual(leftover.read_text(), 'original')
            self.assertEqual((self.stage / 'config').read_bytes(), self.encoded)
            self.assertEqual(self.calls, [('remove', self.m.OLD)])
        leftover.unlink()
        self.test_success()


if __name__ == '__main__':
    unittest.main()
