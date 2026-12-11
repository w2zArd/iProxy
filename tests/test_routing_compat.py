"""Run only mocked commands. The real lifecycle is tested in a networkless VM."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "root/usr/libexec/iproxy"))
import firewall as fw
import protection
import service

RULE = dict(priority=17531, fwmark=fw.MARK, table=fw.POLICY, src='all', protocol='193')
ROUTE = dict(type='2', dst='default', dev='lo', table=fw.POLICY,
             protocol='193', scope='254', flags=[])
FOREIGN = dict(priority=32765, fwmark='0x162', table='354', src='all')
EXTERNAL = dict(type='2', dst='default', dev='lo', table='354', protocol='3', flags=[])


class Routing(unittest.TestCase):
    def test_numeric_all_table_no_fib(self):
        def ip(*args):
            self.assertEqual(args[:4], ('ip', '-j', '-4', '-N'))
            if args[4:] == ('rule', 'show'):
                return json.dumps([FOREIGN])
            self.assertEqual(args[4:], ('route', 'show', 'table', 'all'))
            return json.dumps([EXTERNAL, dict(dst='default', dev='eth0', protocol='4')])
        with patch.object(fw, '_run', side_effect=ip):
            for _ in range(2):
                self.assertEqual(fw._routing(), (False, False, False))
                fw._route_cleanup()

    def test_numeric_ownership_and_deletion(self):
        rules, routes = [FOREIGN, RULE], [EXTERNAL, ROUTE]
        def ip(*args):
            if 'show' in args:
                return json.dumps(rules if 'rule' in args else routes)
            if 'rule' in args:
                self.assertEqual(args, ('ip', '-4', 'rule', 'del', *fw.RULE))
                rules.remove(RULE)
                # Another caller removed the rule concurrently.
                raise RuntimeError('ip No such file or directory')
            self.assertEqual(args, ('ip', '-4', 'route', 'del', *fw.ROUTE))
            routes.remove(ROUTE)
        with patch.object(fw, '_run', side_effect=ip):
            self.assertEqual(fw._routing(), (True, True, False))
            fw._route_cleanup()
            fw._route_cleanup()
            self.assertEqual((rules, routes), ([FOREIGN], [EXTERNAL]))

    def test_ambiguous_or_partial_reads_do_not_drop_guard(self):
        for status, data, err in [(2,'[]','Dump terminated'), (0,'[]','Dump was interrupted'),
                                  (0,'[{}',''), (0,'{}',''), (0,'[null]','')]:
            def response(args, **kwargs):
                self.assertEqual(args[0], 'ip')
                if args[-1] == 'all':
                    return subprocess.CompletedProcess(args, status, data, err)
                return subprocess.CompletedProcess(args, 0, '[]', '')
            with self.subTest(data=data, err=err), patch.object(fw, '_state', return_value={'guard':1}), \
                 patch.object(fw.subprocess, 'run', side_effect=response):
                with self.assertRaises(fw.RouteError):
                    fw.apply({}, 'off')

    def test_foreign_selectors_or_ambiguous_match(self):
        for rules, routes in [([dict(RULE, iif='br-lan')], []),
                              ([dict(RULE, fwmask='0x1234')], []),
                              ([dict(RULE, fwmark='0x49505258/0xff00')], []),
                              ([], [dict(ROUTE, metric=1)]),
                              ([], [dict(ROUTE, protocol=4)])]:
            with patch.object(fw, '_run', side_effect=[json.dumps(rules), json.dumps(routes)]):
                self.assertEqual(fw._routing(), (False, False, True))
        with patch.object(fw, '_run', side_effect=[json.dumps([RULE, RULE]), json.dumps([ROUTE])]):
            with self.assertRaises(fw.RouteError):
                fw._route_cleanup()

    def test_unchanged_own_rule_after_delete_surfaces_failure(self):
        with patch.object(fw,'_routing',return_value=(True,False,False)), \
             patch.object(fw,'_run',side_effect=RuntimeError('Permission denied')):
            with self.assertRaises(fw.RouteError):
                fw._route_cleanup()


class Protection(unittest.TestCase):
    def test_busy_supervisor_blocks_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)
            with patch.object(service,'RUN',base), patch.object(service,'LOCK',base/'lock'), \
                 patch.object(protection.os,'umask'), \
                 patch.object(protection.fcntl,'flock',side_effect=BlockingIOError()), \
                 patch.object(protection.time,'monotonic',side_effect=[0,13]), \
                 patch.object(service,'cleanup_orphan') as kill, patch.object(fw,'apply') as apply:
                with self.assertRaises(protection.StopTimeout):
                    protection.cleanup(False)
                kill.assert_not_called()
                apply.assert_not_called()

    def test_protection_before_orphan_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)
            events=[]
            with patch.object(service,'RUN',base), patch.object(service,'LOCK',base/'lock'), \
                 patch.object(protection.os,'umask'), \
                 patch.object(service,'main_config',return_value={'lan':'eth0'}), \
                 patch.object(service,'cleanup_orphan',side_effect=lambda:events.append('orphan')), \
                 patch.object(fw,'apply',side_effect=lambda main,mode:events.append(mode)), \
                 patch.object(fw,'_route_cleanup',side_effect=lambda:events.append('routes')):
                protection.cleanup(True)
                protection.cleanup(False)
                self.assertEqual(events, ['lock','orphan','routes','orphan','off'])

    def test_lan_hint_only_if_netifd_names_existing_lan(self):
        for result, expected in [({'l3_device':'eth0'}, 'eth0'), ({'device':'eth0'}, 'eth0'),
                                 ({'l3_device':'br-lan','device':'eth0'}, ''),
                                 ({'device':'lo'}, ''), ({'device':'unknown'}, ''),
                                 ({'l3_device':'../../etc/passwd'}, ''), ({}, '')]:
            with patch.object(protection.subprocess, 'run',
                              return_value=subprocess.CompletedProcess([],0,json.dumps(result))), \
                 patch.object(protection.os.path, 'exists',
                              side_effect=lambda path: path in ('/sys/class/net/br-lan','/sys/class/net/eth0')):
                self.assertEqual(protection.lan_hint('br-lan'),expected)

    def test_errors_have_short_stable_markers(self):
        for mode, exc, marker in [('stop',fw.RouteError(),'ROUTE_ERROR'),
                                  ('stop',protection.StopTimeout(),'STOP_TIMEOUT'),
                                  ('stop',RuntimeError(),'GUARD_ERROR'),
                                  ('release',RuntimeError(),'RELEASE_ERROR')]:
            with patch.object(protection, 'cleanup', side_effect=exc), \
                 patch('sys.stderr', new_callable=io.StringIO) as stderr:
                self.assertEqual(protection.main(mode),1)
                self.assertEqual(stderr.getvalue().strip(),'IPROXY_'+marker)


if __name__ == '__main__':
    unittest.main()
