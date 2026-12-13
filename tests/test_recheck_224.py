"""Supervisor regressions with virtual time, mock firewall and offline SOCKS replies."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'root/usr/libexec/iproxy'))
import bootstrap
import firewall
import monitor
import policy
import service


A, B = '8.8.8.8', '9.9.9.9'  # Returned fixture values only.


class Recheck(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / 'cache').mkdir()
        self.enterContext(patch.multiple(service, RUN=root, STATUS=root / 'status.json',
                                         CACHE=root / 'cache', PID=root / 'core.pid'))
        self.enterContext(patch.object(service.time, 'monotonic', lambda: self.now))
        self.enterContext(patch.object(service.time, 'time', lambda: 1700000000 + self.now))
        self.enterContext(patch.object(service, 'busy', return_value=True))
        self.enterContext(patch.object(service, 'listening', return_value=True))
        self.enterContext(patch.object(firewall, 'active', return_value=True))
        self.enterContext(patch.object(firewall, 'intact', return_value=True))
        self.apply = self.enterContext(patch.object(firewall, 'apply'))
        self.api = self.enterContext(patch.object(monitor, 'api'))
        self.https = self.enterContext(patch.object(monitor, 'request_via'))

        main = dict(strict_exit='1', auto_exitip='0', exit_retry_seconds='30',
                    bootstrap_dns='192.0.2.1', main_switch_policy='custom',
                    post='1', post_mode='fixed', post_id='p')
        pools = {role: [dict(name=n, _id=n, type='socks5', port=1080, server='192.0.2.2')
                        for n in names]
                 for role, names in [('main', ['m1', 'm2']), ('post', ['p'])]}
        with patch.object(service, 'main_config', return_value=main):
            self.s = s = service.Supervisor()
        s.exit_detector=None  # Legacy single-provider timing fixture; race tested separately.
        with patch.object(bootstrap, 'local_ips', return_value=set()):
            s.config = policy.build(main, pools, 'fixture')
        s.child = Mock(pid=None)
        s.child.poll.return_value = None
        s.state.update(running=True, diagnostic_run='run1')
        s.observer.sample = Mock(return_value={})
        s.next_update = s.next_boot = s.next_region = s.next_paths = s.next_health = float('inf')
        self.work = {}
        self.starts = []
        s.job = self.enqueue
        self.paths('m1')

    def paths(self, node):
        self.api.return_value = dict(proxies={'MAIN': dict(now=node), 'POST': dict(now='p')},
                                     uploadTotal=0, downloadTotal=0, connections=[])
        self.s.result('paths', monitor.paths(self.s.token, self.s.config), None)

    def enqueue(self, name, fn, *args):
        # Hold workers until the test supplies the result in a chosen order.
        if name not in self.s.jobs:
            self.s.jobs[name] = self.now
            self.work[name] = (fn, args)
            self.starts.append(name)

    def tick(self, seconds=2):
        self.now += seconds
        self.s.tick()
        return json.loads(service.STATUS.read_text())

    def pending(self, state):
        result = state.get('exit_ip') or {}
        self.assertTrue(result.get('pending'), result)
        self.assertNotIn('geo', result)
        self.assertIsInstance(result.get('check_id'), str)
        self.assertTrue(result['check_id'])
        self.assertIn('exitip_auto', self.work)
        return result['check_id']

    def finish(self, ip):
        # Exercise the real proxy-only lookup, including its readiness checks.
        fn, args = self.work.pop('exitip_auto')
        self.https.side_effect = None if ip else TimeoutError
        body = json.dumps(dict(ip=ip)).encode()
        packet = b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body
        self.https.return_value = (200, dict(ttfb_ms=8), packet)
        before = self.https.call_count
        self.s.messages.put((self.s.serial, 'exitip_auto', fn(*args), None))
        self.assertGreater(self.https.call_count, before)
        self.assertTrue(all(c.args[0] == 17532 for c in self.https.call_args_list))
        return self.tick()

    def health_ok(self):
        value = dict(ttfb_ms=10, checks=dict(https=dict(ok=True), dns=dict(ok=True)))
        self.work.pop('health', None)
        self.s.messages.put((self.s.serial, 'health', value, None))
        return self.tick()

    def reply(self, name, value, error=None):
        self.work.pop(name)
        self.s.messages.put((self.s.serial, name, value, error))
        return self.tick()

    def manual(self):
        before = self.https.call_count
        reply = service.action('exitip')
        self.assertTrue(reply.get('ok'), reply)
        self.assertTrue(reply.get('pending'), reply)
        self.assertIsInstance(reply.get('check_id'), str)
        self.assertEqual(self.https.call_count, before)
        return reply['check_id']

    def confirm(self, challenge):
        with patch.object(service.os, 'read', return_value=json.dumps(dict(challenge=challenge)).encode()):
            self.assertTrue(service.action('exitconfirm')['ok'])
        return self.tick()

    def test_locked_lookup_precedes_health_but_approved_ip_alone_cannot_unlock(self):
        (self.root / 'approved-exit.json').write_text(json.dumps(dict(ip=A)))
        initial = self.tick()
        self.assertFalse(initial['healthy'])
        check = self.pending(initial)
        observed = self.finish(A)
        self.assertEqual(observed['exit_ip']['check_id'], check)
        self.assertEqual(observed['exit_ip']['geo']['ip'], A)
        self.assertTrue(observed['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'lock')
        self.apply.assert_not_called()
        self.assertFalse(self.health_ok()['strict_exit']['blocked'])
        self.apply.assert_called_once_with(self.s.main, 'live')

    def test_changed_route_rechecks_immediately_and_requires_new_confirmation(self):
        self.s.state['healthy'] = True
        first = self.pending(self.tick())
        observed = self.finish(A)
        token = observed['strict_exit']['challenge']
        self.assertTrue(token)
        self.assertTrue(observed['strict_exit']['blocked'])
        self.assertFalse(self.confirm(token)['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'live')
        self.paths('m2')
        self.assertEqual(self.s.mode, 'lock')
        changed = self.reply('close', {})
        self.assertTrue(changed['strict_exit']['blocked'])
        self.assertNotEqual(first, self.pending(changed))
        # The job launched by the previous approval still belongs to m1.
        self.assertFalse(self.health_ok()['healthy'])
        result = self.finish(B)
        self.assertEqual(result['strict_exit']['approved'], A)
        self.assertEqual(result['strict_exit']['current'], B)
        self.assertFalse(self.s.strict_confirm(token))
        self.assertEqual(self.s.mode, 'lock')
        confirmed = self.confirm(result['strict_exit']['challenge'])
        self.assertEqual(confirmed['strict_exit']['approved'], B)
        self.assertTrue(confirmed['strict_exit']['blocked'])
        self.assertFalse(self.health_ok()['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'live')

    def test_switch_measurements_do_not_starve_exit_checks(self):
        self.s.state['healthy'] = True
        self.s.jobs['switch'] = self.now
        check = self.pending(self.tick())
        self.assertEqual(self.pending(self.tick()), check)
        self.assertEqual(self.finish(A)['exit_ip']['geo']['ip'], A)
        self.assertIn('switch', self.s.jobs)
        self.assertEqual(self.starts.count('exitip_auto'), 1)

    def test_single_session_plan_serializes_health_and_exit_check(self):
        cap = self.s.capacity = Mock(limits={'fixture': dict(sessions=1)}, reserve=0, quiet=False)
        cap.sample.return_value = dict(items=[], quiet=False)
        self.s.jobs['health'] = self.now
        self.tick()
        self.assertNotIn('exitip_auto', self.work)
        self.pending(self.health_ok())
        self.s.next_health = 0
        self.tick()
        self.assertNotIn('health', self.s.jobs)
        self.finish(A)
        self.assertIn('health', self.s.jobs)

    def test_old_reply_is_discarded_even_if_route_changes_back(self):
        self.s.state['healthy'] = True
        first = self.pending(self.tick())
        self.paths('m2')
        self.paths('m1')
        state = self.finish(A)
        self.assertTrue(state['strict_exit']['blocked'])
        self.assertFalse(state['strict_exit'].get('challenge'))
        self.assertNotEqual(first, self.pending(state))
        self.assertEqual(self.finish(B)['exit_ip']['geo']['ip'], B)
        self.assertEqual(self.s.mode, 'lock')

    def test_incomplete_paths_do_not_authorize_or_query(self):
        # 'p' is a valid leaf, but only for POST.
        for node in ('', 'p'):
            with self.subTest(node=node):
                self.paths(node)
                self.s.state['healthy'] = True
                state = self.tick()
                self.assertTrue(state['strict_exit']['blocked'])
                self.assertNotIn('exitip_auto', self.work)
                self.assertEqual(self.s.mode, 'lock')

    def test_pre_switch_path_snapshot_cannot_authorize_new_route(self):
        self.s.next_paths = 0
        previous = self.pending(self.tick())
        stale = monitor.paths(self.s.token, self.s.config)
        self.s.prefer('MAIN', 'm2', 'timed')
        state = self.reply('paths', stale)
        self.assertTrue(state['strict_exit']['blocked'])
        self.assertTrue(self.s.exit_wait_paths)
        discarded = self.finish(A)
        self.assertFalse(discarded['strict_exit'].get('current'))
        self.assertNotIn('exit_ip', discarded)
        self.assertNotIn('exitip_auto', self.work)
        self.api.return_value['proxies']['MAIN']['now'] = 'm2'
        fresh = monitor.paths(self.s.token, self.s.config)
        state = self.reply('paths', fresh)
        self.assertFalse(self.s.exit_wait_paths)
        self.assertEqual(state['groups'][0]['now'], 'm2')
        self.assertNotEqual(previous, self.pending(state))
        self.assertEqual(self.finish(B)['strict_exit']['current'], B)

    def test_health_failure_preserves_locked_retry_deadline(self):
        self.s.main['exit_retry'] = '0'  # Strict mode still requires retries.
        self.pending(self.tick())
        failed = self.finish(None)['exit_ip']
        self.assertEqual(failed['retry_seconds'], 30)
        self.s.messages.put((self.s.serial, 'health', None, TimeoutError()))
        retry = self.tick()['exit_ip']
        self.assertEqual(retry['retry_at'], failed['retry_at'])
        self.assertEqual(self.starts.count('exitip_auto'), 1)
        self.assertNotEqual(self.pending(self.tick(28)), failed['check_id'])
        self.assertEqual(self.s.mode, 'lock')

    def test_failure_to_close_old_connections_holds_lock_until_success(self):
        (self.root / 'approved-exit.json').write_text(json.dumps(dict(ip=A)))
        self.s.state['healthy'] = True
        self.pending(self.tick())
        self.assertFalse(self.finish(A)['strict_exit']['blocked'])
        self.paths('m2')
        failed = self.reply('close', None, TimeoutError())
        self.assertTrue(failed['strict_exit']['blocked'])
        self.assertNotIn('exitip_auto', self.work)
        self.assertEqual(self.s.mode, 'lock')
        self.tick()
        self.assertEqual(self.starts.count('close'), 2)
        self.pending(self.reply('close', {}))
        self.assertTrue(self.finish(A)['strict_exit']['blocked'])
        self.assertFalse(self.health_ok()['strict_exit']['blocked'])

    def queue_confirmation_during_periodic_check(self):
        self.s.state['healthy'] = True
        self.pending(self.tick())
        token = self.finish(A)['strict_exit']['challenge']
        self.pending(self.tick(30))
        self.assertTrue(self.confirm(token)['strict_exit']['blocked'])
        self.assertFalse((self.root / 'approved-exit.json').exists())

    def test_deferred_confirmation_only_applies_to_same_fresh_ip(self):
        self.queue_confirmation_during_periodic_check()
        result = self.finish(A)['strict_exit']
        self.assertEqual(result['approved'], A)
        self.assertFalse(result['blocked'])

    def test_deferred_confirmation_cannot_approve_changed_ip(self):
        self.queue_confirmation_during_periodic_check()
        result = self.finish(B)['strict_exit']
        self.assertEqual(result['current'], B)
        self.assertTrue(result['blocked'])
        self.assertIsNone(result['approved'])
        self.assertFalse((self.root / 'approved-exit.json').exists())

    def check_manual_retry(self):
        first = self.pending(self.tick())
        failed = self.finish(None)['exit_ip']
        self.assertFalse(failed['ok'])
        self.assertEqual(failed['check_id'], first)
        self.assertGreater(failed['retry_at'], service.time.time())
        self.manual()
        self.manual()
        pending = self.tick()
        second = self.pending(pending)
        self.assertNotEqual(second, first)
        self.assertFalse(pending['exit_ip'].get('retry_at'))
        self.assertEqual(self.manual(), second)
        self.assertEqual(self.pending(self.tick()), second)
        result = self.finish(A)['exit_ip']
        self.assertFalse(result.get('pending'))
        self.assertEqual(result['check_id'], second)
        self.assertEqual(result['geo']['ip'], A)
        self.assertLess(service.time.time(), failed['retry_at'])
        self.assertEqual(self.tick()['exit_ip']['check_id'], second)
        self.assertEqual(self.starts.count('exitip_auto'), 2)

    def test_manual_retry_while_strict_locked_merges_with_pending_check(self):
        self.check_manual_retry()
        self.assertEqual(self.s.mode, 'lock')

    def test_manual_retry_while_healthy_merges_with_pending_check(self):
        self.s.main.update(strict_exit='0', auto_exitip='1')
        self.s.state['healthy'] = True
        # A failed result and its replacement can share a wall-clock second.
        with patch.object(service.time, 'time', return_value=1700001000):
            self.check_manual_retry()

    def test_manual_check_when_automatic_detection_disabled(self):
        self.s.main['strict_exit'] = '0'
        self.s.state['healthy'] = True
        self.tick()
        self.assertNotIn('exitip_auto', self.work)
        self.manual()
        check = self.pending(self.tick())
        self.assertEqual(self.finish(A)['exit_ip']['check_id'], check)
        self.assertEqual(self.tick()['exit_ip']['geo']['ip'], A)
        self.assertEqual(self.starts.count('exitip_auto'), 1)

    def test_manual_failure_without_automatic_detection_has_no_false_countdown(self):
        self.s.main['strict_exit'] = '0'
        self.s.state['healthy'] = True
        self.tick()
        self.manual()
        self.pending(self.tick())
        failed = self.finish(None)['exit_ip']
        self.assertFalse(failed['ok'])
        self.assertFalse(failed.get('retry_at'))
        self.assertFalse(failed.get('retry_seconds'))
        self.tick(35)
        self.assertEqual(self.starts.count('exitip_auto'), 1)


if __name__ == '__main__':
    unittest.main()
