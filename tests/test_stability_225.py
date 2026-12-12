"""Offline regressions for complete HTTP replies and competing supervisor jobs."""
import json
import unittest
from unittest.mock import Mock, patch

import test_exitip as wire
import test_recheck_224 as supervisor
import exitip
import monitor


A, B = supervisor.A, supervisor.B


class ResponseFraming(unittest.TestCase):
    def fetch(self, parts, final=TimeoutError):
        # The mock peer keeps TLS open after the response. An unnecessary read
        # will fail the test immediately, with no dependence on wall time.
        with patch.object(monitor.socket, 'create_connection') as tcp, \
             patch.object(monitor.ssl, 'create_default_context') as ctx:
            client = tcp.return_value.__enter__.return_value
            client.recv.side_effect = [bytes([5, 0]), bytes([5, 0, 0, 1]), bytes(6)]
            tls = ctx.return_value.wrap_socket.return_value.__enter__.return_value
            tls.recv.side_effect = [parts[0][:1], parts[0][1:], *parts[1:], final]
            code, metrics, raw = monitor.request_via(17532, 'https://fixture.test/geoip', 'GET')
            self.assertEqual(code, 200)
            self.assertIn('ttfb_ms', metrics)
            self.assertEqual(tcp.call_args.args[0], ('127.0.0.1', 17532))
            return raw

    def test_valid_ip_reply_does_not_wait_for_tls_eof(self):
        for chunked in (False, True):
            packet = wire.packet(dict(ip=A), chunked=chunked)
            for parts in ([packet], [packet[:18], packet[18:-2], packet[-2:]]):
                with self.subTest(chunked=chunked, fragments=len(parts)):
                    raw = self.fetch(parts)
                    self.assertEqual(raw, packet)
                    self.assertEqual(exitip.parse(raw)['ip'], A)

    def test_chunk_boundaries_extensions_and_trailers(self):
        start = b'HTTP/1.1 200 OK\r\ntRaNsFeR-EnCoDiNg: Chunked\r\n\r\n'
        one = b'7;name=x\r\n0\r\n\r\nxy\r\n'
        two = b'3\r\nabc\r\n0\r\nX-Trace: ok\r\n\r\n'
        parts = [start, one[:-4], one[-4:], two[:-1], two[-1:]]
        self.assertEqual(self.fetch(parts), start + one + two)

    def test_only_unframed_reply_needs_peer_close(self):
        packet = b'HTTP/1.1 200 OK\r\n\r\n{"ip":"8.8.8.8"}'
        self.assertEqual(self.fetch([packet], final=b''), packet)
        with self.assertRaisesRegex(monitor.StageError, '超时'):
            self.fetch([packet])

    def test_incomplete_body_cannot_confirm_an_exit_even_when_json_is_valid(self):
        packet = wire.packet(dict(ip=A))
        bad = (packet.replace(b'Content-Length: ', b'Content-Length: 9'),
               wire.packet(dict(ip=A), chunked=True)[:-2],
               packet.replace(b'Content-Length:', b'Transfer-Encoding: chunked\r\nContent-Length:'))
        for case in bad:
            with self.subTest(case=case), self.assertRaises(monitor.StageError):
                self.fetch([case], final=b'')

    def test_large_media_preview_remains_bounded(self):
        header = b'HTTP/1.1 200 OK\r\nContent-Length: 500000\r\n\r\n'
        parts = [header] + [b'x' * 8192] * 21 + [b'x' * (180000 - len(header) - 8192 * 21)]
        self.assertEqual(len(self.fetch(parts)), 180000)


class Stability(unittest.TestCase):
    def setUp(self):
        self.f = f = supervisor.Recheck()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.s = s = f.s
        s.main.update(ipinfo_enabled='0', strict_interval='0')
        s.state['healthy'] = True

    def single_session(self):
        cap = self.s.capacity = Mock(limits={'line': dict(sessions=1)}, reserve=0, quiet=False)
        cap.sample.return_value = dict(items=[], quiet=False)

    def approved(self):
        (self.f.root / 'approved-exit.json').write_text(json.dumps(dict(ip=A)))
        self.f.pending(self.f.tick())
        state = self.f.finish(A)
        self.assertFalse(state['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'live')
        self.f.apply.reset_mock()
        return state

    def test_ordinary_leaf_change_preserves_uptime_but_rechecks_route(self):
        s, f = self.s, self.f
        s.main.update(strict_exit='0', auto_exitip='1')
        s.mode = 'live'
        f.pending(f.tick())
        before = f.finish(A)
        self.assertGreater(before['connected_at'], 0)
        f.paths('m2')
        pending = f.tick()
        self.assertNotEqual(before['diagnostic_run'], pending['diagnostic_run'])
        self.assertFalse(pending['forwarding_locked'])
        self.assertEqual(pending['connected_at'], before['connected_at'])
        self.assertNotIn('geo', pending.get('exit_ip', {}))
        self.assertIn('health', s.jobs)
        f.health_ok()
        after = f.finish(B)
        self.assertEqual(after['exit_ip']['geo']['ip'], B)
        self.assertEqual(after['connected_at'], before['connected_at'])
        self.assertNotIn('close', f.starts)
        f.apply.assert_not_called()
        s.child.terminate.assert_not_called()

    def test_single_session_strict_renewal_has_priority_over_due_health(self):
        s, f = self.s, self.f
        self.single_session()
        before = self.approved()
        s.next_health = s.exit_retry_at
        due = f.tick(s.exit_retry_at - f.now)
        f.pending(due)
        self.assertNotIn('health', s.jobs)
        self.assertFalse(due['strict_exit']['blocked'])
        f.finish(A)
        self.assertIn('health', s.jobs)
        after = f.health_ok()
        self.assertFalse(after['strict_exit']['blocked'])
        self.assertEqual(after['connected_at'], before['connected_at'])
        self.assertNotIn('close', f.starts)
        f.apply.assert_not_called()

    def test_strict_expiry_still_locks_while_waiting_for_reply(self):
        s, f = self.s, self.f
        self.approved()
        f.pending(f.tick(s.exit_retry_at - f.now))
        expired = f.tick(14)
        self.assertTrue(expired['strict_exit']['blocked'])
        self.assertIsNone(expired['strict_exit']['current'])
        self.assertEqual(s.mode, 'lock')
        self.assertIn('close', s.jobs)
        f.apply.assert_called_once_with(s.main, 'lock')

    def test_interval_edit_cannot_restore_expired_ip_during_pending_renewal(self):
        s, f = self.s, self.f
        s.main['enabled'] = '1'
        s.active_settings = {'main': s.main}
        prior = dict(s.main)
        self.approved()
        # The previous observation expires after 30+12 s. The new request is
        # already pending, but no response has arrived when settings change.
        f.pending(f.tick(39))
        self.assertTrue(f.tick(4)['strict_exit']['blocked'])
        f.reply('close', {})
        s.reload(cfg={'main': dict(s.main, strict_interval='600')})
        changed = f.tick()
        self.assertTrue(changed['strict_exit']['blocked'])
        self.assertIsNone(changed['strict_exit']['current'])
        self.assertEqual(s.mode, 'lock')
        self.assertNotIn('config', s.jobs)
        s.child.terminate.assert_not_called()
        f.apply.assert_called_once_with(prior, 'lock')
        self.assertFalse(f.finish(A)['strict_exit']['blocked'])

    def test_same_route_ipinfo_rate_limit_survives_concurrent_exit_recheck(self):
        s, f = self.s, self.f
        s.main['ipinfo_enabled'] = '1'
        self.approved()
        fn, args = f.work['ipinfo']
        f.https.return_value = (429, {}, wire.packet({}, 429))
        limited = fn(*args)
        f.manual()
        f.pending(f.tick())
        f.reply('ipinfo', limited)
        after = f.finish(A)
        self.assertFalse(after['strict_exit']['blocked'])
        self.assertGreater(s.info_limited_until, f.now + 3500)
        self.assertEqual(f.starts.count('ipinfo'), 1)
        f.apply.assert_not_called()

    def test_timeout_of_previous_metadata_job_does_not_poison_new_route(self):
        s, f = self.s, self.f
        s.main.update(ipinfo_enabled='1', strict_exit='0', auto_exitip='1')
        s.mode = 'live'
        f.pending(f.tick())
        f.finish(A)
        self.assertIn('ipinfo', s.jobs)
        f.paths('m2')
        f.tick()
        f.health_ok()
        f.finish(B)
        # The A job has been held for ten seconds. It should time out without
        # publishing a B error or delaying the first request for the new IP.
        active = f.tick(4)
        self.assertEqual(active['exit_ip']['geo']['ip'], B)
        self.assertTrue(active['ipinfo']['pending'])
        self.assertEqual(f.starts.count('ipinfo'), 2)
        fn, args = f.work['ipinfo']
        f.https.return_value = (200, {}, wire.packet(dict(ip=B, city='New')))
        fresh = f.reply('ipinfo', fn(*args))
        self.assertEqual(fresh['ipinfo']['ip'], B)
        self.assertEqual(fresh['ipinfo']['city'], 'New')
        f.apply.assert_not_called()

    def test_in_progress_single_session_switch_does_not_overlap_manual_recheck(self):
        s, f = self.s, self.f
        self.single_session()
        self.approved()
        f.enqueue('switch', Mock())
        f.manual()
        f.tick()
        self.assertNotIn('exitip_auto', s.jobs)
        f.reply('switch', {})
        f.pending(f.tick())
        self.assertFalse(f.finish(A)['strict_exit']['blocked'])
        self.assertEqual(f.starts.count('exitip_auto'), 2)

    def test_manual_recheck_waiting_on_health_does_not_prevent_failover(self):
        s, f = self.s, self.f
        s.main.update(strict_exit='0', auto_exitip='1')
        self.single_session()
        s.mode = 'live'
        f.pending(f.tick())
        f.finish(A)
        s.switcher = Mock()
        s.switcher.schedule.return_value = None
        s.next_health = 0
        f.tick()
        f.manual()
        f.reply('health', None, TimeoutError())
        s.switcher.schedule.reset_mock()
        state = f.reply('close', {})
        self.assertFalse(state['healthy'])
        self.assertTrue(state['forwarding_locked'])
        self.assertNotIn('exitip_auto', s.jobs)
        self.assertFalse(s.probe_pause.is_set())
        self.assertTrue(s.switcher.schedule.called)


if __name__ == '__main__':
    unittest.main()
