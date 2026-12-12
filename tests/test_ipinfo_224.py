"""IPinfo is optional metadata for the verified exit. All HTTPS replies are fixtures."""
import json
import unittest
from unittest.mock import Mock, patch

import test_exitip as wire
import test_recheck_224 as supervisor
import exitip
import monitor


A, B = supervisor.A, supervisor.B


class IPInfoResponse(unittest.TestCase):
    def lookup(self, data, status=200, address=A):
        packet = wire.packet(data, status, chunked=True)
        with patch.object(monitor, 'request_via', return_value=(status, {}, packet)) as request:
            result = exitip.ipinfo(address)
        request.assert_called_once()
        self.assertEqual(request.call_args.args[:2], (17532, 'https://ipinfo.io/'+exitip.public_ip(address)+'/json'))
        method = request.call_args.args[2:] or (request.call_args.kwargs.get('method'),)
        self.assertEqual(method, ('GET',))
        return result

    def test_only_matching_address_and_whitelisted_fields(self):
        fields = dict(ip=A, city='Example City', region='Example Region', country='US',
                      org='AS64500 Example', timezone='America/Los_Angeles',
                      postal='00123', hostname='fixture.example')
        result = self.lookup(dict(fields, loc='37.7749,-122.4194', readme='private',
                                  unexpected={'key': 'private'}, lat=1, lon=2))
        self.assertIsInstance(result.get('stamp'), int)
        self.assertEqual(result, dict(fields, ok=True, stamp=result['stamp'],
                                      lat=37.7749, lon=-122.4194))

    def test_missing_or_malformed_location_never_creates_a_map_point(self):
        for loc in (None, '', '1', '2,3,4', 'not,coordinates', '91,20', '-91,20',
                    '45,-181', '45,181', 'nan,0', '0,Infinity', [0, 0]):
            with self.subTest(loc=loc):
                data = dict(ip=A) if loc is None else dict(ip=A, loc=loc)
                result = self.lookup(data)
                self.assertNotIn('lat', result)
                self.assertNotIn('lon', result)
                if loc is None:
                    self.assertTrue(result['ok'])
                    self.assertEqual(result['ip'], A)

    def test_ipv6_equivalence_and_valid_zero_coordinates(self):
        address = '2001:4860:4860::8888'
        result = self.lookup(dict(ip='2001:4860:4860:0:0:0:0:8888', loc='0.0,0.0'),
                             address=address)
        self.assertTrue(result['ok'])
        self.assertEqual(result['ip'], address)
        self.assertEqual((result['lat'], result['lon']), (0, 0))

    def test_invalid_or_non_public_target_never_queries_website(self):
        with patch.object(monitor, 'request_via') as request:
            for address in (None, 'bad', '127.0.0.1', '10.0.0.1', '::1', 'ff02::1'):
                with self.subTest(address=address):
                    self.assertFalse(exitip.ipinfo(address)['ok'])
            request.assert_not_called()

    def test_mismatches_and_http_errors_never_supply_location(self):
        for ip, status in ((B, 200), ('bad', 200), (None, 200), (A, 302), (A, 429), (A, 503)):
            with self.subTest(ip=ip, status=status):
                result = self.lookup(dict(ip=ip, city='unverified', loc='30,10'), status)
                self.assertFalse(result['ok'])
                self.assertTrue(result.get('message'))
                self.assertNotIn('unverified', json.dumps(result))
                self.assertFalse({'lat', 'lon', 'city'} & result.keys())
                if status == 429:
                    self.assertTrue(result['limited'])

    def test_timeout_and_invalid_body_do_not_retry_or_fall_back(self):
        for response in (TimeoutError(), (200, {}, b'not an HTTP reply')):
            with self.subTest(response=response), patch.object(
                    monitor, 'request_via', side_effect=[response]) as request:
                result = exitip.ipinfo(A)
                self.assertFalse(result['ok'])
                self.assertTrue(result.get('message'))
                request.assert_called_once()
                self.assertEqual(request.call_args.args[:2], (17532, 'https://ipinfo.io/'+A+'/json'))


class IPInfoScheduling(unittest.TestCase):
    def setUp(self):
        # Compose the virtual supervisor fixture without inheriting its test methods.
        self.f = supervisor.Recheck()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.s = self.f.s
        self.s.state['healthy'] = True

    def start(self, ip=A):
        self.f.pending(self.f.tick())
        self.assertNotIn('ipinfo', self.f.work)
        return self.f.finish(ip)

    def worker(self, address=A, city='Example', status=200):
        fn, args = self.f.work['ipinfo']
        packet = wire.packet(dict(ip=address, city=city, loc='35.68,139.69'), status)
        with patch.object(monitor, 'request_via', return_value=(status, {}, packet)) as request:
            value = fn(*args)
        request.assert_called_once()
        self.assertEqual(request.call_args.args[:2], (17532, 'https://ipinfo.io/'+value[0][-1]+'/json'))
        return value

    def complete(self, *args, **kwargs):
        return self.f.reply('ipinfo', self.worker(*args, **kwargs))

    def test_healthy_locked_route_gets_metadata_without_auto_approval(self):
        initial = self.start()
        token = initial['strict_exit']['challenge']
        self.assertTrue(token)
        self.assertIn('ipinfo', self.f.work)
        result = self.complete()
        self.assertTrue(result['ipinfo']['ok'])
        self.assertEqual(result['ipinfo']['ip'], result['exit_ip']['geo']['ip'])
        self.assertEqual(result['ipinfo']['lat'], 35.68)
        self.assertEqual(result['strict_exit']['challenge'], token)
        self.assertTrue(result['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'lock')
        self.f.apply.assert_not_called()

    def test_metadata_mismatch_never_overwrites_or_locks_approved_exit(self):
        (self.f.root / 'approved-exit.json').write_text(json.dumps(dict(ip=A)))
        initial = self.start()
        self.assertFalse(initial['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'live')
        result = self.complete(B, 'Wrong City')
        self.assertFalse(result['ipinfo']['ok'])
        self.assertNotIn('Wrong City', json.dumps(result['ipinfo']))
        self.assertEqual(result['exit_ip'], initial['exit_ip'])
        self.assertEqual(result['strict_exit']['approved'], A)
        self.assertFalse(result['strict_exit']['blocked'])
        self.assertEqual(self.s.mode, 'live')

    def test_disabled_feature_never_starts_a_request(self):
        self.s.main['ipinfo_enabled'] = '0'
        result = self.start()
        self.assertTrue(result['exit_ip']['ok'])
        self.assertTrue(result['ipinfo']['disabled'])
        self.f.tick()
        self.assertNotIn('ipinfo', self.f.starts)

    def test_disable_during_lookup_discards_in_flight_response(self):
        self.start()
        stale = self.worker(A, 'Discarded City')
        self.s.main['ipinfo_enabled'] = '0'
        result = self.f.reply('ipinfo', stale)
        self.assertTrue(result['ipinfo']['disabled'])
        self.assertNotIn('Discarded City', json.dumps(result))

    def test_unhealthy_route_defers_optional_lookup_until_health_recovers(self):
        self.s.state['healthy'] = False
        state = self.start()
        self.assertEqual(state['exit_ip']['geo']['ip'], A)
        self.assertNotIn('ipinfo', self.f.starts)
        self.assertTrue(self.f.health_ok()['strict_exit']['blocked'])
        self.assertEqual(self.complete()['ipinfo']['ip'], A)

    def test_single_session_avoids_overlapping_metadata_and_health_or_exit(self):
        cap = self.s.capacity = Mock(limits={'fixture': dict(sessions=1)}, reserve=0, quiet=False)
        cap.sample.return_value = dict(items=[], quiet=False)
        self.start()
        self.assertIn('ipinfo', self.s.jobs)
        self.s.next_health = 0
        self.f.manual()
        self.f.tick()
        self.assertNotIn('health', self.s.jobs)
        self.assertNotIn('exitip_auto', self.s.jobs)
        self.complete()
        self.assertEqual(len({'health', 'exitip_auto'} & self.s.jobs.keys()), 1)
        if 'health' in self.s.jobs:
            self.f.health_ok()
        self.assertIn('exitip_auto', self.s.jobs)

    def test_no_request_without_successful_exit_detection(self):
        self.assertFalse(self.start(None)['exit_ip']['ok'])
        self.f.tick()
        self.assertNotIn('ipinfo', self.f.starts)

    def test_late_reply_after_route_change_is_discarded_even_for_same_ip(self):
        self.start()
        stale = self.worker(A, 'Old route')
        self.f.paths('m2')
        dropped = self.f.reply('ipinfo', stale)
        self.assertNotIn('Old route', json.dumps(dropped))
        self.f.health_ok()
        self.f.finish(A)
        self.assertEqual(self.complete(A, 'New route')['ipinfo']['city'], 'New route')
        self.assertEqual(self.f.starts.count('ipinfo'), 2)

    def test_late_reply_for_replaced_ip_on_same_route_is_discarded(self):
        self.start()
        stale = self.worker(A, 'Old address')
        self.f.manual()
        self.f.pending(self.f.tick())
        self.f.finish(B)
        dropped = self.f.reply('ipinfo', stale)
        self.assertNotIn('Old address', json.dumps(dropped))
        self.assertEqual(dropped['exit_ip']['geo']['ip'], B)
        result = self.complete(B, 'New address')
        self.assertEqual(result['ipinfo']['ip'], B)
        self.assertEqual(result['ipinfo']['city'], 'New address')

    def test_unchanged_ip_reuses_metadata_but_failed_exit_clears_it(self):
        self.start()
        self.complete(A, 'Cached City')
        self.f.manual()
        self.f.pending(self.f.tick())
        repeated = self.f.finish(A)
        self.assertEqual(repeated['ipinfo']['city'], 'Cached City')
        self.assertEqual(self.f.starts.count('ipinfo'), 1)
        self.f.manual()
        self.f.pending(self.f.tick())
        failed = self.f.finish(None)
        self.assertNotIn('Cached City', json.dumps(failed))
        self.assertEqual(self.f.starts.count('ipinfo'), 1)

    def check_expiry(self, status, seconds):
        # Disable periodic strict rechecks to exercise IPinfo's own timer.
        self.s.main.update(strict_exit='0', auto_exitip='1')
        self.start()
        self.assertEqual(self.complete(status=status)['ipinfo']['ok'], status == 200)
        self.f.tick(seconds - 10)
        self.assertEqual(self.f.starts.count('ipinfo'), 1)
        self.f.tick(12)
        self.assertEqual(self.f.starts.count('ipinfo'), 2)
        self.assertEqual(self.f.starts.count('exitip_auto'), 1)

    def test_success_cached_for_an_hour(self):
        self.check_expiry(200, 3600)

    def test_http_failure_retries_after_five_minutes(self):
        self.check_expiry(503, 300)

    def test_rate_limit_backs_off_for_an_hour(self):
        self.check_expiry(429, 3600)


if __name__ == '__main__':
    unittest.main()
