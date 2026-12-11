"""Only local HTTP fixtures. No public traffic or lookups of other addresses."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'root/usr/libexec/iproxy'))
import selfreport as sr

READY = dict(running=True, healthy=True)
ENDPOINT = 'https://api.ipquery.io/?format=json'


def packet(data, chunked=False):
    raw = json.dumps(data).encode()
    if chunked:
        chunks = (raw[:6], raw[6:])
        body = b''.join(b'%x\r\n%s\r\n' % (len(part), part) for part in chunks)
        return b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' + body + b'0\r\n\r\n'
    return b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s' % (len(raw), raw)


class SelfReport(unittest.TestCase):
    @patch.object(sr.monitor, 'request_via')
    def test_not_ready_and_arbitrary_targets_blocked(self, request):
        for active, info in ((False, READY), (True, {}), (True, dict(READY, healthy=False)),
                             (True, dict(READY, running='0'))):
            for action in (sr.lookup, sr.stack, sr.timing):
                self.assertFalse(action(active, info)['ok'])
        for url in ('http://api.ipquery.io/?format=json', ENDPOINT+'q', 'https://example.org/'):
            with self.assertRaises(ValueError):
                sr.get_json(url)
        request.assert_not_called()

    @patch.object(sr.monitor, 'request_via')
    def test_fixed_own_ip_only(self, request):
        data = dict(ip='1.1.1.1', location=dict(timezone='America/Argentina/Cordoba'),
                    risk=dict(is_vpn=True, is_proxy=False, is_tor=False, is_datacenter=True,
                              risk_score=42), extra='private')
        for chunked in (True, False):
            request.reset_mock()
            request.return_value = (200, {}, packet(data, chunked))
            with patch.object(sr.time, 'time', return_value=1234.9):
                result = sr.lookup(True, READY)
            request.assert_called_once_with(17532, ENDPOINT, 'GET', timeout=4)
            self.assertEqual(result, dict(ok=True, ip='1.1.1.1', zone='America/Argentina/Cordoba',
                                          vpn=True, proxy=False, tor=False, hosting=True, stamp=1234))

    @patch.object(sr.monitor, 'request_via')
    def test_fixed_observations_long_json(self, request):
        for endpoint in ('https://tcpip.incolumitas.com/classify?detail=1', 'https://tls.peet.ws/api/all'):
            request.reset_mock()
            data = dict(test='x' * 32000)
            request.return_value = (200, {}, packet(data, chunked=True))
            self.assertEqual(sr.get_json(endpoint), data)
            request.assert_called_once_with(17532, endpoint, 'GET', timeout=4)
            with self.assertRaises(ValueError):
                sr.get_json(endpoint + '?redirect=elsewhere')
            request.assert_called_once()

    def test_unknown_and_invalid_labels(self):
        for risk in (None, [], {}, dict(is_proxy=0, is_tor='false', is_vpn=1, is_datacenter={})):
            result = sr.parse(dict(ip='2606:4700:4700::1111', risk=risk,
                                   location=dict(timezone='../../secret')))
            self.assertEqual(result, dict(ip='2606:4700:4700::1111', zone='',
                                          vpn=None, proxy=None, tor=None, hosting=None))

    @patch.object(sr.monitor, 'request_via')
    def test_no_redirect_retry_or_error_echo(self, request):
        valid = packet(dict(ip='1.1.1.1'))
        chunked = packet(dict(ip='1.1.1.1'), True)
        examples = [valid[:-1], chunked[:-2], chunked[:-5], b'HTTP/1.1 200 OK\r\n\r\n{}',
                    valid.replace(b'Content-Length:', b'Content-Length: 3\r\nContent-Length:'),
                    chunked.replace(b'Transfer-Encoding:', b'Content-Length: 3\r\nTransfer-Encoding:'),
                    packet(dict(ip='1.1.1.1', pad='x' * sr.MAX_BODY)), packet([]),
                    valid.replace(b'200 OK', b'302 Found\r\nLocation: https://example.org/private')]
        examples.extend(packet(dict(ip=x)) for x in (None, 'malformed', '127.0.0.1', 'ff02::1', 2, '::1%secret'))
        for code, body in [(200, x) for x in examples] + [(403, valid), (302, valid)]:
            request.reset_mock()
            request.return_value = (code, {}, body)
            result = sr.lookup(True, READY)
            self.assertFalse(result['ok'])
            self.assertNotIn('private', str(result))
            request.assert_called_once_with(17532, ENDPOINT, 'GET', timeout=4)
        request.reset_mock()
        request.side_effect = TimeoutError('private')
        self.assertNotIn('private', str(sr.lookup(True, READY)))
        request.assert_called_once()


class Echo(unittest.TestCase):
    def setUp(self):
        self.network = dict(details=dict(client_ip='1.1.1.1', lookup_ip='1.1.1.1',
                                         os_highest_class='Linux', num_fingerprints=1, highest_os_avg=12.12),
                            fp=dict(src_ip='1.1.1.1', tcp_mss=1418, debug='private'),
                            avg_score_os_class={'Linux': 12.12, 'Mac OS': 2.93})
        self.clock = dict(ip='1.1.1.1:32123', user_agent='private',
                          tcpip=dict(ip=dict(src_ip='1.1.1.1'), tcp_syn=dict(src_ip='1.1.1.1', mss=1400)),
                          timing=dict(tcp_handshake_rtt_ms=162.48, tcp_min_rtt_ms=160.056,
                                      tls_rtt_ms=160.618, proxy_suspected=False))

    @patch.object(sr.monitor, 'request_via')
    def test_normalized_observations(self, request):
        for action, address, data, expected in (
                (sr.stack, sr.STACK_ENDPOINT, self.network, dict(os='Linux', mss=1418)),
                (sr.timing, sr.TIMING_ENDPOINT, self.clock, dict(tcp=162.48, tls=160.618, suspected=False, mss=1400))):
            request.reset_mock()
            request.return_value = (200, {}, packet(data, True))
            with patch.object(sr.time, 'time', return_value=500):
                result = action(True, READY)
            self.assertEqual(result, dict(ip='1.1.1.1', ok=True, stamp=500, **expected))
            request.assert_called_once_with(17532, address, 'GET', timeout=4)

    @patch.object(sr.monitor, 'request_via')
    def test_mismatched_sources(self, request):
        for action, data in (
                (sr.stack, dict(self.network, fp=dict(src_ip='8.8.8.8'))),
                (sr.stack, dict(self.network, details=dict(lookup_ip='8.8.8.8'))),
                (sr.timing, dict(self.clock, ip='8.8.8.8:443')),
                (sr.timing, dict(self.clock, ip='1.1.1.1:70000')),
                (sr.timing, dict(self.clock, tcpip=dict(tcp_syn=dict(src_ip='8.8.8.8')))),
                (sr.stack, {}), (sr.timing, {})):
            request.reset_mock()
            request.return_value = (200, {}, packet(data))
            response = action(True, READY)
            self.assertFalse(response['ok'])
            self.assertEqual(set(response), {'ok','message'})
            request.assert_called_once()

    def test_ipv6_minimum_is_not_handshake(self):
        data = dict(ip='[2606:4700:4700::1111]:43210', tcpip=dict(ip=dict(src_ip='2606:4700:4700:0::1111')),
                    timing=dict(tcp_min_rtt_ms=15, tls_rtt_ms=221, proxy_suspected=True))
        self.assertEqual(sr.parse_timing(data), dict(ip='2606:4700:4700::1111', tcp=None, tls=221, suspected=True, mss=None))

    def test_unknown_values(self):
        for raw in (-1, 0, None, False, True, '15', [], float('nan'), float('inf')):
            result = sr.parse_timing(dict(ip='1.1.1.1', tcpip=dict(tcp_syn=dict(mss=raw)),
                                         timing=dict(tcp_handshake_rtt_ms=raw, tls_rtt_ms=raw, proxy_suspected=2)))
            self.assertEqual(result, dict(ip='1.1.1.1', tcp=None, tls=None, mss=None, suspected=None))
            data = dict(details=dict(client_ip='1.1.1.1', os_highest_class='Windows', highest_os_avg=raw),
                        fp=dict(tcp_mss=raw))
            self.assertEqual(sr.parse_stack(data), dict(ip='1.1.1.1', os=None, mss=None))

    def test_os_aliases_and_ties(self):
        for label, family in [('Mac OS', 'macOS'), ('Linux', 'Linux'), ('iOS', 'iOS'),
                              ('Android', 'Android'), ('Windows', 'Windows'), ('unrecognized', None)]:
            data = dict(details=dict(client_ip='1.1.1.1', os_highest_class=label))
            self.assertEqual(sr.parse_stack(data)['os'], family)
        self.network['avg_score_os_class']['Mac OS'] = 12.12
        self.assertIsNone(sr.parse_stack(self.network)['os'])


if __name__ == '__main__':
    unittest.main()
