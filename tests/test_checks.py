"""Health checks, failure containment and service errors with no external traffic."""
import json,sys,subprocess,socket,ssl,unittest
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import monitor,service,policy

URL='https://primary.test/status?key=private'
ALT='https://secondary.test/204'
METRICS={'connect_ms':1,'tls_ms':4,'ttfb_ms':8}
def outcome(status):
    return status,dict(METRICS),b''

class Checks(unittest.TestCase):
    @patch.object(monitor,'dns_probe')
    @patch.object(monitor,'request_via')
    def test_backup_same_proxy_no_credentials(self,http,dns):
        http.side_effect=[OSError('private'),outcome(204)]
        data=monitor.probe(URL,'dns.test',8,ALT)
        self.assertTrue(data['checks']['https']['fallback'])
        self.assertNotIn('private',json.dumps(data))
        self.assertEqual([c.args[:2] for c in http.call_args_list],[(17532,URL),(17532,ALT)])
        dns.assert_called_once_with('dns.test',8)

    @patch.object(monitor,'dns_probe')
    @patch.object(monitor,'request_via')
    def test_http_failure_still_checks_dns(self,http,dns):
        http.side_effect=[outcome(302),outcome(503)]
        with self.assertRaises(monitor.ProbeFailure) as ctx:monitor.probe(URL,fallback=ALT)
        self.assertIn('302',str(ctx.exception))
        self.assertIn('503',str(ctx.exception))
        self.assertTrue(ctx.exception.checks['dns']['ok'])
        self.assertFalse(ctx.exception.checks['https']['ok'])
        self.assertNotIn('private',str(ctx.exception))
        dns.assert_called_once()

    @patch.object(monitor,'dns_probe')
    @patch.object(monitor,'request_via')
    def test_head_to_get_204_only(self,http,dns):
        http.side_effect=[outcome(405),outcome(204),outcome(200),outcome(200)]
        data=monitor.probe(URL)
        self.assertEqual(http.call_args_list[1].args,(17532,URL,'GET'))
        self.assertTrue(data['checks']['https']['ok'])
        with self.assertRaisesRegex(monitor.ProbeFailure,'HTTP 200'):monitor.probe(URL)
        self.assertEqual(dns.call_count,2)

    @patch.object(monitor,'dns_probe')
    @patch.object(monitor,'request_via')
    def test_dns_failure_and_recovery(self,http,dns):
        http.side_effect=[outcome(204),outcome(204),socket.timeout('private')]
        dns.side_effect=[monitor.StageError('DNS 返回 SERVFAIL'),None,socket.timeout('private')]
        with self.assertRaises(monitor.ProbeFailure) as ctx:monitor.probe(URL)
        self.assertTrue(ctx.exception.checks['https']['ok'])
        self.assertIn('SERVFAIL',str(ctx.exception))
        self.assertTrue(monitor.probe(URL)['checks']['dns']['ok'])
        with self.assertRaises(monitor.ProbeFailure) as ctx:monitor.probe(URL)
        self.assertFalse(any(ctx.exception.checks[key]['ok'] for key in ['https','dns']))
        self.assertNotIn('private',str(ctx.exception))

    def test_socks_and_tls_stage(self):
        with patch.object(monitor.socket,'create_connection') as tcp,patch.object(monitor.ssl,'create_default_context') as ctx:
            client=tcp.return_value.__enter__.return_value
            client.recv.side_effect=[b'\x05\xff']
            with self.assertRaisesRegex(monitor.StageError,'SOCKS 协商'):monitor.request_via(17532,URL)
            client.recv.side_effect=[b'\x05\x00',b'\x05\x05\x00\x01']
            with self.assertRaisesRegex(monitor.StageError,'响应码 5'):monitor.request_via(17532,URL)
            client.recv.side_effect=[b'\x05\x00',b'\x05\x00\x00\x01',bytes(6)]
            ctx.return_value.wrap_socket.side_effect=ssl.SSLCertVerificationError('private')
            with self.assertRaisesRegex(monitor.StageError,'证书校验失败') as err:monitor.request_via(17532,URL)
            self.assertNotIn('private',str(err.exception))

    def test_dns_rcode_and_transaction(self):
        with patch.object(monitor.os,'urandom',return_value=b'ID'),patch.object(monitor.socket,'socket') as udp:
            sock=udp.return_value.__enter__.return_value
            for wire,detail in [(b'ID\x81\x82','SERVFAIL'),(b'ID\x81\x83','NXDOMAIN'),
                                (b'NO\x81\x80','无效'),(b'ID\x81\x80','无 A 记录')]:
                sock.recv.return_value=wire+bytes(8)
                with self.assertRaisesRegex(monitor.StageError,detail):monitor.dns_probe('example.org')
                sock.connect.assert_called_with(('127.0.0.1',17530))

    def test_policy_secondary_routing(self):
        p={'main':[{'name':'A'}],'post':[{'name':'B'}]}
        main=dict(post='1',test_timeout='12',test_fallback=ALT,dns_fallback='https://9.9.9.9/dns-query',
                  stream='1',stream_domains=['stream.test'])
        config=policy.build(main,p,'token')
        dns=config['dns']
        self.assertEqual(dns['nameserver'],['https://1.1.1.1/dns-query#POST',main['dns_fallback']+'#POST'])
        self.assertEqual(dns['nameserver-policy']['+.stream.test'][1],main['dns_fallback']+'#MEDIA')
        for change in [dict(dns_fallback='http://a.test'),dict(test_fallback='http://no.test/'),
                       dict(test_timeout=2),dict(test_timeout=13),dict(dns_test_host='http://wrong'),
                       dict(dns_test_host='1.1.1.1')]:
            with self.assertRaises(policy.ConfigError):policy.build({**main,**change},p,'token')

    def test_failure_locks_before_retest_preserves_checks(self):
        with patch.object(service,'main_config',return_value={}),patch.object(service.firewall,'active',return_value=True):
            s=service.Supervisor()
        s.mode='live'
        s.state['healthy']=True
        s.announce=Mock()
        s.job=Mock()
        s.capacity=Mock(quiet=True,limits={})
        result=dict(https=dict(ok=True),dns=dict(ok=False,message='DNS 返回 SERVFAIL'))
        with patch.object(service.firewall,'apply') as fw:
            s.result('health',None,monitor.ProbeFailure(result))
            fw.assert_called_once_with({},'lock')
            self.assertEqual(s.state['checks'],result)
            self.assertFalse(s.state['healthy'])
            s.job.assert_called_once_with('close',monitor.api,s.token,'/connections','DELETE')
            recovered=dict(https=dict(ok=True),dns=dict(ok=True))
            s.result('health',dict(METRICS,checks=recovered),None)
            fw.assert_called_with({},'live')
            self.assertTrue(s.state['healthy'])
            self.assertEqual(s.state['checks'],recovered)

    @patch.object(service.subprocess,'run')
    def test_stop_messages_redacted(self,run):
        for marker,keyword in [('IPROXY_ROUTE_ERROR','17531'),('IPROXY_GUARD_ERROR','LAN'),
                               ('IPROXY_RELEASE_ERROR','释放'),('IPROXY_STOP_TIMEOUT','退出')]:
            run.return_value=subprocess.CompletedProcess([],1,stderr=(marker+' private').encode())
            status=service.action('stop')
            self.assertFalse(status['ok'])
            self.assertIn(keyword,status['message'])
            self.assertNotIn('private',status['message'])
        run.side_effect=subprocess.TimeoutExpired('private',22)
        self.assertIn('超时',service.action('stop')['message'])

if __name__=='__main__':unittest.main()
