"""R6: split resolver configuration, actual local DNS wire tests, no WAN access."""
import ipaddress, json, os, socket, socketserver, struct, subprocess, sys, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import bootstrap, dnsdiag, policy, standalone, service

class R6(unittest.TestCase):
    def test_manual_separation_and_no_local_fallback(self):
        main={'bootstrap_dns':'192.168.0.1','node_dns':'192.168.0.53','node_dns_fallback':'tcp://192.168.0.54','post':'1','post_mode':'auto'}
        pools={'main':[{'name':'A','type':'socks5','server':'198.51.100.10','port':1080,'_id':'a'*32}], 'post':[{'name':'B','type':'socks5','server':'198.51.100.11','port':1080,'_id':'b'*32}]}
        with patch.object(bootstrap,'local_ips',return_value={'192.168.0.2'}):
            cfg=policy.build(main,pools,'test')
            independent,_,_=standalone.config(main,pools,'test',17655)
        for dns in (cfg['dns'],independent['dns']):
            self.assertEqual(dns['default-nameserver'],['192.168.0.1'])
            self.assertEqual(dns['proxy-server-nameserver'],['192.168.0.53','tcp://192.168.0.54'])
        self.assertEqual(cfg['dns']['nameserver'],['https://1.1.1.1/dns-query#POST'])
        self.assertEqual(independent['dns']['nameserver'],['192.168.0.1'])

    def test_auto_discovery(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'resolv.conf';p.write_text('nameserver 127.0.0.1\nnameserver 192.168.0.2\nnameserver 192.168.0.1\nnameserver 192.168.0.1\n')
            with patch.object(bootstrap,'RESOLV_FILES',(str(p),)),patch.object(bootstrap,'local_ips',return_value={'192.168.0.2'}):
                a,b,_=bootstrap.resolve({});self.assertEqual(a,['192.168.0.1']);self.assertEqual(b,a)
        with patch.object(bootstrap,'RESOLV_FILES',()),patch.object(bootstrap,'local_ips',return_value={'192.168.0.2'}),patch.object(bootstrap,'command',side_effect=[{}, {}, [{'gateway':'192.168.0.1','metric':0}]]):
            self.assertEqual(bootstrap.resolve({})[0],['192.168.0.1'])

    def test_bootstrap_rejects_recursive_and_bad_addresses(self):
        with patch.object(bootstrap,'local_ips',return_value={'192.168.0.2'}):
            for value in ('127.0.0.1','192.168.0.2','https://192.168.0.2/dns-query','https://example.org/dns-query','https://1.1.1.1/dns-query#DIRECT','https://1.1.1.1/dns-query?token=x','tcp://192.168.0.1:0','1.1.1.1/path'):
                with self.subTest(value=value), self.assertRaises(ValueError):bootstrap.resolve({'bootstrap_dns':value})

    def test_actual_core_accepts_manual_dns_transports(self):
        core=os.environ.get('M_CORE')
        if not core:self.skipTest('No real core supplied')
        for v in ('192.168.0.1','tcp://192.168.0.1:53','https://1.1.1.1/dns-query','tls://1.1.1.1'):
            with self.subTest(v=v),tempfile.TemporaryDirectory() as d:
                main={'bootstrap_dns':v,'transparent':'0'}
                pool={'main':[{'name':'offline','type':'socks5','server':'198.51.100.10','port':1080}]}
                cfg=policy.build(main,pool,'test');f=Path(d)/'config.json';f.write_text(json.dumps(cfg))
                r=subprocess.run([core,'-d',d,'-f',str(f),'-t'],capture_output=True,timeout=10)
                self.assertEqual(r.returncode,0,(r.stdout+r.stderr).decode(errors='replace'))

    def test_dns_wire_and_public_resolver(self):
        def rr(typ,data):return b'\xc0\x0c'+struct.pack('!HHIH',typ,1,1,len(data))+data
        def txt(*values):return b''.join(bytes([len(v)])+v for v in values)
        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                q,s=self.request;typ=struct.unpack('!H',q[-4:-2])[0]
                payload=rr(1,ipaddress.IPv4Address('203.0.113.80').packed) if typ==1 else rr(16,txt(b'ns',b'198.51.100.40'))+rr(16,txt(b'ecs',b'192.0.2.0/24/0'))
                count=1 if typ==1 else 2
                s.sendto(q[:2]+b'\x81\x80'+struct.pack('!HHHH',1,count,0,0)+q[12:]+payload,self.client_address)
        srv=socketserver.UDPServer(('127.0.0.1',0),UDP)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            endpoint='127.0.0.1:'+str(srv.server_address[1])
            self.assertEqual(dnsdiag.query(endpoint,'example.org',1),['203.0.113.80'])
            self.assertEqual(dnsdiag.query(endpoint,'whoami.ds.akahelp.net',1,16),['198.51.100.40'])
        finally:srv.shutdown();srv.server_close()

    def test_bad_dns_packets(self):
        q=dnsdiag.question('example.org')
        for resp in (b'',b'NO'+q[2:],q[:2]+b'\x81\x82'+q[4:],q[:2]+b'\x83\x80'+q[4:],q[:2]+b'\x81\x80'+q[4:]):
            with self.assertRaises(dnsdiag.DNSError):dnsdiag.answers(resp,q)

    def test_separate_bootstrap_diagnostic(self):
        good={'ok':True,'message':'ok','ms':1,'stamp':1}
        bad={'ok':False,'message':'SERVFAIL','ms':2,'stamp':1}
        with patch.object(dnsdiag,'check',side_effect=[good,bad]) as call:
            r=dnsdiag.check_bootstrap('192.168.0.1','192.168.0.53','node.example.org')
            self.assertEqual(call.call_count,2);self.assertFalse(r['ok']);self.assertTrue(r['initial_result']['ok'])
        with patch.object(dnsdiag,'check',return_value=good) as call:
            self.assertTrue(dnsdiag.check_bootstrap('192.168.0.1','192.168.0.1','node.example.org')['ok']);call.assert_called_once()

    def test_public_rpc_only_local_core(self):
        data={'running':True};cfg={'dns':{'nameserver':['https://1.1.1.1/dns-query#MAIN']}}
        def read(path,default=''):return json.dumps(cfg if path.name=='config.yaml' else data)
        good={'ok':True,'answers':['203.0.113.80']}
        with patch.object(service,'read',side_effect=read),patch.object(service,'busy',return_value=True),patch.object(dnsdiag,'check',return_value=good) as check,patch.object(dnsdiag,'observe_resolver',return_value={'ok':True,'answers':['198.51.100.40']}) as observe:
            r=service.action('dnscheck');self.assertEqual(r['resolver']['answers'],['198.51.100.40']);check.assert_called_once_with('127.0.0.1:17530','example.org',2.5);observe.assert_called_once()
        with patch.object(service,'busy',return_value=False),patch.object(service,'read',side_effect=read),patch.object(dnsdiag,'check') as check:
            self.assertFalse(service.action('dnscheck')['ok']);check.assert_not_called()

if __name__=='__main__':unittest.main()
