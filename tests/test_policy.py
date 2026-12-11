import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'root/usr/libexec/iproxy'))
import policy as p
import subscriptions as sub
import monitor
import service

def sock(name):
    return dict(name=name,server='203.0.113.11',port=1080,type='socks5',udp=True)
def groups():
    return {'main':[sock('a'),sock('b')],'pre':[sock('p')],'post':[sock('land1'),sock('land2')]}
class PolicyTests(unittest.TestCase):
    def test_fixed_landing(self):
        main=dict(pre='1',post='1',post_match='land2',stream=1)
        c=p.build(main,groups(),'test')
        self.assertEqual([v['name'] for v in c['proxies']],['p','a','b','land2'])
        self.assertEqual([v.get('dialer-proxy') for v in c['proxies']],[None,'PRE','PRE','MAIN'])
        self.assertEqual(c['dns']['nameserver'],['https://1.1.1.1/dns-query#POST'])
        gs={g['name']:g['proxies'] for g in c['proxy-groups']}
        self.assertEqual(gs['MEDIA-AUTO'],['land2'])
        self.assertEqual(gs['POST'],['land2'])
        self.assertRaises(p.ConfigError,p.build,{**main,'post_match':'land'},groups(),'test')
        self.assertRaises(p.ConfigError,p.build,{**main,'post_match':'gone'},groups(),'test')
        self.assertRaises(p.ConfigError,p.build,{**main,'stream_filter':'land1'},groups(),'test')
    def test_four_chain_choices(self):
        for pre in [0,1]:
            for post in [0,1]:
                c=p.build(dict(pre=pre,post=post,post_mode='auto'),groups(),'t')
                self.assertEqual(len(c['proxy-groups']),1+pre+post)
                self.assertEqual(c['rules'][-1],'MATCH,REJECT')
                self.assertEqual(c['rules'][-2],'MATCH,POST' if post else 'MATCH,MAIN')
                self.assertFalse(any('DIRECT' in r for r in c['rules']))
    def test_clients(self):
        d=p.apply_clients(dict(main={},a={'.type':'client','id':'01:23:45:67:89:AF','action':'proxy'},
                                  b={'.type':'client','id':'192.0.2.5','action':'direct'}))
        self.assertEqual(d['_clients'][0]['id'],'01:23:45:67:89:af')
        c=p.build({**d,'block_domains':['ban.test'],'proxy_domains':['go.test'],
            'bypass_domains':['ok.test'],'domain_whitelist':1,'region':'HK'},groups(),'x')
        self.assertIn('DOMAIN-SUFFIX,ok.test,DIRECT',c['rules'])
        self.assertFalse(any('DIRECT' in x for x in c['sub-rules']['force']))
        self.assertTrue(any(x.get('rule')=='force' and x.get('port')==17535 for x in c['listeners']))
        self.assertEqual(c['rules'][-3],'RULE-SET,region,DIRECT')
        self.assertIn('DOMAIN-SUFFIX,ban.test,REJECT',c['sub-rules']['force'])
        for invalid in ['00', '1.2.3.4/24','1.2.3.4;','::1','0.0.0.999']:
            self.assertRaises(p.ConfigError,p.apply_clients,dict(main={},c={'.type':'client','id':invalid}))
    def test_block_bad_inputs(self):
        for cfg in [dict(socks_lan=1),dict(socks_lan=1,socks_user='a',socks_pass='12345678',socks_port='17535'),
                    dict(dns='https://example.com/query'),dict(dns='https://1.1.1.1/dns-query#DIRECT'),
                    dict(proxy_domains=['foo,DIRECT']),dict(block_domains=['*.wow']),dict(domain_whitelist=1),
                    dict(interval=3),dict(lan='lan a'),dict(region='../US')]:
            with self.subTest(cfg=cfg):self.assertRaises(p.ConfigError,p.build,cfg,groups(),'x')
        self.assertRaises(p.ConfigError,p.build,{'pre':'1'},{'main':[sock('x')]},'x')
    def test_force_stats(self):
        c=p.build(dict(pre='1'),groups(),'x')
        connections=[dict(metadata=dict(inboundName=name),chains=['a','MAIN']) for name in ('gateway-force','health','','gateway')]
        d=monitor.summarize(dict(connections=connections,uploadTotal=1,downloadTotal=2),c)[0]
        self.assertEqual((d['relayed'],d['proxied'],d['connections']),(2,2,2))
    def test_uci_secrets_are_local(self):
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/'state'
            service.atomic(f,'1')
            self.assertEqual(f.stat().st_mode & 0o777,0o600)
    def test_all_geodata_and_rules(self):
        exe=Path(os.environ.get('M_CORE','./mihomo')).resolve()
        if not exe.is_file():self.skipTest('Set M_CORE')
        with tempfile.TemporaryDirectory() as tmp:
            for r in p.REGIONS:
                main=dict(pre=1,post=1,region=r,post_match='land2',stream=1,stream_check=1,
                    block_quic=1,device_default='proxy',proxy_domains=['only.test'],domain_whitelist=1)
                c=p.build(main,groups(),'x')
                shutil.copyfile(HERE/'root/usr/share/iproxy/regions'/(r.lower()+'.mrs'),Path(tmp)/(r.lower()+'.mrs'))
                if r=='CN':shutil.copyfile(HERE/'root/usr/share/iproxy/regions/cn-site-seed.mrs',Path(tmp)/'cn-site.mrs')
                (Path(tmp)/'config.yaml').write_text(json.dumps(c))
                o=subprocess.run([exe,'-d',tmp,'-t'],capture_output=True,timeout=10)
                self.assertEqual(o.returncode,0,o.stdout)

class SubscriptionTests(unittest.TestCase):
    def test_yaml_safety(self):
        text="""mixed-port: 5000
proxies:
 - {name: a, type: socks5, server: 192.0.2.6, port: 8080, password: 012345, username: on, dialer-proxy: DIRECT, interface-name: eth0}
 - {name: bad, type: direct, server: 127.0.0.1, port: 1234}
rules: [MATCH,DIRECT]
"""
        a=sub.parse(text)
        self.assertEqual(len(a),1)
        self.assertEqual(a[0]['password'],'012345')
        self.assertEqual(a[0]['username'],'on')
        self.assertNotIn('dialer-proxy',a[0])
        self.assertNotIn('interface-name',a[0])
        self.assertRaises(ValueError,sub.parse,'proxies: [&d {}, *d]')
        self.assertRaises(p.ConfigError,sub.parse,'proxies: []')
        self.assertRaises(p.ConfigError,p.url,'http://invalid.example/secret')
    def test_uri(self):
        a='socks5://user:p%40ss@192.0.2.1:1080#Home\nvless://00000000-0000-0000-0000-000000000000@edge.test:443?type=ws&security=tls#Test'
        self.assertEqual(sub.parse(a),sub.parse(base64.b64encode(a.encode()).decode()))
        self.assertEqual(sub.parse(a)[0]['password'],'p@ss')
        self.assertTrue(sub.parse(a)[1]['tls'])
    def test_failed_refresh_no_discard(self):
        cfg={'main':{},'feed':{'.type':'source','url':'https://sub.test/private','filter':'us|jp'}}
        with tempfile.TemporaryDirectory() as d:
            cache=Path(d)
            with patch.object(sub,'fetch',return_value=json.dumps({'proxies':[sock('JP1'),sock('HK1')]})):
                pools,t,staged,_=sub.collect(cfg,cache,True)
                self.assertEqual(len([n for n in pools['main'] if n.get('_kind')=='node']),1)
                self.assertNotIn('private',json.dumps(t))
                for f,v in staged.items():service.atomic(f,v)
            with patch.object(sub,'fetch',side_effect=TimeoutError):
                pools,t,staged,_=sub.collect(cfg,cache,True)
                self.assertFalse(staged)
                self.assertIn('缓存',t[0]['state'])
                self.assertEqual(len([n for n in pools['main'] if n.get('_kind')=='node']),1)
    def test_combine_feeds(self):
        cfg={'main':{'post':'1'},'a':{'.type':'source','url':'https://sub.test/1'},'b':{'.type':'source','url':'https://sub.test/2'},
            'c':{'.type':'node','role':'post','server':'land.test','port':1080,'label':'land'}}
        with tempfile.TemporaryDirectory() as d, patch.object(sub,'fetch',return_value='socks5://192.0.2.1:1000#Shared'):
            pools,t,staged,_=sub.collect(cfg,Path(d),True)
            cfg['main']['post_id']=next(n['_id'] for n in pools['post'] if n['_original']=='land')
            c=p.build(cfg['main'],pools,'x')
            self.assertEqual(len(t),2)
            self.assertEqual(len(set(x['name'] for x in c['proxies'])),4)
            self.assertEqual(c['proxies'][-1]['dialer-proxy'],'MAIN')

if __name__=='__main__':unittest.main()
