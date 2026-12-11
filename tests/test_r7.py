"""Regional rule precedence and per-stage switch decisions (offline fixtures)."""
import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, Mock
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'root/usr/libexec/iproxy'))
import policy, regional, switching, firewall
from test_r4 import fixture
import subscriptions as sub

class R7(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)
        self.cfg,self.doc=fixture()
        with patch.object(sub,'fetch',return_value=json.dumps(self.doc,ensure_ascii=False)):
            self.pools,_,_,_=sub.collect(self.cfg,self.path,True)
        ids={p['_original']:p['_id'] for p in self.pools['main']}
        self.cfg['main'].update(pre_id=ids['香港自动'],main_id=ids['自动选择'],post_id=ids['落地'])
        self.addCleanup(regional._cidrs.cache_clear)
        p=patch.object(regional,'BASE',ROOT/'root/usr/share/iproxy/regions');p.start();self.addCleanup(p.stop)
    def config(self,**extra):return policy.build(dict(self.cfg['main'],**extra),self.pools,'test')
    def test_region_policy(self):
        c=self.config(region='CN',region_update='0',device_default='proxy',proxy_domains=['example.org'])
        self.assertEqual(set(c['rule-providers']),{'region','region-site'})
        self.assertLess(c['rules'].index('DOMAIN-SUFFIX,example.org,POST'),c['rules'].index('RULE-SET,region-site,DIRECT'))
        self.assertLess(c['rules'].index('RULE-SET,region-site,DIRECT'),c['rules'].index('RULE-SET,region,DIRECT'))
        self.assertFalse(any('DIRECT' in x for x in c['sub-rules']['force']))
        self.assertEqual(set(self.config(region='US')['rule-providers']),{'region'})
        self.assertEqual(set(self.config(region='CN',region_mode='ip')['rule-providers']),{'region'})
        self.assertEqual(self.config(region='none')['rule-providers'],{})
    def test_trusted_provider_seed_and_status(self):
        c=self.config(region='CN');regional.prepare(c,self.path)
        self.assertEqual(c['rule-providers']['region-site']['proxy'],'POST')
        self.assertEqual(c['rule-providers']['region-site']['interval'],86400)
        f=self.path/'cn-site.mrs';b=f.read_bytes()
        self.assertEqual(hashlib.sha1(('blob %d\0'%len(b)).encode()+b).hexdigest(),'f4163ae5c0fe4f6448c4d0f67df91e4e9af4b732')
        self.assertIn('内置抖音',regional.status(dict(region='CN'),c,self.path)['items'][1]['source'])
        f.write_bytes(b'fixture-update');regional.prepare(c,self.path)
        self.assertEqual(f.read_bytes(),b'fixture-update')
        c=self.config(region='CN',region_update='0');regional.prepare(c,self.path);self.assertEqual(f.read_bytes(),b)
    def test_fastpath_eligible_and_locked(self):
        m=dict(region='CN',region_mode='fast',block_quic='1',_clients=[{'id':'192.168.0.8','action':'proxy'},{'id':'192.168.0.9','action':'block'}])
        self.assertTrue(regional.fastpath(m))
        live,_=firewall._plan(m,'live');lock,_=firewall._plan(m,'lock')
        self.assertIn('set region_v4',live);self.assertNotIn('region_v4',lock)
        self.assertIn('chain region_forward',live)
        self.assertIn('udp dport != { 53, 3478-3481, 5349, 19302-19309, 853, 443 } return',live)
        self.assertNotIn('@region_v4',live.split('chain route_proxy {')[1].split('chain ')[0])
        self.assertIn('ip saddr 192.168.0.9 drop',live)
        for extra in (dict(proxy_domains=['foo.test']),dict(block_domains=['foo.test']),dict(domain_whitelist='1'),dict(stream='1'),dict(region='HK'),dict(transparent='0')):
            self.assertFalse(regional.fastpath(dict(m,**extra)))
        self.assertEqual(self.config(region='CN',region_mode='fast')['rule-providers']['region']['type'],'file')
    def test_custom_scope_and_fixed_post(self):
        c=self.config(pre_switch_policy='custom',main_switch_policy='custom',post_switch_policy='custom')
        roles={g['name']:g for g in c['proxy-groups']}
        self.assertEqual(set(roles),{'PRE','MAIN','POST'})
        self.assertEqual((len(roles['PRE']['proxies']),len(roles['MAIN']['proxies']),len(roles['POST']['proxies'])),(2,3,1))
        self.assertTrue(all(roles[r]['type']=='select' for r in ('PRE','MAIN')))
        manager=switching.Manager(dict(self.cfg['main'],pre_switch_policy='custom',main_switch_policy='custom',post_switch_policy='custom'),c,{})
        self.assertEqual(set(manager.roles),{'PRE','MAIN'})
        self.assertTrue(any(p['name'].startswith('IPROXY_MAIN_') for p in c['proxies']))
        self.assertTrue(all(p.get('dialer-proxy')=='PRE' for p in c['proxies'] if p['name'].startswith('IPROXY_MAIN_')))
    def test_trigger_priority_cooldown_and_improvement(self):
        o=switching.options({},'MAIN');ok={'alive':True,'delay':240};bad={'alive':False,'delay':0}
        s,r=switching.plan(o,{},'a',ok,100,False);self.assertEqual(r,'timed')
        s['due']=500
        s,r=switching.plan(o,s,'a',ok,115,False);self.assertEqual(r,'latency')
        s['last']=115
        s,r=switching.plan(o,s,'a',ok,130,True);self.assertEqual(r,'')
        s,r=switching.plan(o,s,'a',bad,145,False);self.assertEqual(r,'')
        s,r=switching.plan(o,s,'a',bad,160,False);self.assertEqual(r,'fault')
        results={'b':{'alive':True,'delay':225},'c':{'alive':True,'delay':150},'d':bad}
        self.assertEqual(switching.choose(o,'latency','a',ok,results,{},85),'c')
        self.assertIsNone(switching.choose(o,'latency','a',ok,results,{'c':{'busy':True}},85))
        self.assertEqual(switching.choose(o,'capacity','a',ok,results,{'a':{'bucket':'same'},'c':{'bucket':'same'}},85),'b')
        post=switching.options({},'POST');self.assertFalse(any(post[k] for k in ('timed','latency','fault','capacity')))
    def test_actual_core_r7_config(self):
        core=Path(os.environ.get('M_CORE','./mihomo')).resolve()
        if not core.is_file():self.skipTest('Set M_CORE')
        c=self.config(region='CN',region_update='0',pre_switch_policy='custom',main_switch_policy='custom',post_switch_policy='custom')
        regional.prepare(c,self.path);f=self.path/'config.yaml';f.write_text(json.dumps(c))
        p=subprocess.run([core,'-d',self.path,'-f',f,'-t'],capture_output=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stdout.decode(errors='replace')+p.stderr.decode(errors='replace'))
    def test_controller_applies_only_verified_candidate(self):
        m=dict(self.cfg['main'],main_switch_policy='custom',main_switch_timed='0',main_switch_failures='1');c=self.config(main_switch_policy='custom')
        a,b,*_=next(g['proxies'] for g in c['proxy-groups'] if g['name']=='MAIN');manager=switching.Manager(m,c,{})
        task=manager.schedule(100,{})
        with patch.object(switching,'current',return_value=a),patch.object(switching,'upstream_signature',return_value={'PRE':('PRE','group','leaf')}),patch.object(switching,'measure',side_effect=[{a:{'alive':False,'delay':0}},{b:{'alive':True,'delay':50}}]):
            result=manager.run('secret',task,2,lambda:False);self.assertEqual(result['destination'],b)
            prefer=Mock();self.assertTrue(manager.finish('secret',result,prefer,105));prefer.assert_called_once_with('MAIN',b)
        with patch.object(switching,'current',return_value=a),patch.object(switching,'upstream_signature',return_value={'PRE':('PRE','group','changed')}):
            prefer=Mock();self.assertFalse(manager.finish('secret',result,prefer,106));prefer.assert_not_called()
    def test_upstream_leaf_signature(self):
        with patch.object(switching.monitor,'api',return_value={'proxies':{'PRE':{'now':'group'},'group':{'now':'leaf'},'leaf':{}}}):
            self.assertEqual(switching.upstream_signature('secret',['PRE']),{'PRE':('PRE','group','leaf')})

if __name__=='__main__':unittest.main()
