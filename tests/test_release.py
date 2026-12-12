"""Consistency and health measurement regression tests for the official release."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

BASE=Path(__file__).resolve().parents[1]
ROOT=BASE/'root'
src=ROOT/'usr/libexec/iproxy'
sys.path.insert(0,str(src))
import app_meta, firewall, monitor, protection, regional, service, subscriptions, telemetry

class Release(unittest.TestCase):
    def test_release_identity(self):
        self.assertEqual(app_meta.VERSION,'2.2.7-r1')
        self.assertEqual(app_meta.USER_AGENT,'iProxy/2.2.7')
        self.assertIn(app_meta.VERSION,(ROOT/'www/luci-static/resources/view/iproxy.js').read_text())
        self.assertEqual((ROOT/'usr/share/iproxy/NOTICE').read_bytes(),(BASE/'NOTICE').read_bytes())
        self.assertIn(app_meta.VERSION,(BASE/'NOTICE').read_text())
        self.assertEqual(str(service.CACHE),'/etc/iproxy/cache')
        self.assertEqual(str(service.RUN),'/var/run/iproxy')
        self.assertEqual(str(service.CORE),'/usr/libexec/iproxy/mihomo')
        self.assertEqual(str(regional.BASE),'/usr/share/iproxy/regions')
        self.assertEqual((ROOT/'etc/config/iproxy').read_bytes(),(ROOT/'usr/share/iproxy/default-config').read_bytes())
        with patch.object(service.subprocess,'check_output',return_value=b'{"values":{"main":{".type":"main"}}}') as check:
            service.settings()
            self.assertEqual(json.loads(check.call_args.args[0][-1]),{'config':'iproxy'})
        with patch.object(service.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stderr=b'')) as call:
            self.assertTrue(service.action('restart')['ok'])
            self.assertEqual(call.call_args.args[0],['/etc/init.d/iproxy','restart'])

    def test_no_superseded_definitions(self):
        for parent in (ROOT,BASE/'controls'):
            for path in parent.rglob('*'):
                if '__pycache__' in path.parts:continue
                self.assertNotIn('istar',str(path.relative_to(BASE)).lower())
                if path.is_file() and path.suffix not in ('.mrs','.pyc'):
                    self.assertNotRegex(path.read_text(),r'(?i)istar|49535452|1230197842|\bR[1-7]_|iProxy/1\.|1\.6\.0-r7|测试候选')
        self.assertFalse((ROOT/'www/luci-static/resources/iproxy/config.js').exists())

    def test_menu_and_permissions(self):
        menu=json.loads((ROOT/'usr/share/luci/menu.d/luci-app-iproxy.json').read_text())
        self.assertEqual(list(menu),['admin/services/iproxy'])
        item=menu['admin/services/iproxy']
        self.assertEqual(item['action'],{'type':'view','path':'iproxy'})
        self.assertEqual(item['depends']['acl'],['luci-app-iproxy'])
        rights=json.loads((ROOT/'usr/share/rpcd/acl.d/luci-app-iproxy.json').read_text())['luci-app-iproxy']
        declared=json.loads(subprocess.check_output(['sh',ROOT/'usr/libexec/rpcd/iproxy','list']))
        allowed=set()
        for level in ('read','write'):
            self.assertEqual(rights[level]['uci'],['iproxy'])
            allowed.update(rights[level]['ubus']['iproxy'])
        self.assertEqual(set(declared),allowed)
        self.assertEqual(set(rights['read']['ubus']['iproxy']),{'catalog','status','logs','interfaces'})
        self.assertIn('reload',rights['write']['ubus']['iproxy'])
        self.assertEqual(len(allowed),18)

    def test_guard_and_routing_names(self):
        self.assertEqual((firewall.TABLE,telemetry.TABLE,firewall.MARK),('iproxy','iproxy_monitor','0x49505258'))
        script,shape=firewall._plan({'lan':'eth0'},'live')
        self.assertIn('table inet iproxy {',script)
        self.assertIn('meta mark set 0x49505258 accept',script)
        self.assertTrue(any(re.fullmatch('iproxy_[0-9a-f]{16}',name) for name in shape))
        self.assertIn('table inet iproxy_monitor {',telemetry.plan('eth0'))
        stale=[dict(priority=17531,fwmark='0x49535452',src='all',table=17531,protocol=193)]
        with patch.object(firewall,'_run',side_effect=[json.dumps(stale),'[]']*2) as call:
            with self.assertRaises(RuntimeError):firewall._route_setup()
            firewall._route_cleanup()
            for c in call.call_args_list:self.assertIn('show',c.args)

    def test_pinned_resource_unchanged_across_rename(self):
        source={'.type':'source','label':'A','url':'https://example.org/sub'}
        row={'server':'node.test','port':1080,'type':'socks5','name':'Pin'}
        fields=['node','source',hashlib.sha256(source['url'].encode()).hexdigest(),'A','Pin','socks5','node.test',1080,None,None,None]
        ident=hashlib.sha256(json.dumps(fields,ensure_ascii=False).encode()).hexdigest()[:32]
        self.assertEqual(subscriptions.node_id(None,source,row),ident)
        self.assertEqual(app_meta.runtime_name('post',ident),'IPROXY_POST_'+ident)
        self.assertEqual(subscriptions.CACHE_SCHEMA,5)

    def test_http_agent(self):
        with patch.object(subscriptions.urllib.request,'build_opener') as opener:
            resp=opener.return_value.open.return_value.__enter__.return_value
            resp.headers={};resp.read.return_value=b'abc'
            subscriptions.fetch('https://example.org/sub')
            req=opener.return_value.open.call_args.args[0]
            self.assertEqual(req.get_header('User-agent'),'mihomo/1.19.34 iProxy/2.2.7')

    def test_internal_probe_name_maps_back_to_catalog(self):
        cfg={'main':{'.type':'main'},'a':{'.type':'node','server':'192.0.2.2','port':1080,'label':'AA'}}
        with tempfile.TemporaryDirectory() as path:
            base=Path(path)
            pools,*_=subscriptions.collect(cfg,base,catalog=True)
            probe=pools['post'][0]['name']
            st=base/'status.json';st.write_text(json.dumps(dict(running=True,probe=dict(errors={probe:'timeout'}))))
            with patch.multiple(service,CACHE=base,RUN=base,STATUS=st),patch.object(service,'settings',return_value=cfg),patch.object(service,'busy',return_value=True):
                page=service.catalog({})
            self.assertEqual(page['nodes'][0]['paths']['post']['error'],'timeout')

class Health(unittest.TestCase):
    def test_percentiles_rollover_and_jitter(self):
        w=service.HealthWindow()
        for i in range(1,22):
            data=dict(ttfb_ms=10*i,wait_ms=4.5)
            w.record(data,False)
            if i==1:self.assertIsNone(data['jitter_ms'])
        self.assertEqual(data['window'],dict(count=20,p50_ms=115,p95_ms=200,spread_ms=85,fallback=False,wait_ms=4.5))
        self.assertEqual(data['jitter_ms'],10)
        self.assertEqual(len(w.samples),20)
        w.record(data,True)
        self.assertEqual(data['window']['count'],1)
        self.assertTrue(data['window']['fallback'])
        self.assertIsNone(data['jitter_ms'])
        w.record(data,False)
        self.assertEqual(data['window']['count'],1)

    def test_failures_and_restarts_clear_samples(self):
        with patch.object(service,'main_config',return_value={}),patch.object(firewall,'active',return_value=True):
            obj=service.Supervisor()
        obj.announce=Mock();obj.job=Mock();obj.start_probe=Mock()
        def success():
            obj.result('health',dict(ttfb_ms=80,tls_ms=30,wait_ms=4,checks={'https':{'ok':True}}),None)
            return obj.state['metrics']['window']['count']
        with patch.object(firewall,'apply'),patch.object(firewall,'intact',return_value=True):
            self.assertEqual((success(),success()),(1,2))
            obj.result('health',None,TimeoutError())
            self.assertNotIn('window',obj.state['metrics'])
            self.assertEqual(success(),1)
            with tempfile.TemporaryDirectory() as d,patch.multiple(service,RUN=Path(d),PID=Path(d)/'pid'):
                obj.terminate()
                self.assertFalse(obj.window.samples)

if __name__=='__main__':unittest.main()
