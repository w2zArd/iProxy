"""R5 focused regression: import fidelity, stale cache, scoped measurements and passive telemetry."""
import json,os,sys,tempfile,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import subscriptions,monitor,telemetry,standalone,policy

class R5(unittest.TestCase):
    def test_xhttp_import_and_actual_core_config(self):
        node={'name':'fixture','type':'vless','server':'192.0.2.1','port':443,'uuid':'c5aa621b-6056-40ce-8208-0dfb596084e7','tls':True,'network':'xhttp','servername':'example.org','xhttp-opts':{'path':'/fixture','host':'example.org','mode':'auto'},'skip-cert-verify':True,'routing-mark':42,'dialer-proxy':'DIRECT'}
        parsed=subscriptions.parse_document(json.dumps({'proxies':[node]}))[0][0]
        self.assertEqual(parsed['xhttp-opts'],node['xhttp-opts'])
        for key in ('skip-cert-verify','routing-mark','dialer-proxy'):self.assertNotIn(key,parsed)
        parsed.update(_id='a'*32,_kind='node')
        cfg,_,_=standalone.config({}, {'main':[parsed]},'fixture',17655)
        self.assertEqual(cfg['listeners'],[]);self.assertEqual(cfg['rules'],['MATCH,REJECT'])
        self.assertEqual(cfg['external-controller'],'127.0.0.1:17655')
        core=os.environ.get('M_CORE')
        if core:
            with tempfile.TemporaryDirectory() as d:
                f=Path(d)/'config.json';f.write_text(json.dumps(cfg))
                check=subprocess.run([core,'-d',d,'-f',str(f),'-t'],capture_output=True,timeout=10)
                self.assertEqual(check.returncode,0,check.stdout.decode(errors='replace')+check.stderr.decode(errors='replace'))
    def test_stale_cache_refresh(self):
        from hashlib import sha256
        url='https://example.org/feed';cfg={'main':{},'source':{'.type':'source','url':url,'label':'fixture'}}
        n={'name':'fixture','type':'socks5','server':'192.0.2.10','port':1080}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);f=p/(sha256(url.encode()).hexdigest()+'.json');f.write_text(json.dumps({'nodes':[n]}))
            with patch.object(subscriptions,'fetch',return_value=json.dumps({'proxies':[n]})) as fetch:
                _,report,staged,_=subscriptions.collect(cfg,p)
                fetch.assert_called_once_with(url)
                self.assertEqual(json.loads(staged[f])['node_schema'],5)
    def test_traffic_categories_ignore_internal(self):
        cfg={'proxies':[{'name':'proxy'}]}
        def snap(n):return dict(uploadTotal=400,downloadTotal=500,connections=[{'id':'p','metadata':{'inboundName':'gateway'},'chains':['proxy'],'upload':n,'download':n*2},{'id':'d','metadata':{'inboundName':'gateway'},'chains':['DIRECT'],'upload':n,'download':n},{'id':'i','metadata':{'inboundName':'health'},'chains':['proxy'],'upload':999,'download':999}])
        with patch.object(monitor.time,'monotonic',side_effect=[10,12]):
            _,prev=monitor.summarize(snap(10),cfg);r,_=monitor.summarize(snap(30),cfg,prev)
        self.assertEqual(r['categories']['proxy']['connections'],1);self.assertEqual(r['categories']['proxy']['down'],20)
        self.assertEqual(r['categories']['direct']['up'],10)
    def test_probe_error_class(self):
        with patch.object(monitor,'api',side_effect=monitor.APIError(503)):
            result=monitor.retest('fixture',{'proxies':[{'name':'fixture'}],'proxy-groups':[]},1)
        self.assertEqual(result['failed'],1);self.assertIn('503',result['errors']['fixture'])
    def test_observer_parse_and_plan(self):
        rows=[{'rule':{'chain':'observe','comment':k,'expr':[{'counter':{'bytes':v}}]}} for k,v in [('up4',11),('up6',22),('down4',33),('down6',44)]]
        rows.extend([{'set':{'name':'flow4','elem':[1,2]}},{'set':{'name':'flow6','elem':[1]}}])
        self.assertEqual(telemetry.parse(rows),(33,77,3,False))
        text=telemetry.plan('eth0',True,'12345678');self.assertIn('hook forward',text);self.assertNotIn('tproxy',text);self.assertNotIn('drop',text)
