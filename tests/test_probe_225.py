"""Manual latency actions, incremental role results and loopback-only live service."""
import fcntl
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import test_chain as fixture
import monitor
import service
import standalone
import subscriptions
from app_meta import runtime_name


class Endpoint(fixture.Endpoint):
    def do_HEAD(self):
        time.sleep(.012)  # Keep the local fixture above Mihomo's integer ms floor.
        super().do_HEAD()


class Probe(unittest.TestCase):
    serve=fixture.ChainTest.serve
    live_echo=fixture.ChainTest.live_echo

    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.main={'test_url':'https://127.0.0.1:9443/204','transparent':'0',
                   'bootstrap_dns':'192.0.2.1','main_mode':'fixed','probe_timeout':'15'}
        self.cfg={'main':self.main}
        for i,name in enumerate(('fixed','landing','other','unavailable')):
            self.cfg[name]={'.type':'node','label':name,'server':fixture.LO,'port':10000+i,
                            'username':name,'password':'pass12345'}
        self.enterContext(patch.multiple(service,RUN=self.root,CACHE=self.root,CORE=fixture.CORE,
                          LOCK=self.root/'supervisor.lock',STATUS=self.root/'status.json'))
        self.enterContext(patch.object(service,'settings',return_value=self.cfg))
        self.enterContext(patch.object(service,'main_config',return_value=self.main))
        self.enterContext(patch.object(service.firewall,'active',return_value=False))
        self.firewall=self.enterContext(patch.object(service.firewall,'apply',side_effect=AssertionError()))
        self.enterContext(patch.object(subscriptions,'fetch',side_effect=AssertionError()))

    def active(self):
        handle=self.enterContext(service.LOCK.open('a'))
        fcntl.flock(handle,fcntl.LOCK_EX)
        pools,*_=subscriptions.collect(self.cfg,self.root,catalog=True)
        self.ids={n['_original']:n['_id'] for n in pools['main']}
        self.main.update(main_id=self.ids['fixed'],post='1',post_id=self.ids['landing'])
        s=self.s=service.Supervisor()
        s.active_settings=self.cfg
        s.config=service.build(s.main,pools,s.token)
        s.child=Mock()
        s.mode='live'
        s.next_sample=s.next_update=s.next_health=s.next_media=float('inf')
        s.state.update(running=True,healthy=True,diagnostic_run='live',
                       nodes=[dict(name=p['name'],alive=None,delay=0) for p in s.config['proxies']],
                       groups=[dict(name=role,now=p['name'],delay=0)
                               for role,p in zip(('MAIN','POST'),s.config['proxies'])])
        service.save_state(s.state)
        return s

    def tick(self):
        self.s.tick()
        service.save_state(self.s.state)
        return self.s.state.get('probe') or {}

    def done(self,check):
        end=time.monotonic()+10
        while time.monotonic()<end:
            status=self.tick()
            if status.get('check_id')==check and not status.get('running'):
                self.assertNotIn('test',self.s.jobs)
                return status
            time.sleep(.01)
        self.fail(str(self.s.state.get('probe')))

    def nodes(self):
        page=service.catalog({})
        self.assertNotIn('pass12345',json.dumps(page))
        return {n['name']:n for n in page['nodes']}

    def test_manual_request_queued_coalesced_and_visible_before_completion(self):
        s=self.active()
        s.jobs['switch']=time.monotonic()
        check=service.action('probe')['check_id']
        self.assertEqual(service.action('probe')['check_id'],check)
        self.assertTrue(self.tick()['running'])
        self.assertEqual(service.action('probe')['check_id'],check)
        self.assertTrue((self.root/'probe').exists())
        del s.jobs['switch']
        ready=threading.Event()
        resume=threading.Event()
        def supplement(svc,main,nodes,cancelled,measure):
            self.assertEqual([n['_id'] for n in nodes],[self.ids['other'],self.ids['unavailable']])
            ready.set()
            resume.wait(4)
            cfg,ids,url=standalone.config(main,{'main':nodes},'other',11111)
            measure('other',dict(cfg,**{'proxy-groups':[{'url':url}]}),11111,ids)
        def fake(token,endpoint,**kw):
            self.assertIn('/delay?',endpoint)
            if 'POST_' in endpoint:raise monitor.APIError(503)
            return dict(delay=23 if token==s.token else 71)
        with patch.object(monitor,'api',side_effect=fake) as api,patch.object(standalone,'isolated',supplement):
            self.tick()
            try:
                self.assertTrue(ready.wait(2),s.state.get('probe'))
                state=self.tick()
                self.assertTrue(state['running'])
                self.assertEqual((state['check_id'],state['done'],state['total']),(check,2,4))
                self.assertEqual(s.state['groups'][0]['delay'],23)
                self.assertNotIn('samples',state)
                self.assertEqual(service.action('probe')['check_id'],check)
                self.assertFalse((self.root/'probe').exists())
                # A concurrent /proxies sample has no timing yet. A failed
                # response must not leave the old successful value on screen.
                service.atomic(self.root/'measurements.json',json.dumps({
                    self.ids['fixed']:dict(paths={'main':dict(delay=0,alive=None,history=[])}),
                    self.ids['landing']:dict(paths={'post':dict(delay=12,alive=True,history=[12])})}))
                fields=self.nodes()
                self.assertEqual(fields['fixed']['paths']['main']['delay'],23)
                self.assertEqual(fields['landing']['paths']['post']['delay'],0)
                self.assertIn('503',fields['landing']['paths']['post']['error'])
            finally:resume.set()
            result=self.done(check)
            self.assertEqual((result['ok'],result['failed'],result['total']),(3,1,4))
            self.assertEqual(api.call_count,4)
        fields=self.nodes()
        self.assertEqual(fields['other']['independent']['delay'],71)
        self.assertEqual(fields['other']['paths'],{})
        self.assertNotIn('independent',fields['landing'])
        self.assertEqual(s.next_health,float('inf'))
        self.assertEqual(s.next_media,float('inf'))
        s.child.terminate.assert_not_called()
        self.firewall.assert_not_called()
        # The newer passive sample takes precedence. A previous chain's
        # values cannot be recycled as another diagnostic run's results.
        service.atomic(self.root/'measurements.json',json.dumps({
            self.ids['fixed']:dict(paths={'main':dict(delay=32,alive=True,history=[32],stamp=time.time()+1)})}))
        self.assertEqual(self.nodes()['fixed']['paths']['main']['delay'],32)
        service.save_state(dict(s.state,diagnostic_run='different'))
        self.assertEqual(self.nodes()['landing']['paths'],{})
        self.assertNotEqual(service.action('probe')['check_id'],check)

    def test_single_session_yields_and_strict_timeout_is_scoped(self):
        s=self.active()
        s.main['strict_exit']='1'
        s.capacity=Mock(limits={'plan':dict(sessions=1)},quiet=False,reserve=0)
        s.jobs['health']=time.monotonic()
        check=service.action('probe')['check_id']
        first=threading.Event()
        def fake(*a,**kw):
            self.assertTrue(s.probe_busy.is_set())
            self.assertIn('timeout=5000',a[1])
            s.probe_pause.set()
            first.set()
            return dict(delay=14)
        with patch.object(monitor,'api',side_effect=fake) as api,patch.object(standalone,'isolated',side_effect=AssertionError()) as extra:
            self.tick()
            self.assertTrue(s.probe_pause.is_set())
            self.assertFalse(first.wait(.15))
            del s.jobs['health']
            s.probe_pause.clear()
            self.assertTrue(first.wait(2))
            time.sleep(.15)
            self.assertFalse(s.probe_busy.is_set())
            self.assertEqual(api.call_count,1)
            s.capacity.quiet=True
            result=self.done(check)
            self.assertTrue(result['error'])
            self.assertEqual((result['workers'],result['done']),(1,1))
            self.assertEqual(self.nodes()['fixed']['paths']['main']['delay'],14)
            extra.assert_not_called()
        self.assertEqual(s.main['probe_timeout'],'15')
        self.assertTrue(self.done(service.action('probe')['check_id'])['error'])

    def test_all_loaded_excludes_supplement_and_stale_progress(self):
        del self.cfg['unavailable']
        s=self.active()
        # A custom selector pinned without a graph reload still contains
        # an alternative, and that leaf has a real main-stage path.
        pools,*_=subscriptions.collect(self.cfg,self.root,catalog=True)
        pools['main']=[n for n in pools['main'] if n['_original']!='landing']
        s.loaded_config=service.build(dict(self.main,main_mode='auto',main_switch_policy='custom'),pools,s.token)
        check=service.action('probe')['check_id']
        with patch.object(monitor,'api',return_value=dict(delay=19)) as api,patch.object(standalone,'isolated') as extra:
            self.assertEqual(self.done(check)['ok'],3)
            self.assertEqual(self.nodes()['other']['paths']['main']['delay'],19)
            s.messages.put((s.serial,'probe-progress',dict(check_id=check,running=True),None))
            s.messages.put((s.serial,'probe-progress',dict(check_id='older',running=True),None))
            self.assertFalse(self.tick()['running'])
            self.assertEqual(api.call_count,3)
            self.assertTrue(all('timeout=15000' in call.args[1] for call in api.call_args_list))
            self.assertEqual(s.state['probe']['check_id'],check)
            extra.assert_not_called()

    def test_lean_router_without_datetime_has_readable_paths(self):
        s=self.active()
        first=runtime_name('main',self.ids['fixed'])
        snapshot={first:dict(alive=True,history=[dict(delay=27,time='2026-03-12T12:34:56.789Z')]),
                  'MAIN':dict(now=first)}
        with patch.object(monitor,'api',return_value=dict(proxies=snapshot)):
            summary,_=monitor.paths(s.token,s.config,{first:dict(id='one')})
            self.assertGreater(summary['measurements']['one']['stamp'],0)
            with patch.dict(sys.modules,{'datetime':None}):
                summary,_=monitor.paths(s.token,s.config,{first:dict(id='one')})
                self.assertEqual(summary['groups'][0]['delay'],27)
                self.assertNotIn('stamp',summary['measurements']['one'])

    def test_offline_results_are_incremental_and_never_claim_a_role(self):
        check='offline'
        captures=[]
        def isolated(svc,main,nodes,cancelled,measure):
            cfg,ids,url=standalone.config(main,{'main':nodes},'independent',11111)
            measure('independent',dict(cfg,**{'proxy-groups':[{'url':url}]}),11111,ids)
        def record(value):
            captures.append((value['done'],sum(bool(n.get('independent')) for n in self.nodes().values())))
        with patch.object(standalone,'isolated',isolated),patch.object(monitor,'api',return_value=dict(delay=46)):
            status=standalone.batch(service,check,self.cfg,1,record,lambda:False)
        self.assertEqual((status['check_id'],status['ok'],status['error']),(check,4,False))
        self.assertIn((1,1),captures)
        self.assertEqual(captures[-1],(4,4))
        self.assertTrue(all(row['paths']=={} and row['independent']['delay']==46 for row in self.nodes().values()))

    def test_offline_probe_id_and_error(self):
        self.assertFalse(service.action('probe')['ok'])
        with patch.object(standalone.subprocess,'Popen'):
            check=service.action('standalone_probe')['check_id']
        with (service.RUN/'standalone.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            self.assertEqual(service.action('standalone_probe')['check_id'],check)
            with patch.object(service,'verify',return_value=False),patch.object(standalone.signal,'signal'):
                standalone.run(service)
            result=standalone.state(service)
            self.assertEqual(result['check_id'],check)
            self.assertFalse(result['running'])
            self.assertTrue(result['error'])
            self.assertIn('校验',result['message'])

    @unittest.skipUnless(fixture.CORE.is_file(),'Set M_CORE to run loopback tests')
    def test_real_core_fixed_chain_plus_unloaded_nodes_keep_live_connection(self):
        crt,key=self.root/'cert.pem',self.root/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,
                        '-out',crt,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1'],
                       check=True,capture_output=True)
        self.enterContext(patch.dict(os.environ,{'SSL_CERT_FILE':str(crt)}))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt,key)
        endpoint=self.serve(Endpoint,ctx).server_address
        echo=self.serve(fixture.Endpoint).server_address
        events,hops=[],{}
        for name in ('fixed','landing','other','unavailable'):
            p=self.serve(fixture.Proxy)
            p.events,p.role,p.allow=events,name,{}
            self.cfg[name]['port']=p.server_address[1]
            hops[name]=p
        landing=hops['landing'].server_address
        hops['fixed'].allow={endpoint:endpoint,landing:landing}
        hops['landing'].allow={endpoint:endpoint,fixture.ECHO:echo}
        hops['other'].allow={endpoint:endpoint}
        used=set(range(17530,17536))
        control,ingress=fixture.spare(used),fixture.spare(used)
        self.main.update(test_url='https://127.0.0.1:%d/test'%endpoint[1],socks_lan='1',
                         socks_port=str(ingress),socks_user='example',socks_pass='example123')
        s=self.active()
        cfg=s.config
        cfg['dns']={'enable':False}
        cfg['external-controller']='127.0.0.1:%d'%control
        for listener in cfg['listeners']:
            listener['listen']=fixture.LO
            if listener['name']!='lan-socks':listener['port']=fixture.spare(used)
        path=self.root/'config.yaml'
        path.write_text(json.dumps(cfg))
        access=monitor.api
        calls=[]
        def local(token,endpoint,*args,**kwargs):
            if token==s.token:kwargs['port']=control
            calls.append((endpoint,args,kwargs))
            return access(token,endpoint,*args,**kwargs)
        with patch.object(monitor,'api',local),subprocess.Popen([fixture.CORE,'-d',self.root,'-f',path],
                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as child:
            try:
                for _ in range(150):
                    try:
                        if local(s.token,'/version'):
                            with socket.create_connection((fixture.LO,ingress),.5):break
                    except OSError:pass
                    if child.poll() is not None:self.fail(child.stdout.read())
                    time.sleep(.03)
                else:self.fail('local controller did not start')
                def live_ids():
                    return {c['id'] for c in local(s.token,'/connections')['connections']
                            if c.get('metadata',{}).get('inboundName')=='lan-socks'}
                with self.live_echo(ingress,fixture.ECHO):
                    opened=live_ids()
                    self.assertEqual(len(opened),1)
                    events.clear()
                    check=service.action('probe')['check_id']
                    result=self.done(check)
                    self.assertEqual((result['done'],result['ok'],result['failed']),(4,3,1),result)
                    self.assertEqual(opened,live_ids())
                    self.assertIsNone(child.poll())
                    self.assertFalse(list(self.root.glob('standalone-*/*')))
                    rows=self.nodes()
                    self.assertGreater(rows['fixed']['paths']['main']['delay'],0)
                    self.assertGreater(rows['landing']['paths']['post']['delay'],0)
                    self.assertGreater(rows['other']['independent']['delay'],0)
                    self.assertFalse(rows['unavailable']['independent']['alive'])
                    self.assertEqual(rows['other']['paths'],{})
                    self.assertTrue(all(not args and 'method' not in kw for _,args,kw in calls))
                    self.assertEqual(sum('/delay?' in endpoint for endpoint,_,_ in calls),4)
                    self.assertIn(('fixed',landing),events)
                    self.assertIn(('landing',endpoint),events)
                    self.assertIn(('other',endpoint),events)
                    self.assertIn(('unavailable',endpoint),events)
                    self.firewall.assert_not_called()
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=3)
                    except subprocess.TimeoutExpired:child.kill();child.wait()


if __name__=='__main__':unittest.main()
