"""Exercise the installed supervisor contract, with no router or Internet access."""
import copy
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch, Mock

import test_hotapply as hot
import test_chain as fixture
import exit_guard
import exitip
import service
import hotapply
import monitor
import switching
import capacity


class Session(unittest.TestCase):
    def setUp(self):
        run=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (run/'cache').mkdir()
        self.enterContext(patch.multiple(service,RUN=run,CACHE=run/'cache',STATUS=run/'status.json',
                                         PID=run/'pid',LOCK=run/'supervisor.lock',verify=lambda:True,
                                         listening=lambda cfg:True))
        main=hot.options(transparent='1', strict_exit='1')
        self.enterContext(patch.object(service,'main_config',return_value=main))
        self.enterContext(patch.object(service.firewall,'active',return_value=True))
        self.enterContext(patch.object(service.firewall,'intact',return_value=True))
        self.fw=self.enterContext(patch.object(service.firewall,'apply'))
        self.s=s=service.Supervisor()
        s.child=Mock(pid=318)
        s.child.poll.return_value=None
        s.state.update(running=True,healthy=True,diagnostic_run='old',groups=[dict(name=r.upper(),now=r+'A') for r in ('pre','main','post')])
        s.active_settings={'main':main}
        s.core_started_wall=100
        s.last=(1,2,3,{}, {})
        s.job=Mock()
        s.mode='live'
        s.config=s.loaded_config=service.build(main,hot.pools(lambda n:1080),s.token)
        s.strict=exit_guard.Guard('8.8.8.8')
        s.strict.observe(s.strict_route(),dict(ok=True,geo={'ip':'8.8.8.8'}))
        self.assertTrue(s.strict_status())

    def request(self,**change):
        s=self.s
        cfg=dict(main=dict(s.main,**change))
        s.reload(cfg=cfg)
        self.assertIs(s.job.call_args.args[1],service.candidate)
        self.assertEqual(s.job.call_args.args[2],cfg)
        s.jobs['config']=0
        s.reload(cfg=copy.deepcopy(cfg))
        s.job.assert_called_once()
        s.jobs.pop('config')
        return cfg

    def candidate(self,cfg):
        config=service.build(cfg['main'],hot.pools(lambda n:1080),self.s.token)
        return config,[],{},set(),{},capacity.Manager(cfg,{},config)

    def test_ordinary_manual_selector_preserves_uptime_and_clears_old_observations(self):
        s=self.s
        s.main['strict_exit']='0'
        s.connected_wall=102
        s.state.update(exit_ip={'ok':True},request_latency={'ttfb_ms':8})
        cfg=self.request(main_mode='fixed',main_id='mainB')
        with patch.object(service.hotapply,'apply',return_value='selector'):
            s.accepted(self.candidate(cfg))
        self.assertTrue(s.state['healthy'] and s.exit_wait_paths)
        self.assertEqual(s.state['connected_at'],102)
        self.assertEqual(s.state['apply_mode'],'selector')
        self.assertNotIn('exit_ip',s.state)
        self.assertNotIn('request_latency',s.state)
        self.assertEqual(s.next_health,0)
        self.fw.assert_not_called()

    def test_strict_lock_and_close_before_selector_then_wait_for_rechecks(self):
        s=self.s
        cfg=self.request(main_mode='fixed',main_id='mainB')
        ordered=[]
        self.fw.side_effect=lambda m,mode:ordered.append(mode)
        def closed(token,endpoint,method,**kw):
            self.assertEqual((endpoint,method),('/connections','DELETE'))
            ordered.append('close')
        def change(*args,**kw):
            self.assertEqual(s.mode,'lock')
            self.assertTrue(s.state['strict_exit']['blocked'])
            ordered.append('selector')
            return 'selector'
        old=s.config
        with patch.object(monitor,'api',closed),patch.object(hotapply,'apply',change):
            s.accepted(self.candidate(cfg))
        self.assertEqual(ordered,['lock','close','selector'])
        self.assertIs(s.loaded_config,old)
        self.assertEqual(s.active_settings,cfg)
        self.assertEqual(s.state['core_started_at'],100)
        self.assertTrue(s.exit_wait_paths and s.state['strict_exit']['blocked'])
        self.assertFalse(s.state['healthy'])
        self.assertEqual(s.last[2],3)
        self.assertNotEqual(s.state['diagnostic_run'],'old')
        self.assertNotIn('MAIN',s.switcher.roles)
        self.assertEqual(s.config,json.loads((service.RUN/'config.yaml').read_text()))
        self.assertNotIn('exit_ip',s.state)
        s.reload(cfg=cfg)
        s.job.assert_called_once()
        s.child.terminate.assert_not_called()

    def test_failed_readback_locks_before_restart(self):
        s=self.s
        cfg=self.request(main_mode='fixed',main_id='mainB')
        old=s.child
        token=s.token
        def restart():
            self.assertEqual(s.mode,'lock')
            self.assertIsNone(s.child)
            self.assertNotEqual(token,s.token)
            self.assertEqual(s.config['secret'],s.token)
        with patch.object(monitor,'api'),patch.object(hotapply,'apply',side_effect=hotapply.HotApplyError()),patch.object(s,'launch',side_effect=restart) as launch:
            s.accepted(self.candidate(cfg))
        launch.assert_called_once()
        old.terminate.assert_called_once()
        self.assertEqual(s.state['apply_mode'],'fallback')
        self.assertFalse(s.state['healthy'])

    def test_scheduler_only_replaces_old_manager_not_core(self):
        s=self.s
        s.switcher=s.switch_owner=switching.Manager(s.main,s.config,{})
        cfg=self.request(main_switch_latency='0')
        s.accepted(self.candidate(cfg))
        self.assertFalse(s.switcher.roles['MAIN'][0]['latency'])
        self.assertIsNot(s.switcher,s.switch_owner)
        with patch.object(s.switcher,'finish') as finish:
            s.result('switch',{'role':'MAIN'},None)
            finish.assert_not_called()
        s.child.terminate.assert_not_called()
        self.assertEqual(s.state['apply_mode'],'unchanged')

    def test_rapid_save_only_applies_latest_candidate(self):
        s=self.s
        prior=self.request(main_mode='fixed',main_id='mainB')
        latest={'main':dict(s.main,main_mode='fixed',main_id='mainA')}
        s.jobs['config']=0
        s.reload(cfg=latest)
        s.jobs.clear()
        handle=Mock()
        with patch.object(service,'settings',return_value=latest),patch.object(s,'accepted') as accepted:
            s.result('config',(handle,self.candidate(prior)),None)
            accepted.assert_not_called()
        handle.close.assert_called_once()
        self.assertEqual(s.pending_settings,latest)
        self.assertEqual(s.job.call_count,2)
        s.child.terminate.assert_not_called()

    def test_guard_does_not_accept_non_public_or_scoped_addresses(self):
        for address in ('0.0.0.0','192.168.1.1','224.0.0.1','ff02::1','2001:4860:4860::8888%eth0','::1',''):
            self.assertIsNone(exit_guard.public_ip(address))

    def test_reload_rpc_requires_supervisor_and_only_writes_a_marker(self):
        with patch.object(service,'busy',return_value=False):
            self.assertFalse(service.action('reload')['ok'])
        with patch.object(service,'busy',return_value=True):
            self.assertTrue(service.action('reload')['ok'])
        self.assertTrue((service.RUN/'reload').exists())
        self.assertFalse((service.RUN/'restart-core').exists())


class LocalSite(fixture.Endpoint):
    def do_GET(self):
        if self.path=='/'+self.server.exit_ip+'/json':
            self.server.lookup_path=self.path
            body=json.dumps({'ip':self.server.exit_ip,'city':'Fixture City','loc':'40.5,-74.5'}).encode()
        elif self.path=='/geoip':
            self.server.geo_attempts=getattr(self.server,'geo_attempts',0)+1
            if getattr(self.server,'transient',False):
                self.server.transient=False
                self.send_response(503)
                self.send_header('Content-Length','0')
                self.end_headers()
                return
            body=json.dumps({'ip':self.server.exit_ip}).encode()
        else:
            return super().do_GET()
        self.send_response(200)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(fixture.CORE.is_file(),'Set M_CORE for the local supervisor test')
class RealSupervisor(unittest.TestCase):
    """Use actual 3-hop SOCKS, HTTPS and DNS with fixture ports and a mock firewall."""
    @classmethod
    def setUpClass(cls):
        hot.HotApplyLive.setUpClass()
        cls.addClassCleanup(hot.HotApplyLive.doClassCleanups)

    def test_locked_ip_then_health_then_hot_change_and_new_approval(self):
        core=hot.HotApplyLive()
        self.addCleanup(core.doCleanups)
        core.setUp()
        site=core.serve(LocalSite, core.tls)
        site.exit_ip='8.8.8.8'
        for hop in core.hops.values():
            hop.allow[site.server_address]=site.server_address
        self.enterContext(patch.dict(os.environ,{'SSL_CERT_FILE':str(core.crt)}))
        host='127.0.0.1:%d'%site.server_address[1]
        self.enterContext(patch.object(exitip,'HOST',host))
        original=monitor.request_via
        def client(port,url,*args,**kw):
            self.assertEqual(port,17532)
            if url.startswith('https://ipinfo.io/'):
                self.assertEqual(url,'https://ipinfo.io/'+site.exit_ip+'/json')
                url=url.replace('https://ipinfo.io/','https://'+host+'/')
            self.assertTrue(url.startswith('https://'+host+'/'))
            return original(core.health,url,*args,**kw)
        self.enterContext(patch.object(monitor,'request_via',client))
        class TestSocket(socket.socket):
            def connect(self,addr):
                if addr==('127.0.0.1',17530):addr=('127.0.0.1',core.dns_port)
                return super().connect(addr)
        local_socket=Mock(wraps=socket,socket=TestSocket,AF_INET=socket.AF_INET,SOCK_DGRAM=socket.SOCK_DGRAM)
        self.enterContext(patch.object(monitor,'socket',local_socket))
        run=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (run/'cache').mkdir()
        main=dict(core.main,strict_exit='1',transparent='1')
        # The core fixture binds only to loopback. No TPROXY or LAN rules here.
        self.enterContext(patch.multiple(service,RUN=run,CACHE=run/'cache',STATUS=run/'status.json',
            main_config=lambda:main,listening=lambda cfg:True,verify=lambda:True))
        self.enterContext(patch.object(service.firewall,'active',return_value=True))
        self.enterContext(patch.object(service.firewall,'intact',return_value=True))
        applied=self.enterContext(patch.object(service.firewall,'apply'))
        s=service.Supervisor()
        s.exit_detector=None
        s.child=core.proc
        s.config=s.loaded_config=core.cfg
        s.token=core.token
        s.state.update(running=True,healthy=False,diagnostic_run='start')
        s.active_settings={'main':main}
        s.core_started_wall=1024
        s.job=Mock()
        def check(path,domain):
            s.path_job_epoch=s.path_epoch
            s.result('paths',monitor.paths(s.token,s.config),None)
            self.assertTrue(s.strict_route())
            self.assertTrue(s.strict_gate())
            s.auto_exit()
            self.assertEqual(s.job.call_args.args[0],'exitip_auto')
            value=s.job.call_args.args[1]()
            s.result('exitip_auto',value,None)
            self.assertEqual(s.state['exit_ip']['geo']['ip'],site.exit_ip)
            self.assertIn((path,site.server_address),core.events)
            self.assertTrue(s.state['strict_exit']['blocked'])
            self.assertEqual(s.mode,'lock')
            s.latency_job_epoch=s.latency_epoch
            s.dns_sample_epoch=s.dns_quality.epoch
            s.result('health',monitor.probe('https://'+host+'/health',domain,4),None)
            self.assertTrue(s.state['healthy'])
            self.assertTrue(s.state['strict_exit']['blocked'])
            self.assertEqual(s.mode,'lock')
        check('postA','offline.test')
        token=s.strict.challenge
        self.assertTrue(s.strict_confirm(token))
        s.result('health',monitor.probe('https://'+host+'/health','offline.test',4),None)
        self.assertEqual(s.mode,'live')
        # An explicit address lookup goes through the real three SOCKS hops.
        core.events.clear()
        s.auto_ipinfo()
        self.assertEqual(s.job.call_args.args[0],'ipinfo')
        s.result('ipinfo',s.job.call_args.args[1](),None)
        self.assertEqual(site.lookup_path,'/8.8.8.8/json')
        self.assertEqual(s.state['ipinfo']['source'],'IPinfo.io')
        self.assertEqual(s.state['ipinfo']['lat'],40.5)
        self.assertIn(('postA',site.server_address),core.events)
        # A temporary HTTP 503 followed by a valid renewal uses the same PID
        # and must not touch the forwarder's firewall.
        first=site.geo_attempts
        site.transient=True
        s.exit_request='retry'
        s.auto_exit()
        self.assertEqual(s.job.call_args.args[0],'exitip_auto')
        s.result('exitip_auto',s.job.call_args.args[1](),None)
        self.assertEqual(site.geo_attempts,first+2)
        self.assertFalse(s.state['strict_exit']['blocked'])
        self.assertEqual(s.mode,'live')
        self.assertEqual(s.child.pid,core.pid)
        self.assertEqual([c.args[1] for c in applied.call_args_list],['live'])
        core.main.update(post_mode='fixed',post_id='postB')
        next_settings={'main':dict(main,post_mode='fixed',post_id='postB')}
        s.reload(cfg=next_settings)
        after=core.build()
        s.accepted((after,[],{},set(),{},capacity.Manager(next_settings,{},after)))
        self.assertEqual(s.state['apply_mode'],'selector')
        self.assertEqual((core.pid,s.state['core_started_at']),(s.child.pid,1024))
        site.exit_ip='9.9.9.9'
        core.events.clear()
        check('postB','channel.test')
        self.assertIn(('postB',core.doh),core.events)
        self.assertFalse(s.strict_confirm(token))
        self.assertEqual(s.state['strict_exit']['approved'],'8.8.8.8')
        self.assertEqual(s.state['strict_exit']['current'],'9.9.9.9')
        self.assertEqual([c.args[1] for c in applied.call_args_list],['live','lock'])
        self.assertTrue(s.strict_confirm(s.strict.challenge))
        self.assertIsNone(s.child.poll())


if __name__=='__main__':unittest.main()
