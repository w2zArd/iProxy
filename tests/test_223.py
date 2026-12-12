"""2.2.3 targeted tests, local fixtures only. Kernel transitions are mocked."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import service,exit_guard,observability,firewall,policy,monitor

A='8.8.8.8';B='9.9.9.9'
def ok(ip):return dict(ok=True,geo=dict(ip=ip),stamp=10)

class Strict(unittest.TestCase):
    def test_first_and_changed_exit_require_confirmation(self):
        g=exit_guard.Guard();r=('route',);save=Mock()
        g.observe(r,ok(A),now=100);self.assertFalse(g.allowed(r,60,101));first=g.challenge
        self.assertFalse(g.approve('wrong',r,60,save,101));save.assert_not_called()
        self.assertTrue(g.approve(first,r,60,save,101));save.assert_called_once_with(A)
        self.assertTrue(g.allowed(r,60,102))
        g.observe(r,ok(B),now=103);self.assertFalse(g.allowed(r,60,104));self.assertEqual(g.status(r,60,104)['approved'],A)
        self.assertFalse(g.approve(first,r,60,save,104));self.assertTrue(g.approve(g.challenge,r,60,save,104))
        self.assertTrue(g.allowed(r,60,104));self.assertEqual(g.approved,B)
    def test_failure_and_expiry(self):
        g=exit_guard.Guard(A);g.observe('r',ok(A),now=10);self.assertTrue(g.allowed('r',60,11))
        self.assertFalse(g.allowed('other',60,11));self.assertFalse(g.allowed('r',60,71))
        g.observe('r',dict(ok=False),now=12);self.assertFalse(g.allowed('r',60,13));self.assertIsNone(g.challenge)
        self.assertFalse(g.approve('x','r',60,Mock(),13))
        g.observe('r',ok('127.0.0.1'),now=14);self.assertIsNone(g.current)
    def test_persist_error_does_not_confirm(self):
        g=exit_guard.Guard(A);g.observe('r',ok(B),now=1)
        with self.assertRaises(OSError):g.approve(g.challenge,'r',60,Mock(side_effect=OSError()),2)
        self.assertFalse(g.allowed('r',60,2));self.assertEqual(g.approved,A)
    def test_strict_kernel_lock_requires_transparent_and_guard(self):
        for m in (dict(transparent='0'),dict(kill_switch='0'),dict(stream='1')):
            m['strict_exit']='1';m['bootstrap_dns']='192.0.2.1'
            with self.assertRaises(policy.ConfigError):policy.build(m,{},'x')
        script,shape=firewall._plan(dict(strict_exit='1',transparent='0',kill_switch='0',lan='eth0',lan_access='0'),'lock')
        self.assertIn('guard',shape);self.assertIn('iifname "eth0" drop',script)
        self.assertNotIn('tproxy to',script)
    def test_supervisor_rejects_stale_challenges_and_locks(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);cache=root/'cache';cache.mkdir()
            with patch.multiple(service,CACHE=cache,RUN=root,STATUS=root/'status.json'),patch.object(service,'main_config',return_value={'strict_exit':'1'}),patch.object(firewall,'active',return_value=True),patch.object(firewall,'intact',return_value=True),patch.object(firewall,'apply') as apply:
                s=service.Supervisor();s.config={'proxies':[{'name':'m'},{'name':'p'}],'proxy-groups':[{'name':'MAIN','type':'select','proxies':['m']},{'name':'POST','type':'select','proxies':['p']}]}
                s.state.update(running=True,healthy=True,diagnostic_run='run',groups=[{'name':'MAIN','now':'m'},{'name':'POST','now':'p'}]);s.job=Mock();s.mode='live'
                gate=s.strict_gate();route=s.strict_route();self.assertIsNotNone(route)
                self.assertFalse(s.strict_status());apply.assert_called_with(s.main,'lock')
                gate.observe(route,ok(A));s.strict_status();token=gate.challenge
                s.jobs['exitip_auto']=1;self.assertFalse(s.strict_confirm(token));s.jobs.clear()
                self.assertTrue(s.strict_confirm(token));self.assertEqual(json.loads((root/'approved-exit.json').read_text())['ip'],A)
                self.assertTrue(s.strict_status());s.mode='live'
                gate.observe(route,ok(B));self.assertFalse(s.strict_status());token=gate.challenge
                s.exit_wait_paths=True;self.assertFalse(s.strict_confirm(token));self.assertFalse(s.strict_status())
    def test_retries_are_required_in_strict_mode(self):
        with patch.object(service,'main_config',return_value={'strict_exit':'1','exit_retry':'0','exit_retry_seconds':'30'}),patch.object(firewall,'active',return_value=True),patch.object(firewall,'intact',return_value=True):
            s=service.Supervisor();s.strict=exit_guard.Guard(A);s.schedule_exit_retry({'ok':False});self.assertEqual(s.state['exit_ip']['retry_seconds'],30);self.assertTrue(s.state['strict_exit']['blocked'])

class Monitoring(unittest.TestCase):
    def test_history_exact_reason_and_observed_fallback(self):
        h=observability.History();g=lambda n:[dict(name='MAIN',now=n,node=n,delay=23)]
        self.assertTrue(h.observe(g('a'),now=1,stamp=1));self.assertFalse(h.rows)
        h.mark('MAIN','b','fault',dict(failed=2),now=2);h.observe(g('b'),now=3,stamp=3)
        self.assertEqual(h.rows[-1]['reason'],'fault');self.assertEqual(h.rows[-1]['failed'],2)
        h.mark('MAIN','c','timed',now=4);h.observe(g('d'),now=5,stamp=5);self.assertEqual(h.rows[-1]['reason'],'observed')
    def test_interface_enumeration(self):
        raw=json.dumps([dict(ifname='eth0',flags=['UP'],addr_info=[dict(family='inet',local='192.168.0.2',prefixlen=24)]),dict(ifname='lo')]);
        with patch.object(observability.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout=raw)):
            self.assertEqual(observability.interfaces()['interfaces'],[dict(name='eth0',kind='',up=True,ipv4=['192.168.0.2/24'])])
    def test_health_phase_percentiles_and_reset(self):
        w=service.HealthWindow()
        for i in range(1,22):
            m=dict(ttfb_ms=i*10,connect_ms=i,tls_ms=2*i,wait_ms=7*i);w.record(m,False)
        self.assertEqual(m['phase_window']['tls_ms'],dict(count=20,p50_ms=23,p95_ms=40))
        w.record(m,True);self.assertEqual(m['phase_window']['tls_ms']['count'],1)
        w.clear();self.assertFalse(w.phases['connect_ms'])

if __name__=='__main__':unittest.main()
