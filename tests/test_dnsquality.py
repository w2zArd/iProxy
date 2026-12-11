"""2.2: policy-preserving cache modes, observation-only statistics and RPC fences."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import bootstrap, dnsquality, dnsdiag, policy, monitor, service


def pools():
    return {r:[dict(name=r,type='socks5',server='192.0.2.1',port=1080)] for r in ('pre','main','post')}


def config(main=None):
    m=dict(pre='1',post='1',post_mode='auto',bootstrap_dns='192.0.2.53',node_dns='192.0.2.54',
           dns_fallback='https://9.9.9.9/dns-query',stream='1',stream_domains=['stream.example.org'])
    m.update(main or {})
    with patch.object(bootstrap,'local_ips',return_value=set()):
        return policy.build(m,pools(),'local-test')


def sample(i,ms,ok=True,timeout=False):
    return dict(stamp=1700000000+i,dns=dict(ok=ok,ms=ms,timeout=timeout))


class Modes(unittest.TestCase):
    def test_no_change_to_routes_guard_dns_bindings_or_bootstrap(self):
        base=config()
        self.assertTrue(dnsquality.binding(base)['ok'])
        for mode,expected in dnsquality.MODES.items():
            for opt in ('0','1'):
                with self.subTest(mode=mode,opt=opt):
                    cfg=config(dict(dns_quality_mode=mode,dns_optimize=opt,dns_consistency='0'))
                    actual=(cfg['dns'].pop('cache-algorithm'),cfg['dns'].pop('cache-max-size'))
                    self.assertEqual(actual,expected if opt=='1' else dnsquality.MODES['balanced'])
                    expected_cfg=copy.deepcopy(base)
                    expected_cfg['dns'].pop('cache-algorithm');expected_cfg['dns'].pop('cache-max-size')
                    self.assertEqual(cfg,expected_cfg)
                    self.assertTrue(dnsquality.binding(cfg)['ok'])

    def test_invalid_settings_fail_closed(self):
        for m in ({'dns_quality_mode':'unknown'},{'dns_quality_mode':[]},{'dns_consistency':'2'},{'dns_optimize':'yes'}):
            with self.assertRaises(policy.ConfigError):config(m)

    def test_binding_checks_ordinary_and_policy(self):
        for key,value in [('nameserver',['https://1.1.1.1/dns-query#DIRECT']),
                          ('fallback',['https://9.9.9.9/dns-query']),
                          ('direct-nameserver',['192.0.2.1']),
                          ('nameserver-policy',{'example.org':['tcp://192.0.2.1']}),
                          ('nameserver',['https://[bad#POST'])]:
            cfg=config();cfg['dns'][key]=value
            self.assertIs(dnsquality.binding(cfg)['ok'],False)
        self.assertIsNone(dnsquality.binding({})['ok'])
        w=dnsquality.Window();w.start({'dns_consistency':'0'},config())
        self.assertIsNone(w.status()['binding']['ok']);self.assertFalse(w.status()['consistency'])


class Samples(unittest.TestCase):
    def test_success_failure_timeout_and_jitter(self):
        w=dnsquality.Window()
        for i,(ms,ok,timeout) in enumerate([(20,True,False),(40,True,False),(500,False,True),(100,True,False),(2,False,False),(0,True,False)]):
            self.assertTrue(w.record(sample(i,ms,ok,timeout),w.epoch))
        s=w.status();self.assertEqual((s['count'],s['success'],s['failed']), (6,4,2))
        self.assertEqual((s['mean_ms'],s['p50_ms'],s['p95_ms'],s['jitter_ms']), (40,30,100,20))
        self.assertEqual((s['timeout_pct'],s['failure_pct']), (16.7,33.3))
        self.assertIsNone(s['cache_hit_pct'])
        self.assertEqual(len(s['samples']),6)

    def test_unknown_missing_samples_and_zero_latency(self):
        w=dnsquality.Window();s=w.status()
        for k in ('mean_ms','p50_ms','p95_ms','jitter_ms','failure_pct','timeout_pct','cache_hit_pct'):
            self.assertIsNone(s[k],k)
        for v in (None,float('nan'),float('inf'),True,-1,'0'):
            self.assertFalse(w.record(sample(1,v),w.epoch))
        self.assertFalse(w.record(dict(dns={'ok':True,'ms':0}),w.epoch))
        self.assertTrue(w.record(sample(1,0),w.epoch))
        self.assertTrue(w.record(sample(2,500,False,None),w.epoch))
        self.assertIsNone(w.status()['timeout_pct']);self.assertEqual(w.status()['mean_ms'],0)

    def test_rollover_and_epoch(self):
        w=dnsquality.Window();w.path_changed([dict(name='POST',now='a')]);old=w.epoch
        for i in range(45):w.record(sample(i,i),old)
        self.assertEqual(w.status()['count'],40);self.assertEqual(w.status()['samples'][0]['ms'],5)
        self.assertFalse(w.path_changed([dict(name='POST',now='a')]))
        self.assertTrue(w.path_changed([dict(name='POST',now='b')]))
        self.assertFalse(w.record(sample(50,3),old));self.assertEqual(w.status()['count'],0)
        w.record(sample(51,3),w.epoch);w.start({},config())
        self.assertEqual(w.status()['count'],0)

    def test_monitor_reports_exact_timeout_class(self):
        with patch.object(monitor,'request_via',return_value=(204,{},b'')),patch.object(monitor,'dns_probe',side_effect=TimeoutError()):
            with self.assertRaises(monitor.ProbeFailure) as cm:monitor.probe('https://example.org')
            self.assertIs(cm.exception.checks['dns']['timeout'],True)
        with patch.object(monitor,'request_via',return_value=(204,{},b'')),patch.object(monitor,'dns_probe',side_effect=monitor.StageError('DNS 返回 SERVFAIL')):
            with self.assertRaises(monitor.ProbeFailure) as cm:monitor.probe('https://example.org')
            self.assertIs(cm.exception.checks['dns']['timeout'],False)

    def test_supervisor_updates_without_extra_jobs_and_resets_on_switch(self):
        with patch.object(service,'main_config',return_value={}),patch.object(service.firewall,'active',return_value=False):
            s=service.Supervisor()
        s.announce=Mock();s.job=Mock();s.start_probe=Mock()
        s.dns_quality.start({},config());s.dns_sample_epoch=s.dns_quality.epoch
        good=dict(ttfb_ms=10,checks=dict(sample(0,7),https={'ok':True}))
        with patch.object(service.firewall,'apply'),patch.object(service.firewall,'intact',return_value=True):
            s.result('health',good,None)
        self.assertEqual(s.state['dns_quality']['count'],1);s.job.assert_not_called()
        with patch.object(monitor,'api') as api:
            s.prefer('MAIN','candidate');api.assert_called_once()
        self.assertEqual(s.state['dns_quality']['count'],0)
        # The previous in-flight health result cannot populate the new window.
        with patch.object(service.firewall,'apply'),patch.object(service.firewall,'intact',return_value=True):
            s.result('health',dict(ttfb_ms=10,checks=dict(sample(1,7),https={'ok':True})),None)
        self.assertEqual(s.state['dns_quality']['count'],0)


class Manual(unittest.TestCase):
    def test_repeat_only_when_healthy_allowed_and_explicit(self):
        original=dict(running=True,healthy=True,diagnostic_run='a',dns_quality=dict(optimize=True,repeat_allowed=True),capacity=dict(items=[],quiet=False))
        for changes,expected in [({},2),({'dns_quality':{'optimize':False}},1),({'dns_quality':{'optimize':True}},1),({'capacity':{'quiet':True}},1),({'capacity':{'items':[{'sessions':2}]}},1),({'healthy':False},1)]:
            info={**original,**changes}
            def read(path,default=''):return json.dumps(config() if path.name=='config.yaml' else info)
            def check(*args):return dict(ok=True,ms=3,answers=['203.0.113.1'])
            with patch.object(service,'read',side_effect=read),patch.object(service,'busy',return_value=True),patch.object(dnsdiag,'check',side_effect=check) as query,patch.object(dnsdiag,'observe_resolver',return_value={'ok':True,'answers':['198.51.100.1']}):
                out=service.action('dnscheck')
                self.assertEqual(query.call_count,expected);self.assertEqual('repeat' in out,expected==2)
                self.assertTrue(all(c.args==('127.0.0.1:17530','example.org',2.5) for c in query.call_args_list))

    def test_invalidated_during_restart(self):
        original=dict(running=True,healthy=True,diagnostic_run='a')
        snapshots=iter([original,dict(original,diagnostic_run='b')])
        def read(path,default=''):return json.dumps(config() if path.name=='config.yaml' else next(snapshots))
        with patch.object(service,'read',side_effect=read),patch.object(service,'busy',return_value=True),patch.object(dnsdiag,'check',return_value={'ok':True,'ms':3}),patch.object(dnsdiag,'observe_resolver',return_value={'ok':True}):
            out=service.action('dnscheck');self.assertTrue(out['changed']);self.assertNotIn('resolver',out)

if __name__=='__main__':unittest.main()
