"""2.2.9 offline regression: race, quota, fail-closed guard, supervisor integration."""
import sys,time,threading,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import exit_race,firewall,regional,policy,monitor,service
import test_recheck_224 as fixture


def packet(body,code=200,headers=b''):
    body=body.encode()
    return code,{'ttfb_ms':1},b'HTTP/1.1 %d Response\r\nContent-Length: %d\r\n'%(code,len(body))+headers+b'\r\n'+body


def config(*names,**kwargs):
    return dict({('exit_source_'+k):'1' if k in names else '0' for k in exit_race.PROVIDERS},**kwargs)


class Race(unittest.TestCase):
    def test_first_valid_and_cancel(self):
        d=exit_race.Detector();started=threading.Event();canceled=threading.Event()
        def query(port,url,method,timeout,cancel):
            self.assertEqual((port,method),(17532,'GET'))
            if url==exit_race.PROVIDERS['ipify']:
                started.set();self.assertTrue(cancel.event.wait(2));canceled.set();raise TimeoutError()
            self.assertTrue(started.wait(1));return packet('8.8.8.8\n')
        with patch.object(monitor,'request_via',side_effect=query):
            out=d.lookup(config('ipify','aws',exit_strategy='parallel'))
        self.assertTrue(out['ok']);self.assertEqual(out['source'],'aws');self.assertTrue(canceled.is_set())
        self.assertEqual(d.status()['ipify']['canceled'],1)

    def test_fast_adaptive_uses_one_request(self):
        d=exit_race.Detector()
        with patch.object(monitor,'request_via',return_value=packet('8.8.8.8')) as q:
            self.assertTrue(d.lookup({})['ok']);q.assert_called_once()

    def test_quota_and_retry_after(self):
        d=exit_race.Detector()
        with patch.object(monitor,'request_via',return_value=packet('',429,b'Retry-After: 120\r\n')) as q:
            self.assertFalse(d.lookup(config('ipify'))['ok']);self.assertFalse(d.lookup(config('ipify'))['ok']);q.assert_called_once()
        self.assertGreaterEqual(d.status()['ipify']['cooldown'],119)
        with patch.object(monitor,'request_via',return_value=packet('8.8.8.8')) as q:
            self.assertTrue(d.lookup(config('aws',exit_hourly_limit='1'))['ok'])
            self.assertFalse(d.lookup(config('aws',exit_hourly_limit='1'))['ok']);q.assert_called_once()

    def test_single_session_and_invalid_results(self):
        d=exit_race.Detector()
        with patch.object(monitor,'request_via',side_effect=[packet('127.0.0.1'),packet('8.8.8.8')]) as q:
            out=d.lookup(config('ipify','aws',exit_strategy='parallel'),single=True)
        self.assertEqual(out['geo']['ip'],'8.8.8.8');self.assertEqual(q.call_count,2)
        self.assertEqual(d.status()['ipify']['failures'],1)

    def test_conflicting_completed_results(self):
        d=exit_race.Detector();barrier=threading.Barrier(2)
        def query(port,url,method,timeout,cancel):
            barrier.wait(2)
            return packet('8.8.8.8' if url==exit_race.PROVIDERS['ipify'] else '9.9.9.9')
        with patch.object(monitor,'request_via',side_effect=query):
            out=d.lookup(config('ipify','aws',exit_strategy='parallel'))
        self.assertFalse(out['ok']);self.assertTrue(out['conflict'])

    def test_canceled_generation_not_accepted(self):
        d=exit_race.Detector();valid=[True]
        def query(*a,**kw):valid[0]=False;return packet('8.8.8.8')
        with patch.object(monitor,'request_via',side_effect=query):self.assertFalse(d.lookup({},valid=lambda:valid[0])['ok'])

    def test_invalid_config(self):
        for c in [config(),{'exit_workers':'0'},{'exit_strategy':'bogus'},{'exit_timeout':'21'}]:
            with self.assertRaises(ValueError):exit_race.options(c)


class Guard(unittest.TestCase):
    def test_selective_only_existing_fastpath(self):
        cfg=dict(region='CN',region_mode='fast',kill_mode='selective')
        with patch.object(regional,'cidrs',return_value=('8.8.8.0/24',)):
            script,shape=firewall._plan(cfg,'lock')
            self.assertIn('region_forward',shape);self.assertNotIn('proxy_v4',shape)
            self.assertIn('53',script);self.assertIn('drop',script)
            self.assertNotIn('region_forward',firewall._plan(dict(cfg,kill_mode='global'),'lock')[1])
            self.assertNotIn('region_forward',firewall._plan(dict(cfg,proxy_domains=['example.org']),'lock')[1])
            self.assertNotIn('region_forward',firewall._plan(dict(cfg,region_mode='combined'),'lock')[1])


class Integration(unittest.TestCase):
    def test_supervisor_race_and_strict_gate(self):
        f=fixture.Recheck();self.addCleanup(f.doCleanups);f.setUp();s=f.s
        s.exit_detector=exit_race.Detector()
        s.main.update(config('ipify',exit_strategy='serial'))
        s.state['healthy']=True
        f.pending(f.tick())
        f.https.return_value=packet('8.8.8.8')
        fn,args=f.work.pop('exitip_auto')
        f.s.messages.put((s.serial,'exitip_auto',fn(*args),None))
        out=f.tick();self.assertEqual(out['strict_exit']['current'],'8.8.8.8')
        self.assertTrue(out['strict_exit']['blocked']);self.assertEqual(out['exit_ip']['source'],'ipify')
        self.assertEqual(out['exit_detection']['ipify']['successes'],1)

if __name__=='__main__':unittest.main()
