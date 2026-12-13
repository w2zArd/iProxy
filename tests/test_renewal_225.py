"""Virtual clock tests. All public IPs are fixture values, never destinations."""
import json
import subprocess
from unittest.mock import patch, Mock
import unittest
import test_recheck_224 as fixture
import test_exitip as wire
import test_checks as http
import service, monitor, exitip, protection

A,B=fixture.A,fixture.B

def response(ip=A,**kwargs):
    return 200,dict(ttfb_ms=8),wire.packet(dict(ip=ip,**kwargs))

class Verification(unittest.TestCase):
    def setUp(self):
        f=self.f=fixture.Recheck()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.s=s=f.s
        # Preserve the original single-target regression contract; new defaults have separate tests.
        s.main.update(enabled='1',ipinfo_enabled='0',test_fallback_auto='0')
        s.state.update(healthy=True)
        self.enterContext(patch.object(service.STOP,'wait',return_value=False))

    def approved(self):
        f=self.f
        (f.root/'approved-exit.json').write_text(json.dumps({'ip':A}))
        f.pending(f.tick())
        out=f.finish(A)
        self.assertFalse(out['strict_exit']['blocked'])
        f.apply.reset_mock()
        return out

    def ordinary(self):
        s=self.s
        s.main.update(strict_exit='0',auto_exitip='0')
        s.mode='live'
        return self.f.tick()

    def worker(self,name,replies,dns=None):
        f=self.f
        f.https.reset_mock()
        f.https.side_effect=replies
        fn,args=f.work[name]
        with patch.object(monitor,'dns_probe',side_effect=dns):
            try:value,error=fn(*args),None
            except monitor.ProbeFailure as failure:value,error=None,failure
        return f.reply(name,value,error)

    def renew(self,*replies):
        f=self.f
        f.pending(f.tick(self.s.exit_retry_at-f.now))
        return self.worker('exitip_auto',list(replies))

    def health(self,statuses,dns=None):
        self.s.next_health=0
        self.f.tick()
        return self.worker('health',[http.outcome(x) for x in statuses],dns)

    def test_confirmed_ip_timeout_then_match_preserves_existing_session(self):
        old=self.approved()
        out=self.renew(TimeoutError(),response())
        self.assertFalse(out['strict_exit']['blocked'])
        self.assertEqual(out['connected_at'],old['connected_at'])
        self.assertIn('复检通过',out['last_check_retry'])
        self.assertEqual(self.f.https.call_count,2)
        self.assertNotIn('close',self.f.starts)
        self.f.apply.assert_not_called()

    def test_no_second_vote_after_mismatch(self):
        self.approved()
        out=self.renew(response(B),response())
        self.assertTrue(out['strict_exit']['blocked'])
        self.assertEqual(out['strict_exit']['current'],B)
        self.assertEqual(self.f.https.call_count,1)
        self.assertEqual(self.f.starts.count('close'),1)
        self.assertIn('变化',out['last_interruption'])
        self.assertNotIn(B,out['last_interruption'])

    def test_strict_interval_and_retry_delay_are_independent(self):
        self.s.main.update(strict_interval='300',exit_retry_seconds='15')
        ok=self.approved()
        self.assertEqual(ok['exit_ip']['next_check_at']-ok['server_time'],300)
        self.f.tick(290)
        self.assertNotIn('exitip_auto',self.s.jobs)
        fail=self.renew(TimeoutError(),TimeoutError())
        self.assertEqual(fail['exit_ip']['retry_seconds'],15)
        self.assertTrue(fail['forwarding_locked'])
        self.assertIsNone(fail['strict_exit']['challenge'])
        self.assertIn('close',self.s.jobs)
        self.assertNotIn('test',self.f.starts)
        self.s.child.terminate.assert_not_called()
        self.f.reply('close',{})
        self.f.pending(self.f.tick(14))
        self.assertFalse(self.f.finish(A)['strict_exit']['blocked'])

    def test_first_error_policy_is_available_and_no_retry_on_http_429(self):
        self.s.main['confirm_retry']='0'
        self.approved()
        out=self.renew(TimeoutError(),response())
        self.assertTrue(out['forwarding_locked'])
        self.assertEqual(self.f.https.call_count,1)
        self.f.reply('close',{})
        self.s.main['confirm_retry']='1'
        self.renew(response())
        out=self.renew((429,{},b''),response())
        self.assertTrue(out['forwarding_locked'])
        self.assertEqual(self.f.https.call_count,1)

    def test_startup_and_bad_certificate_get_no_retry(self):
        f=self.f
        f.pending(f.tick())
        out=self.worker('exitip_auto',[TimeoutError(),response()])
        self.assertEqual(f.https.call_count,1)
        self.assertTrue(out['forwarding_locked'])
        self.s.main.update(strict_exit='0')
        self.s.mode='live'
        self.s.state['healthy']=True
        self.s.next_health=0
        f.tick()
        out=self.worker('health',[monitor.StageError('TLS 证书校验失败'),http.outcome(204)])
        self.assertTrue(out['forwarding_locked'])
        self.assertEqual(f.https.call_count,1)

    def test_ordinary_single_503_and_single_dns_error_do_not_drop_connections(self):
        initial=self.ordinary()
        first=self.health([503,204])
        second=self.health([204,204],[TimeoutError(),None])
        for out in (first,second):
            self.assertTrue(out['healthy'] and out['checks']['rechecked'])
            self.assertEqual(out['connected_at'],initial['connected_at'])
            self.assertFalse(out['forwarding_locked'])
        self.assertNotIn('close',self.f.starts)
        self.assertNotIn('test',self.f.starts)
        self.f.apply.assert_not_called()

    def test_failed_health_round_locks_once_then_recovery_no_automatic_mass_scan(self):
        self.ordinary()
        fail=self.health([503,503])
        self.assertTrue(fail['forwarding_locked'])
        self.assertIn('503',fail['last_interruption'])
        self.assertEqual(self.f.starts.count('close'),1)
        self.assertNotIn('test',self.f.starts)
        self.f.reply('close',{})
        ok=self.health([204])
        self.assertTrue(ok['healthy'])
        self.assertEqual(ok['last_interruption'],fail['last_interruption'])

    def test_default_backup_preserves_sessions_and_both_fail_lock(self):
        self.s.main.pop('test_fallback_auto',None)
        initial=self.ordinary()
        ok=self.health([503,204])
        self.assertTrue(ok['healthy'])
        self.assertTrue(ok['checks']['https']['fallback'])
        self.assertEqual(ok['connected_at'],initial['connected_at'])
        self.assertFalse(ok['forwarding_locked'])
        self.assertNotIn('close',self.f.starts)
        fail=self.health([503,503,503,503])
        self.assertFalse(fail['healthy'])
        self.assertTrue(fail['forwarding_locked'])
        self.assertTrue(fail['checks']['rechecked'])
        self.assertIn('503',fail['last_interruption'])
        self.assertEqual(self.f.starts.count('close'),1)

    def test_unprotected_socks_does_not_delete_connections_due_to_health_site(self):
        self.s.main['transparent']='0'
        self.ordinary()
        fail=self.health([503,503])
        self.assertFalse(fail['healthy'])
        self.assertFalse(fail['forwarding_locked'])
        self.assertNotIn('close',self.f.starts)
        self.f.apply.assert_not_called()

    def test_deadline_does_not_restart_core_or_accept_a_late_success(self):
        self.ordinary()
        s=self.s
        s.next_health=0
        self.f.tick()
        ticket=s.worker_ids['health']=object()
        fail=self.f.tick(55)
        self.assertTrue(fail['forwarding_locked'])
        self.assertTrue(fail['running'])
        s.child.terminate.assert_not_called()
        s.messages.put((s.serial,'health',dict(ttfb_ms=30,checks={}),None,ticket))
        self.assertTrue(self.f.tick()['forwarding_locked'])

    def test_settings_do_not_restart_core_or_reset_scheduler(self):
        self.approved()
        s=self.s
        manager=s.switcher=Mock()
        manager.schedule.return_value=None
        s.active_settings={'main':dict(s.main)}
        s.reload(cfg={'main':dict(s.main,ipinfo_enabled='1',strict_interval='300',confirm_retry='0')})
        self.assertIs(s.switcher,manager)
        self.assertTrue(s.state['healthy'])
        self.assertNotIn('config',s.jobs)
        self.f.apply.assert_not_called()
        s.child.terminate.assert_not_called()

    def test_fallback_keeps_correct_source_and_manual_retry_replaces_it(self):
        s=self.s
        f=self.f
        s.main['ipinfo_enabled']='1'
        (f.root/'approved-exit.json').write_text(json.dumps({'ip':A}))
        f.pending(f.tick())
        self.worker('exitip_auto',[response(city='Sample',latitude=40.25,longitude=-73.5,asn=123)])
        fail=self.worker('ipinfo',[(503,{},b'')])
        meta=fail['ipinfo']
        self.assertEqual((meta['ip'],meta['city'],meta['source'],meta['lat'],meta['lon']),(A,'Sample','IP.SB',40.25,-73.5))
        self.assertIn('503',meta['warning'])
        self.assertFalse(fail['strict_exit']['blocked'])
        f.manual()
        f.pending(f.tick())
        f.finish(A)
        result=self.worker('ipinfo',[response(city='Updated',loc='40.123,-73.45')])
        self.assertEqual(f.https.call_args.args[1],'https://ipinfo.io/'+A+'/json')
        self.assertEqual(result['ipinfo']['source'],'IPinfo.io')
        self.assertEqual(result['ipinfo']['city'],'Updated')
        self.assertNotIn('close',f.starts)

    def test_invalid_coordinates_are_not_mapped_and_do_not_impair_ip_lookup(self):
        for lat,lon in [(False,2),(91,34),(None,None),('nan',2),('inf',-20),(10,191)]:
            geo=exitip.parse(wire.packet(dict(ip=A,latitude=lat,longitude=lon)))
            self.assertEqual(geo,{'ip':A})

    def test_transient_controller_timeout_does_not_lock_known_unchanged_path(self):
        s,f=self.s,self.f
        self.approved()
        s.next_paths=0
        f.tick()
        fn,args=f.work['paths']
        f.api.side_effect=[TimeoutError(),f.api.return_value]
        result=fn(*args)
        f.api.side_effect=None
        self.assertFalse(f.reply('paths',result)['strict_exit']['blocked'])
        self.assertNotIn('close',f.starts)

    def test_guard_audited_once_each_locked_sample_and_repaired_if_lost(self):
        f=self.f
        with patch.object(service.firewall,'intact',side_effect=[True,False]) as intact:
            self.assertTrue(f.tick()['strict_exit']['blocked'])
            f.apply.assert_not_called()
            self.assertTrue(f.tick()['strict_exit']['blocked'])
            self.assertEqual(intact.call_count,2)
            f.apply.assert_called_once_with(self.s.main,'lock')

    def test_only_secondary_hints_are_cached_never_real_firewall_status(self):
        hints=dict(_lan='eth0',_at=self.f.now,lan_suggestion='',offload=False)
        with patch.object(protection,'hints') as recompute, \
                patch.object(protection.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'eth0')), \
                patch.object(protection.firewall,'_state',side_effect=[{'guard':True},None]), \
                patch.object(protection,'present',return_value=True), \
                patch.object(protection.firewall,'_run',return_value='iifname "eth0" drop'):
            self.assertTrue(protection.report({'_hints':hints},True)['guard_bound'])
            self.assertFalse(protection.report({'_hints':hints},True)['guard'])
            recompute.assert_not_called()

if __name__=='__main__':unittest.main()
