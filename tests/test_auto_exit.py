"""Check auto exit lookup scheduling, health invalidation and admin manual lookup."""
import json,sys,unittest,tempfile
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import service,exitip

class AutoExit(unittest.TestCase):
    def setUp(self):
        with patch.object(service,'main_config',return_value={}),patch.object(service.firewall,'active',return_value=False):
            self.s=service.Supervisor()
        self.s.exit_detector=None
        self.s.state.update(running=True,healthy=True,diagnostic_run='first',groups=[{'name':'MAIN','now':'m'},{'name':'POST','now':'p'}])
        self.s.job=Mock()
        self.reply={'ok':True,'geo':{'ip':'203.0.113.8'},'stamp':123}
    def collect(self):
        with patch.object(exitip,'lookup',return_value=self.reply) as q:
            task=self.s.job.call_args.args[1]
            data=task();q.assert_called_once_with(True,{'running':True,'healthy':True})
        self.s.finish_auto_exit(data,None)
        return data
    def test_once_per_healthy_route(self):
        self.s.auto_exit();self.assertTrue(self.s.state['exit_ip']['pending']);self.collect()
        for _ in range(20):self.s.auto_exit()
        self.s.job.assert_called_once();self.assertEqual(self.s.state['exit_ip'],dict(self.reply,check_id=self.s.exit_id))
    def test_media_changes_are_not_ordinary_route_changes(self):
        self.s.auto_exit();self.collect();self.s.state['groups'].append({'name':'MEDIA','now':'v'})
        self.s.auto_exit();self.s.job.assert_called_once()
    def test_health_loss_and_recovery(self):
        self.s.auto_exit();old=self.collect();self.s.state['healthy']=False;self.s.auto_exit()
        self.assertNotIn('exit_ip',self.s.state);self.s.finish_auto_exit(old,None);self.assertNotIn('exit_ip',self.s.state)
        self.s.state['healthy']=True;self.s.auto_exit();self.assertEqual(self.s.job.call_count,2)
        self.s.finish_auto_exit(old,None);self.assertTrue(self.s.state['exit_ip']['pending']);self.collect()
    def test_changed_landing_discards_pending(self):
        self.s.auto_exit()
        with patch.object(exitip,'lookup',return_value=self.reply):old=self.s.job.call_args.args[1]()
        self.s.state['groups'][1]['now']='other';self.s.finish_auto_exit(old,None)
        self.assertNotIn('geo',self.s.state['exit_ip'])
        self.s.auto_exit();self.assertEqual(self.s.job.call_count,2);self.collect()
    def test_do_not_query_until_paths_available_or_enabled(self):
        self.s.main['auto_exitip']='0';self.s.auto_exit();self.s.job.assert_not_called()
        self.s.main['auto_exitip']='1';self.s.exit_wait_paths=True;self.s.auto_exit();self.s.job.assert_not_called()
        self.s.exit_wait_paths=False;self.s.jobs['paths']=1;self.s.auto_exit();self.s.job.assert_not_called()
        self.s.jobs.clear();self.s.state['groups']=[];self.s.auto_exit();self.s.job.assert_not_called()
    def test_failure_does_not_retry_each_status(self):
        self.s.auto_exit();self.reply={'ok':False,'message':'failed','stamp':124};self.collect()
        self.s.auto_exit();self.s.job.assert_called_once();self.assertFalse(self.s.state['exit_ip']['ok'])
    def test_manual_lookup_discards_path_change(self):
        self.s.main['auto_exitip']='0'
        with tempfile.TemporaryDirectory() as td,patch.object(service,'RUN',Path(td)),patch.object(service,'busy',return_value=True),patch.object(service,'STATUS',Path(td)/'status.json'),patch.object(exitip,'lookup',return_value=self.reply) as query:
            service.save_state(self.s.state)
            out=service.action('exitip')
            self.assertTrue(out['ok'] and out['pending'])
            query.assert_not_called()
            self.s.request_exit();self.s.auto_exit()
            self.assertEqual(self.s.state['exit_ip']['check_id'],out['check_id'])
            response=self.s.job.call_args.args[1]()
            self.s.state['groups'][1]['now']='changed'
            self.s.finish_auto_exit(response,None)
            self.s.auto_exit()
            self.assertNotIn('exit_ip',self.s.state)
            self.s.job.assert_called_once()

if __name__=='__main__':unittest.main()
