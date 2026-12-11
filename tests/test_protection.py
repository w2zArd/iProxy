"""Protection reporting, stopped-state verification and stale heartbeat checks."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import service
import protection

class Protection(unittest.TestCase):
    def report(self,lan='br-lan',guard=True,rule='iifname "br-lan" drop',present=True,running=False):
        with patch.object(protection.subprocess,'run',return_value=subprocess.CompletedProcess([],0,lan)), \
             patch.object(protection.firewall,'_state',return_value={'guard':guard}), \
             patch.object(protection.firewall,'_run',return_value=rule), \
             patch.object(protection.os.path,'exists',return_value=present):
            return protection.report(dict(running=running),running)

    def test_bound_when_stopped(self):
        for rule in ('iifname "br-lan" drop','iifname != "br-lan" return'):
            info=self.report(rule=rule)
            self.assertTrue(info['guard'] and info['guard_bound'] and info['lan_present'])
            self.assertFalse(info['supervising'])
            self.assertIn('停止',info['message'])

    def test_wrong_lan_or_missing_rule(self):
        for params in (dict(guard=False),dict(lan='lo'),dict(lan='..'),dict(lan='wan'),dict(present=False),
                       dict(lan='../../etc/passwd'),dict(rule='iifname "br-lan2" drop')):
            self.assertFalse(self.report(**params)['guard_bound'])
        with patch.object(protection.subprocess,'run',side_effect=TimeoutError), \
             patch.object(protection.firewall,'_state',side_effect=RuntimeError):
            d=protection.report({},False)
            self.assertFalse(d['guard'] or d['guard_bound'])

    def test_dead_core_overrides_last_heartbeat(self):
        with patch.object(service,'read',return_value='4321'), \
             patch.object(protection.os.path,'samefile',return_value=False):
            info=self.report(running=True)
            self.assertFalse(info['running'] or info['healthy'] or info['traffic'] or info['groups'])
            self.assertTrue(info['guard_bound'])

    def test_stop_rpc_verifies_actual_guard(self):
        for actual,enabled,transparent,kill in [(True,True,True,True),(False,True,True,True),
                                              (False,False,True,True),(False,True,False,True),
                                              (False,True,True,False),(True,False,True,False)]:
            cfg=dict(enabled=enabled,transparent=transparent,kill_switch=kill)
            def run(args,**kwargs):
                value=cfg.get(args[-1].split('.')[-1],False)
                return subprocess.CompletedProcess(args,0,'1' if value else '0')
            with patch.object(service.subprocess,'run',side_effect=run),patch.object(service,'busy',return_value=False), \
                 patch.object(service.firewall,'active',return_value=actual):
                answer=service.action('stop')
                self.assertEqual(answer['ok'],actual==all(cfg.values()))
                if answer['ok'] and actual:self.assertIn('保护保留',answer['message'])

if __name__=='__main__':unittest.main()
