"""Guard against mixing independent samples across core and path changes."""
from pathlib import Path
import json
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'root/usr/libexec/iproxy'))
import selfreport
import service


class CurrentPath(unittest.TestCase):
    def setUp(self):
        self.g = dict(name='POST', id='leaf', now='n1', resource_id='x')
        self.ready = dict(diagnostic_run='first', running=True, healthy=True, groups=[self.g])
        self.packet = dict(ip='1.1.1.1', details=dict(client_ip='1.1.1.1', os_highest_class='Linux'),
                           timing=dict(tcp_handshake_rtt_ms=17, tls_rtt_ms=19, proxy_suspected=False),
                           risk=dict(is_vpn=False), ignored='do not return')

    def invoke(self, command, final, live=True):
        with patch.object(service,'read',side_effect=[json.dumps(s) for s in (self.ready,final)]), \
                patch.object(service,'busy',side_effect=[True,live]), \
                patch.object(selfreport,'get_json',return_value=self.packet) as get:
            result=service.action(command)
            get.assert_called_once_with(dict(selfreport=selfreport.ENDPOINT,stack=selfreport.STACK_ENDPOINT,
                                              timing=selfreport.TIMING_ENDPOINT)[command])
            self.assertNotIn('do not return',json.dumps(result))
            return result

    def test_admin_queries_return_only_selected_fields_for_current_run(self):
        for key in ('selfreport','stack','timing'):
            obj=self.invoke(key,dict(self.ready,traffic=dict(connections=5),groups=[dict(self.g,delay=130)]))
            self.assertTrue(obj['ok'])
            self.assertEqual(obj['run'],'first')
            self.assertNotIn('groups',obj)
            self.assertNotIn('risk',obj)

    def test_do_not_return_after_restart_switch_or_loss(self):
        for key in ('selfreport','stack','timing'):
            for after in [dict(healthy=False),dict(running=False),dict(diagnostic_run='second'),dict(groups=[]),
                          dict(groups=[dict(self.g,now='n2')]),dict(groups=[dict(self.g,resource_id='y')])]:
                obj=self.invoke(key,dict(self.ready,**after))
                self.assertTrue(obj['changed'])
                self.assertFalse(obj['ok'])
                self.assertNotIn('ip',obj)
            self.assertFalse(self.invoke(key,self.ready,False)['ok'])

    def test_unavailable_or_stopped_never_makes_request(self):
        with patch.object(service,'read',return_value=json.dumps(self.ready)), \
                patch.object(service,'busy',return_value=False), patch.object(selfreport,'get_json') as get:
            for key in ('selfreport','stack','timing'):
                self.assertFalse(service.action(key)['ok'])
            get.assert_not_called()
