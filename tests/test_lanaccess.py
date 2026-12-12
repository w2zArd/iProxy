"""Scoped LAN access tests. No test changes host routes or firewall rules."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import lanaccess
import firewall

ROWS=[{'dst':'192.168.0.0/24','dev':'eth0','scope':'link'},
      {'dst':'192.168.10.0/24','dev':'br-guest','scope':'link'},
      {'dst':'10.2.0.0/16','dev':'eth0','gateway':'192.168.0.1'},
      {'dst':'default','dev':'eth0','gateway':'192.168.0.1'},
      {'dst':'203.0.113.0/24','dev':'eth0','scope':'link'},
      {'dst':'192.168.99.0/24','dev':'eth0','scope':'link','flags':['linkdown']}]

class LANAccess(unittest.TestCase):
    def test_automatic_connected_only(self):
        self.assertEqual(lanaccess.resolve({'lan':'eth0'},'lock',ROWS),(('192.168.0.0/24','eth0'),))
        self.assertEqual(lanaccess.resolve({'lan':'missing'},'lock',ROWS),())
        self.assertEqual(lanaccess.resolve({'lan':'eth0'},'lock',[]),())
    def test_explicit_covered_networks_only(self):
        m={'lan':'eth0','lan_auto':'0','lan_networks':['10.2.3.0/24','192.168.10.0/24','192.168.50.0/24']}
        self.assertEqual(lanaccess.resolve(m,'live',ROWS),(('10.2.3.0/24','eth0'),('192.168.10.0/24','br-guest')))
        for value in ['0.0.0.0/0','8.8.8.8/32','192.168.0.1/24','10.0.0.0/7','::/0','10.1.1.0/24;drop']:
            with self.assertRaises(ValueError):lanaccess.options({'lan_networks':[value]})
    def test_mode_switches(self):
        for m in [{'lan_access':'0'},{'lan_lock_access':'0'},{'lan_auto':'0'}]:
            self.assertEqual(lanaccess.resolve(dict(m,lan='eth0'),'lock',ROWS),())
        self.assertEqual(lanaccess.resolve({'lan':'eth0','lan_lock_access':'0'},'live',ROWS),(('192.168.0.0/24','eth0'),))
    def test_ambiguous_route_is_not_allowed(self):
        m={'lan':'eth0','lan_auto':'0','lan_networks':['10.2.3.0/24']}
        self.assertEqual(lanaccess.resolve(m,'live',ROWS+[{'dst':'10.2.0.0/16','dev':'wan'}]),())
    def test_firewall_lock_live_device_and_dns_priorities(self):
        m={'lan':'eth0','strict_exit':'1','_clients':[{'id':'192.168.0.5','action':'block'},{'id':'192.168.0.6','action':'proxy'}]}
        with patch.object(lanaccess,'resolve',side_effect=lambda main,mode:lanaccess_actual(main,mode,ROWS)):
            lock,chains=firewall._plan(m,'lock')
            live,_=firewall._plan(m,'live')
        self.assertIn('guard',chains)
        self.assertIn('ip daddr 192.168.0.0/24 oifname "eth0" goto local_service',lock)
        self.assertIn('th dport { 53, 853 } drop',lock)
        self.assertIn('meta nfproto ipv6 drop',lock)
        self.assertIn('ip saddr 192.168.0.5 drop',lock)
        self.assertIn('ip saddr 192.168.0.6 goto local_forward',lock)
        self.assertNotIn('203.0.113.0/24',lock)
        self.assertNotIn('tproxy to',lock)
        self.assertIn('ip daddr 192.168.0.0/24 fib daddr oifname "eth0" return',live)
        self.assertIn('th dport 53 redirect to :17530',live)
        self.assertIn('local_forward',chains)

lanaccess_actual=lanaccess.resolve
