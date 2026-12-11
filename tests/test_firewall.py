"""Run via unittest discover. nft -c is read-only and optional on build hosts."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "root/usr/libexec/iproxy"))
import firewall as fw


class Firewall(unittest.TestCase):
    def test_lock_catches_dns_and_socks_without_iproute_or_tproxy(self):
        conf = {"socks_lan":"1", "socks_port":"4080"}
        script, chains = fw._plan(conf, "lock")
        self.assertIn('iifname "br-lan" drop', script)
        self.assertIn("th dport 53 drop", script)
        self.assertIn("4080 } drop", script)
        self.assertNotIn("tproxy", script)
        self.assertNotIn("4080 return", script)
        with patch.object(fw, "_state", side_effect=[None, chains]), patch.object(fw, "_run") as run:
            fw.apply(conf, "lock")
            run.assert_called_once_with("nft", "-f", "-", data=script)

    def test_live_prerouting_and_guard(self):
        script, chains = fw._plan({"lan":"eth1.20", "socks_lan":"1"}, "live")
        self.assertIn("guard", chains)
        self.assertIn('iifname "eth1.20" drop', script)
        self.assertIn('th dport 53 redirect to :17530', script)
        self.assertLess(script.index("th dport 53 return"), script.index("goto route_global"))
        self.assertEqual(script.count("tproxy to :17531"), 2)
        self.assertIn("local, broadcast, multicast", script)
        self.assertIn("th dport 1080 return", script)
        self.assertNotIn("flush ruleset", script)
        self.assertNotIn("fw4", script)

    def test_socks_only_and_guard_disabled(self):
        script, chains = fw._plan({"transparent":"0", "socks_lan":"1"}, "live")
        self.assertNotIn("tproxy", script)
        self.assertNotIn("forward", script)
        self.assertIn("1080 return", script)
        self.assertNotIn("guard", chains)
        self.assertIn("dns_guard", fw._plan({"kill_switch":"0"}, "live")[1])

    def test_unsafe_parameters_rejected(self):
        for lan in ('lan"; drop', 'br-*', 'a'*16, 'lo', '../eth0', ''):
            with self.assertRaises(ValueError):
                fw._plan({"lan":lan}, "live")
        for port in ('53', '17531', '17535', '65536', '1000;'):
            with self.assertRaises(ValueError):
                fw._plan({"socks_lan":"1", "socks_port":port}, "live")

    def test_device_classification_is_ordered_and_validated(self):
        m = {"device_default":"direct", "_clients":[
            {"id":"02:AA:cc:00:00:02", "action":"proxy"},
            {"id":"192.168.1.2", "action":"block"}]}
        script, chains = fw._plan(m, "live")
        self.assertIn("route_proxy", chains)
        self.assertNotIn("route_global", chains)
        self.assertEqual(script.count("tproxy to :17535"), 2)
        self.assertLess(script.index("ether saddr 02:aa:cc:00:00:02 goto route_proxy"),
                        script.index("ip saddr 192.168.1.2 return"))
        self.assertIn("meta nfproto ipv6 drop", script)
        for item in ({"id":"192.168.1.2/24","action":"direct"},
                     {"id":"192.168.1.2","action":"return"},
                     {"id":"ab:cd:ef:00:00:00; accept","action":"direct"}):
            with self.assertRaises(ValueError):
                fw._plan({"_clients":[item]}, "lock")

    def test_direct_mac_persists_on_lock(self):
        conf = {"_clients":[{"id":"02:aa:bb:cc:dd:ee","action":"direct"}]}
        script, _ = fw._plan(conf,"lock")
        self.assertIn("ether saddr 02:aa:bb:cc:dd:ee return", script)
        self.assertIn("ether saddr 02:aa:bb:cc:dd:ee goto in_direct", script)
        self.assertNotIn("tproxy to", script)
        self.assertNotIn("ether saddr", fw._plan(dict(conf,transparent="0"), "live")[0])
        self.assertNotIn("tproxy to :17535", fw._plan(conf,"live")[0])

    def test_foreign_table_never_flushed(self):
        tables = json.dumps({"nftables":[{"table":{"family":"inet","name":"iproxy"}}]})
        with patch.object(fw, "_run", side_effect=[tables, tables]) as run:
            with self.assertRaises(RuntimeError):
                fw.apply({}, "off")
            self.assertEqual(run.call_count, 2)

    def test_foreign_routes_not_replaced_or_deleted(self):
        other = [json.dumps([{"priority":17531, "table":"main"}]),
                 json.dumps([{"type":"local","dev":"lo","dst":"default","protocol":"static"}])]
        with patch.object(fw, "_run", side_effect=other*2) as run:
            with self.assertRaises(RuntimeError):
                fw._route_setup()
            fw._route_cleanup()
            self.assertEqual(run.call_count, 4)
            for call in run.call_args_list:
                self.assertIn("show", call.args)

    def test_rule_loss_detected(self):
        shape = fw._plan({}, "lock")[1]
        shape["guard"] = 0
        with patch.object(fw, "_state", return_value=shape):
            self.assertFalse(fw.active())
            self.assertFalse(fw.intact({}, "lock"))

    @unittest.skipUnless(shutil.which("nft"), "requires nft with netlink access")
    def test_nft_parser(self):
        for options in ({}, {"socks_lan":"1"}, {"transparent":"0"}, {"kill_switch":"0"}):
            for mode in ("lock","live"):
                p = subprocess.run(["nft","-c","-f","-"], input=fw._plan(options,mode)[0],
                                   text=True, capture_output=True, timeout=8)
                if "Operation not permitted" in p.stderr:
                    self.skipTest("nft check requires permission")
                self.assertEqual(p.returncode, 0, p.stderr)


if __name__ == "__main__":
    unittest.main()
