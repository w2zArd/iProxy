"""Offline Mihomo switch test. Only loopback listeners and local TLS fixtures."""
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import test_chain as fixture
import monitor
import service
import switching


class Health(fixture.Endpoint):
    def do_HEAD(self):
        # Keep a loopback request above Mihomo's integer millisecond floor.
        time.sleep(0.012)
        super().do_HEAD()


@unittest.skipUnless(fixture.CORE.is_file(), "Set M_CORE to run the real-core switch test")
class SwitchLive(unittest.TestCase):
    serve = fixture.ChainTest.serve

    def test_live_main_fault_keeps_fixed_landing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        crt, key = Path(tmp.name) / "cert.pem", Path(tmp.name) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        endpoint = self.serve(Health, ctx).server_address
        url = f"https://127.0.0.1:{endpoint[1]}/probe"
        events, hops, nodes = [], {}, {}
        for name in ("primary", "reserve", "unavailable", "landing"):
            srv = self.serve(fixture.Proxy)
            srv.events, srv.role, srv.allow = events, name, {}
            hops[name] = srv
            nodes[name] = dict(name=name, type="socks5", server=fixture.LO,
                               port=srv.server_address[1], username=name, password="pass12345",
                               _id=name, _kind="node")
        landing = hops["landing"].server_address
        allowed = {landing: landing, endpoint: endpoint}
        hops["primary"].allow = allowed
        hops["landing"].allow = {endpoint: endpoint}
        main = dict(transparent="0", main_switch_policy="custom", main_switch_timed="0",
                    main_switch_latency="0", main_switch_fault="1", main_switch_failures="2",
                    post="1", post_mode="fixed", post_id="landing", post_switch_policy="custom",
                    post_switch_fault="1", test_url=url, probe_timeout="5", bootstrap_dns="192.0.2.1")
        pools = {"main": [nodes[k] for k in ("primary", "unavailable", "reserve")],
                 "post": [nodes["landing"]]}
        token = "loopback-test"
        config = fixture.build(main, pools, token)
        used = set(range(17530, 17536))
        control, health = fixture.spare(used), fixture.spare(used)
        config["external-controller"] = f"127.0.0.1:{control}"
        config["dns"] = {"enable": False}  # All hosts are IP literals.
        self.assertEqual([x["name"] for x in config["listeners"]], ["health"])
        config["listeners"][0]["port"] = health
        path = Path(tmp.name) / "config.yaml"
        path.write_text(json.dumps(config))
        manager = switching.Manager(main, config, {})
        self.assertEqual(set(manager.roles), {"MAIN"})
        # Reuse the actual production PUT method without starting the router service.
        with patch.object(service, 'main_config', return_value=main), patch.object(service.firewall, 'active', return_value=False):
            supervisor = service.Supervisor()
        supervisor.dns_quality.start(main,config)
        supervisor.token = token
        api = monitor.api

        def loopback_api(*args, **kwargs):
            # Map the plugin's port to the unique ephemeral port, including retest().
            kwargs["port"] = control
            return api(*args, **kwargs)

        def cycle(now, reason, dest):
            # Only the scheduler clock advances virtually. Every probe and switch
            # uses HTTP calls to the running core and real local SOCKS/TLS traffic.
            task = manager.schedule(now, {})
            self.assertIsNotNone(task)
            result = manager.run(token, task, 2, lambda: False)
            self.assertEqual((result["reason"], result["destination"]), (reason, dest), result)
            self.assertEqual(manager.finish(token, result, supervisor.prefer, now), bool(dest))
            self.assertEqual(switching.current(token, "POST"), "landing")
            return result

        def outbound(name):
            events.clear()
            code, _, _ = monitor.request_via(health, url)
            self.assertEqual(code, 204)
            self.assertIn((name, landing), events)
            self.assertIn(("landing", endpoint), events)

        with patch.dict(os.environ, {"SSL_CERT_FILE": str(crt)}), patch.object(monitor, "api", loopback_api):
            with subprocess.Popen([fixture.CORE, "-d", tmp.name, "-f", path],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
                try:
                    for _ in range(150):
                        try:
                            if switching.current(token, "MAIN") == "primary":
                                break
                        except OSError:
                            pass
                        if proc.poll() is not None:
                            self.fail(proc.stdout.read())
                        time.sleep(.03)
                    else:
                        self.fail("Mihomo selector did not start")
                    self.assertTrue(cycle(100, "", None)["state"]["alive"])
                    outbound("primary")
                    hops["primary"].allow = {}
                    self.assertEqual(cycle(115, "", None)["state"]["failed"], 1)
                    cycle(130, "fault", None)  # No reachable alternative, no DIRECT.
                    self.assertEqual(switching.current(token, "MAIN"), "primary")
                    hops["reserve"].allow = allowed
                    events.clear()
                    cycle(145, "fault", "reserve")
                    self.assertIn(("reserve", endpoint), events)
                    self.assertIn(("unavailable", endpoint), events)
                    self.assertEqual(switching.current(token, "MAIN"), "reserve")
                    outbound("reserve")
                    self.assertTrue(cycle(160, "", None)["state"]["alive"])
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()


if __name__ == "__main__":
    unittest.main()
