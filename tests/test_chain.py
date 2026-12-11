"""Offline, real-core test. Point M_CORE to the x86_64 Mihomo executable.
Requires Python 3, openssl and loopback sockets. No external service is used.
"""
import base64
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "root/usr/libexec/iproxy"))
from policy import build
import monitor
import selfreport
import capacity

CORE = Path(os.environ.get("M_CORE", "./mihomo")).resolve()
LO = "127.0.0.1"
ECHO = ("198.51.100.42", 8181)
STREAM = ("channel.test", 8181)
ANSWER = socket.inet_aton("203.0.113.12")
QUERY = bytes.fromhex("abc201000001000000000000") + b"\x07offline\x04test\x00\x00\x01\x00\x01"
MEDIA_QUERY = QUERY.replace(b"offline", b"channel")


def read(s, n):
    buf = b""
    while len(buf) < n:
        part = s.recv(n - len(buf))
        if not part:
            raise EOFError("unexpected EOF")
        buf += part
    return buf


def octets(s):
    return read(s, read(s, 1)[0])


def field(v):
    return bytes([len(v)]) + v


def spare(used):
    while True:
        with socket.socket() as s:
            s.bind((LO, 0))
            port = s.getsockname()[1]
            if port not in used:
                used.add(port)
                return port


class Proxy(socketserver.BaseRequestHandler):
    """Accept one authenticated SOCKS connection to an explicit fixture only."""
    def handle(self):
        s = self.request
        s.settimeout(6)
        if read(s, 1) != b"\x05" or 2 not in octets(s):
            return
        s.sendall(b"\x05\x02")
        if (read(s, 1), octets(s), octets(s)) != (b"\x01", self.server.role.encode(), b"pass12345"):
            s.sendall(b"\x01\x01")
            return
        s.sendall(b"\x01\x00")
        if read(s, 3) != b"\x05\x01\x00":
            return
        atyp = read(s, 1)
        if atyp == b"\x01":
            host = socket.inet_ntoa(read(s, 4))
        elif atyp == b"\x03":
            host = octets(s).decode()
        else:
            return
        target = (host, int.from_bytes(read(s, 2), "big"))
        self.server.events.append((self.server.role, target))
        dest = self.server.allow.get(target)
        if not dest or dest[0] != LO:
            s.sendall(b"\x05\x02\x00\x01" + bytes(6))
            return
        with socket.create_connection(dest, 5) as peer:
            s.sendall(b"\x05\x00\x00\x01" + bytes(6))
            while True:
                ready, _, _ = select.select([s, peer], [], [], 5)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(16384)
                    if not data:
                        return
                    (peer if source is s else s).sendall(data)


class Endpoint(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.server.heads.append((self.path, self.client_address))
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path == "/echo":
            body, mime = b"iproxy-ok", "text/plain"
        elif self.path in ("/obs/0", "/obs/1", "/obs/2"):
            # Fixed loopback JSON fixtures, never contact external observers.
            records = [
                dict(ip="1.1.1.1", risk=dict(is_vpn=False, is_tor=False, is_proxy=False, is_datacenter=False)),
                dict(details=dict(client_ip="1.1.1.1", os_highest_class="Linux"), fp=dict(tcp_mss=1300)),
                dict(ip="1.1.1.1:35001", timing=dict(tcp_handshake_rtt_ms=15, tls_rtt_ms=221, proxy_suspected=True))
            ]
            body, mime = json.dumps(records[int(self.path[-1])]).encode(), "application/json"
        elif self.path.startswith("/dns-query"):
            if self.command == "POST":
                q = self.rfile.read(int(self.headers["Content-Length"]))
            else:
                q = base64.urlsafe_b64decode(urllib.parse.parse_qs(
                    urllib.parse.urlsplit(self.path).query)["dns"][0] + "===")
            query = next((r for r in (QUERY, MEDIA_QUERY) if r[12:] in q), None)
            if not query:
                self.send_error(400)
                return
            body = q[:2] + bytes.fromhex("81800001000100000000") + query[12:]
            body += bytes.fromhex("c00c000100010000003c0004") + ANSWER
            self.server.dns_queries.append(query[12:])
            mime = "application/dns-message"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", mime)
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


@unittest.skipUnless(CORE.is_file(), "Set M_CORE to run the real-core chain test")
class ChainTest(unittest.TestCase):
    def serve(self, handler, ctx=None):
        srv = socketserver.ThreadingTCPServer((LO, 0), handler)
        srv.daemon_threads = True
        srv.heads = []
        srv.dns_queries = []
        if ctx:
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        return srv

    @contextlib.contextmanager
    def live_echo(self, ingress, target):
        host, port = target
        addr = (b"\x01" + socket.inet_aton(host)) if target == ECHO else (b"\x03" + field(host.encode()))
        with socket.create_connection((LO, ingress), 4) as s:
            s.sendall(b"\x05\x01\x02")
            self.assertEqual(read(s, 2), b"\x05\x02")
            s.sendall(b"\x01" + field(b"example") + field(b"example123"))
            self.assertEqual(read(s, 2), b"\x01\x00")
            s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", port))
            self.assertEqual(read(s, 4), b"\x05\x00\x00\x01")
            read(s, 6)
            s.sendall(f"GET /echo HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            with http.client.HTTPResponse(s) as response:
                response.begin()
                self.assertEqual(response.read(), b"iproxy-ok")
                yield

    def sample(self, api, cfg, pid, exits, previous=None):
        api.request("GET", "/connections", headers={"Authorization": "Bearer " + cfg["secret"]})
        result = api.getresponse()
        self.assertEqual(result.status, 200)
        data = json.loads(result.read())
        counts, sample = monitor.summarize(data, cfg, previous, pid)
        clients = [c for c in data.get("connections") or []
                   if c["metadata"].get("inboundName") == "lan-socks"]
        self.assertEqual(len(clients), len(exits), data)
        state = self.planner.sample(data, self.groups, {}, time.monotonic(), None, False)
        by_name = {item["name"]: item for item in state["items"]}
        for hop in ("fixture-pre","fixture-main"):
            self.assertEqual(by_name[hop]["active"],len(exits))
        for hop in ("fixture-post","fixture-media"):
            self.assertEqual(by_name[hop]["active"],exits.count(hop))
        for name in exits:
            self.assertTrue(any(name in c["chains"] for c in clients), clients)
        for key in ("connections", "proxied", "relayed"):
            self.assertEqual(counts[key], len(exits), counts)
        self.assertGreater(counts["threads"], 0)
        self.assertGreater(counts["memory"], 0)
        if previous:
            self.assertGreater(counts["up"], 0)
            self.assertGreater(counts["down"], 0)
        return sample

    def test_chain_and_dns(self):
        self.chain_and_dns('balanced')

    def test_chain_and_dns_speed_cache(self):
        self.chain_and_dns('speed')

    def test_chain_and_dns_stable_cache(self):
        self.chain_and_dns('stable')

    def chain_and_dns(self, mode):
        with tempfile.TemporaryDirectory() as tmp:
            crt, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
            https = self.serve(Endpoint, ctx)
            doh = https.server_address
            echo = self.serve(Endpoint).server_address
            events, pools, hops = [], {}, {}
            for role in ("pre", "main", "post", "media"):
                srv = self.serve(Proxy)
                srv.events, srv.role = events, role
                hops[role] = srv
                pools[role] = [dict(name="fixture-" + role, type="socks5", server=LO,
                                    port=srv.server_address[1], username=role, password="pass12345")]
            mid = hops["main"].server_address
            last = hops["post"].server_address
            media = hops["media"].server_address
            pools["post"] += pools.pop("media")
            hops["pre"].allow = {mid: mid, doh: doh}
            hops["main"].allow = {last: last, media: media, doh: doh}
            hops["post"].allow = {ECHO: echo, doh: doh}
            hops["media"].allow = {doh: doh, STREAM: echo}
            # The first candidate cannot be dialed through PRE. A healthy route
            # must be selected by the generated url-test group.
            pools["main"].insert(0, dict(pools["main"][0], name="unavailable", port=9))
            used = set(range(17530, 17535))
            ingress, dns_port, control = spare(used), spare(used), spare(used)
            main = dict(pre="1", post="1", post_mode="auto", transparent="0", socks_lan="1", socks_port=str(ingress),
                        socks_user="example", socks_pass="example123", dns="https://1.1.1.1/dns-query",
                        stream="1", stream_filter="fixture-media", stream_domains=["channel.test"],
                        test_url="https://www.gstatic.com/generate_204", unified_delay="1",dns_quality_mode=mode)
            cfg = build(main, pools, "offline-test-only")
            self.assertEqual((cfg['dns']['cache-algorithm'], cfg['dns']['cache-max-size']),
                {'balanced':('lru',4096),'speed':('arc',8192),'stable':('lru',8192)}[mode])
            labels = {}
            limits = {"main":{"capacity_auto":"0","capacity_quiet":"0"}}
            for r, nodes in pools.items():
                for n in nodes:
                    index = "%032x" % (len(labels)+1)
                    labels[n["name"]] = dict(id=index,node=n["name"],source="local",role=r)
                    limits[index] = {".type":"limit","node_id":index,"sessions":"8"}
            self.planner = capacity.Manager(limits,labels,cfg)
            self.groups = [dict(name=r.upper(),now="fixture-"+r) for r in ("pre","main","post")]
            # Only change test bindings, periodic health checks and upstream address.
            # Preserve generated credentials, routing, dialer-proxy and DoH group tag.
            cfg["dns"]["listen"] = f"{LO}:{dns_port}"
            for ln in cfg.get("listeners", []):
                ln["listen"] = LO
                if int(ln["port"]) != ingress:
                    ln["port"] = spare(used)
            cfg["external-controller"] = f"{LO}:{control}"
            cfg.pop("external-controller-unix", None)
            for g in cfg["proxy-groups"]:
                if "url" in g:
                    g["url"] = f"https://{LO}:{doh[1]}/health/" + g["name"]
            group = next(g for g in cfg["proxy-groups"] if "unavailable" in g.get("proxies", []))
            self.assertEqual(group["type"], "url-test")
            raw = json.dumps(cfg).replace(main["dns"], f"https://{LO}:{doh[1]}/dns-query")
            path = Path(tmp) / "config.yaml"
            path.write_text(raw)
            env = {**os.environ, "SSL_CERT_FILE": str(crt)}
            with subprocess.Popen([CORE, "-d", tmp, "-f", path], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True) as proc:
                try:
                    for _ in range(150):
                        try:
                            with socket.create_connection((LO, ingress), 1):
                                break
                        except OSError:
                            if proc.poll() is not None:
                                self.fail("core exited before the listener started")
                            time.sleep(.03)
                    else:
                        self.fail("listener timeout")
                    api = http.client.HTTPConnection(LO, control, timeout=6)
                    self.addCleanup(api.close)
                    query = urllib.parse.urlencode(dict(url=group["url"], expected=204, timeout=3000))
                    api.request("GET", "/group/" + urllib.parse.quote(group["name"]) + "/delay?" + query,
                                headers={"Authorization": "Bearer offline-test-only"})
                    result = api.getresponse()
                    self.assertEqual(result.status, 200)
                    delays = json.loads(result.read())
                    self.assertNotIn("unavailable", delays)
                    self.assertGreater(delays["fixture-main"], 0)
                    main_heads = [ev for ev in https.heads if ev[0] == "/health/MAIN"]
                    self.assertTrue(any(main_heads.count(ev) == 2 for ev in main_heads), main_heads)
                    self.assertIn(("pre", (LO, 9)), events)
                    # Explicitly verify url-test's transient preference and unfix API.
                    # The group caches the result of a race with its initial check.
                    for method in ("PUT","DELETE","PUT"):
                        api.request(method,"/proxies/MAIN",body=json.dumps({"name":"fixture-main"}) if method=="PUT" else None,
                                    headers={"Authorization": "Bearer offline-test-only"})
                        answer=api.getresponse()
                        self.assertEqual(answer.status,204)
                        answer.read()
                        api.request("GET","/proxies/MAIN",headers={"Authorization": "Bearer offline-test-only"})
                        state=json.loads(api.getresponse().read())
                        self.assertEqual(state["fixed"],"" if method=="DELETE" else "fixture-main")
                        self.assertEqual(state["now"],"fixture-main")
                    # Pin the normal exit to distinguish it from the MEDIA route.
                    api.request("PUT", "/proxies/POST", body=json.dumps({"name": "fixture-post"}),
                                headers={"Authorization": "Bearer offline-test-only"})
                    result = api.getresponse()
                    self.assertEqual(result.status, 204)
                    result.read()
                    time.sleep(.25)  # Let the startup probes finish.
                    with socket.create_connection((LO, ingress), 4) as s:
                        s.sendall(b"\x05\x01\x00")
                        self.assertNotEqual(s.recv(2, socket.MSG_WAITALL), b"\x05\x00")
                    with socket.create_connection((LO, ingress), 4) as s:
                        s.sendall(b"\x05\x01\x02")
                        self.assertEqual(read(s, 2), b"\x05\x02")
                        s.sendall(b"\x01" + field(b"example") + field(b"wrong"))
                        self.assertNotEqual(s.recv(2, socket.MSG_WAITALL), b"\x01\x00")
                    health = next(ln["port"] for ln in cfg["listeners"] if ln["name"] == "health")
                    events.clear()
                    with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(crt)}):
                        status, times, _ = monitor.request_via(health, f"https://{LO}:{doh[1]}/health/user")
                    self.assertEqual(status, 204)
                    self.assertEqual(events, [("pre", mid), ("main", last), ("post", doh)])
                    self.assertGreaterEqual(times["connect_ms"], 0)
                    self.assertGreater(times["tls_ms"], 0)
                    self.assertGreaterEqual(times["wait_ms"], 0)
                    self.assertAlmostEqual(times["ttfb_ms"],sum(times[k] for k in ("connect_ms","tls_ms","wait_ms")),delta=0.21)
                    self.assertGreaterEqual(times["ttfb_ms"], times["tls_ms"])
                    send = monitor.request_via
                    def local_request(port, address, method, timeout):
                        self.assertEqual((port,method,timeout),(17532,'GET',4))
                        dest = selfreport.FIXED_URLS.index(address)
                        return send(health, f"https://{LO}:{doh[1]}/obs/{dest}", method, timeout)
                    with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(crt)}), \
                            mock.patch.object(monitor, "request_via", side_effect=local_request):
                        for check, field_name, value in [(selfreport.lookup,"vpn",False),
                                                         (selfreport.stack,"os","Linux"),
                                                         (selfreport.timing,"tls",221)]:
                            events.clear()
                            observation=check(True,dict(running=True,healthy=True))
                            self.assertTrue(observation['ok'],observation)
                            self.assertEqual(observation[field_name],value)
                            self.assertEqual(events,[("pre",mid),("main",last),("post",doh)])
                    # Keep both HTTP sockets open, including their inner relay
                    # trackers, to verify that only real LAN clients are counted.
                    with contextlib.ExitStack() as live:
                        exits = []
                        previous = self.sample(api, cfg, proc.pid, exits)
                        for site, role, target in [(ECHO, "post", last), (STREAM, "media", media)]:
                            events.clear()
                            live.enter_context(self.live_echo(ingress, site))
                            self.assertEqual(events, [("pre", mid), ("main", target), (role, site)])
                            exits.append("fixture-" + role)
                            previous = self.sample(api, cfg, proc.pid, exits, previous)
                    for query, role, target in [(QUERY, "post", last), (MEDIA_QUERY, "media", media)]:
                        events.clear()
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                            s.settimeout(5)
                            s.sendto(query, (LO, dns_port))
                            reply = s.recv(4096)
                            self.assertEqual(reply[:2], query[:2])
                            self.assertIn(ANSWER, reply)
                        self.assertEqual(events[:3], [("pre", mid), ("main", target), (role, doh)])
                    # Repeat both names before their 60-second TTL elapses. The actual
                    # resolver must return valid records without a new upstream request.
                    before=len(https.dns_queries)
                    for query in (QUERY, MEDIA_QUERY):
                        repeated=b'XY'+query[2:]
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                            s.settimeout(5)
                            s.sendto(repeated,(LO,dns_port))
                            reply=s.recv(4096)
                            self.assertEqual(reply[:2],repeated[:2])
                            self.assertIn(ANSWER,reply)
                    self.assertEqual(len(https.dns_queries),before)
                    # The DoH client keeps two TLS sessions open, but no LAN client is active.
                    self.sample(api, cfg, proc.pid, [])
                except Exception:
                    proc.terminate()
                    print("SOCKS events:", events, "Core log:", proc.communicate(timeout=5)[0])
                    raise
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
