"""Offline stage changes against a simulated controller and an optional real core."""
import contextlib
import copy
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import test_chain as fixture
import hotapply
import monitor
import policy
import switching


def options(**edits):
    cfg = dict(enabled='1', schema='4', pre='1', post='1', transparent='0',
               bootstrap_dns='192.0.2.1', test_url='https://127.0.0.1/test')
    for role in policy.ROLES:
        cfg[role + '_mode'] = 'auto'
        cfg[role + '_switch_policy'] = 'custom'
    return dict(cfg, **edits)


def pools(port):
    result = {}
    for role in policy.ROLES:
        result[role] = []
        for suffix in ('A', 'B'):
            name = role + suffix
            result[role].append(dict(name=name, type='socks5', server=fixture.LO,
                                     port=port(name), username=name, password='pass12345',
                                     _id=name, _kind='node'))
    return result


class HotApply(unittest.TestCase):
    def test_only_stage_settings(self):
        old = {'main': options(), 'a': {'.type': 'node', 'label': 'a'}}
        for changes in (dict(pre='0'), dict(post='0'), dict(main_id='new'),
                        dict(post_switch_failures='6'), dict(pre_mode='fixed'), {}):
            self.assertTrue(hotapply.eligible(old, dict(old, main=options(**changes))))
        for changes in (dict(enabled='0'), dict(strict_exit='1'), dict(lan='eth0'),
                        dict(main_switch_unknown='1'), dict(transparent='1'), dict(dns='x')):
            self.assertFalse(hotapply.eligible(old, dict(old, main=options(**changes))))
        self.assertFalse(hotapply.eligible(None, old))
        self.assertFalse(hotapply.eligible(old, dict(old, a={'label': 'b'})))

    def setUp(self):
        self.nodes = pools(lambda name: 1080)
        self.old = policy.build(options(), self.nodes, 'secret')
        self.fixed = policy.build(options(main_mode='fixed', main_id='mainB'), self.nodes, 'secret')

    def test_only_safe_selector_pins(self):
        self.assertEqual(hotapply._pins(self.old, self.fixed), {'MAIN': 'mainB'})
        # The selector stays live with multiple leaves, but all managers must
        # see the validated effective single-member policy.
        manager = switching.Manager(options(main_mode='fixed', main_id='mainB'), self.fixed, {})
        self.assertEqual(set(manager.roles), {'PRE', 'POST'})
        auto = policy.build(options(main_switch_policy='inherit'), self.nodes, 'secret')
        self.assertIsNone(hotapply._pins(auto, self.fixed))
        for change in (dict(password='other'), {'dialer-proxy': 'POST'}):
            changed = copy.deepcopy(self.fixed)
            next(n for n in changed['proxies'] if n['name'] == 'mainB').update(change)
            self.assertIsNone(hotapply._pins(self.old, changed))
        self.assertIsNone(hotapply._pins(self.old, dict(self.fixed, **{'tcp-concurrent': False})))

    def test_rejects_non_stage_changes_before_api(self):
        for change in (dict(secret='other'), dict(listeners=[]), dict(rules=['MATCH,DIRECT']),
                       {'external-controller': '0.0.0.0:17534'}, dict(dns={})):
            with patch.object(monitor, 'api') as api:
                with self.assertRaises(hotapply.HotApplyError):
                    hotapply.apply('secret', self.old, dict(self.fixed, **change))
                api.assert_not_called()

    def test_post_retargets_existing_endpoints_only(self):
        common = options(transparent='1', stream='1', device_default='proxy',
                         region='CN', proxy_domains=['proxy.test'])
        cfg = lambda post: policy.build(dict(common, post=post), self.nodes, 'secret')
        self.assertEqual(hotapply._base(cfg('1')), hotapply._base(cfg('0')))
        bad = cfg('0')
        bad['listeners'][0]['port'] += 1
        self.assertNotEqual(hotapply._base(cfg('1')), hotapply._base(bad))
        bad = cfg('1')
        bad['listeners'][0]['proxy'] = 'MAIN'
        self.assertNotEqual(hotapply._base(cfg('1')), hotapply._base(bad))

    def test_dns_cleanup_never_closes_untagged_dialers_or_clients(self):
        ident = '01234567-89ab-cdef-0123-456789abcdef'
        m = dict(type='Inner', network='tcp', sourcePort='0', inboundName='',
                 specialProxy='POST', destinationIP='1.1.1.1', destinationPort='443')
        exact = dict(id=ident, metadata=m, chains=['postA', 'POST'])
        rows = [dict(exact, metadata=dict(m, **changes)) for changes in (
            dict(type='Socks5'), dict(inboundName='gateway'), dict(specialProxy=''),
            dict(destinationIP='9.9.9.9'), dict(destinationPort='8443'), dict(sourcePort='29999'),
            dict(host='user.test'), dict(network='udp'))]
        rows += [dict(exact, id='../other'), dict(exact, chains=['mainA', 'MAIN']), exact]
        with patch.object(monitor, 'api', return_value={'connections': rows}) as api:
            self.assertTrue(hotapply.renew_dns('secret', self.fixed))
            self.assertEqual(len(api.call_args_list), 2)
            self.assertEqual(api.call_args.args, ('secret', '/connections/' + ident, 'DELETE'))
        with patch.object(monitor, 'api', side_effect=OSError()):
            self.assertFalse(hotapply.renew_dns('secret', self.fixed))

    def test_204_without_changed_selection_is_a_failure(self):
        data = {}
        for p in self.old['proxies']:
            data[p['name']] = {'dialer-proxy': p.get('dialer-proxy', '')}
        for g in self.old['proxy-groups']:
            data[g['name']] = dict(type='Selector', now=g['proxies'][0], all=g['proxies'])
        with patch.object(monitor, 'api', return_value={'proxies': data}) as api:
            with self.assertRaises(hotapply.HotApplyError):
                hotapply.apply('secret', self.old, self.fixed)
            self.assertEqual([c.args[1] for c in api.call_args_list],
                             ['/proxies', '/proxies/MAIN', '/proxies'])
        with patch.object(monitor, 'api', side_effect=OSError('private-source')):
            with self.assertRaises(hotapply.HotApplyError) as err:
                hotapply.apply('secret', self.old, self.fixed)
            self.assertNotIn('private-source', str(err.exception))


@unittest.skipUnless(fixture.CORE.is_file(), 'Set M_CORE to run the real-core switch test')
class HotApplyLive(unittest.TestCase):
    """All sockets are ephemeral loopback listeners. All destinations are local."""
    serve = fixture.ChainTest.serve

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.crt, key = Path(tmp.name) / 'cert.pem', Path(tmp.name) / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', key, '-out', cls.crt, '-days', '1', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=IP:127.0.0.1'], check=True, capture_output=True)
        cls.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls.load_cert_chain(cls.crt, key)

    def setUp(self):
        self.token = 'loopback-test'
        self.events, self.hops, self.calls = [], {}, []
        self.endpoint = self.serve(fixture.Endpoint).server_address
        self.doh = self.serve(fixture.Endpoint, self.tls).server_address

        def make_proxy(name):
            srv = self.serve(fixture.Proxy)
            srv.events, srv.role = self.events, name
            self.hops[name] = srv
            return srv.server_address[1]

        self.nodes = pools(make_proxy)
        for name, srv in self.hops.items():
            targets = [self.endpoint, self.doh]
            next_role = 'main' if name.startswith('pre') else 'post'
            if not name.startswith('post'):
                targets.extend(self.hops[next_role + suffix].server_address for suffix in 'AB')
            srv.allow = {addr: addr for addr in targets}
        used = set(range(17530, 17536))
        self.control, self.health, self.test_port, self.dns_port = (fixture.spare(used) for _ in range(4))
        self.main = options(test_url='https://127.0.0.1:%d/check' % self.test_port,
                            dns='https://127.0.0.1:%d/dns-query' % self.doh[1])
        self.loaded = self.cfg = self.build()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        f = Path(tmp.name) / 'config.yaml'
        f.write_text(json.dumps(self.cfg))
        self.proc = subprocess.Popen([fixture.CORE, '-d', tmp.name, '-f', f],
                                     env={**os.environ, 'SSL_CERT_FILE': str(self.crt)},
                                     stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        self.addCleanup(self.stop)
        self.pid = self.proc.pid
        api = monitor.api

        def loopback(secret, path, method='GET', body=None, **kwargs):
            if method != 'GET':
                self.calls.append((path, method, body))
            return api(secret, path, method, body, port=self.control, **kwargs)

        patched = patch.object(monitor, 'api', loopback)
        patched.start()
        self.addCleanup(patched.stop)
        for _ in range(150):
            try:
                if switching.current(self.token, 'MAIN') == 'mainA':
                    return
            except OSError:
                pass
            self.assertIsNone(self.proc.poll())
            time.sleep(.03)
        self.fail('Mihomo did not start on the assigned loopback port')

    def build(self):
        cfg = policy.build(self.main, self.nodes, self.token)
        cfg['external-controller'] = '%s:%d' % (fixture.LO, self.control)
        cfg['dns']['listen'] = '%s:%d' % (fixture.LO, self.dns_port)
        for key in ('default-nameserver', 'proxy-server-nameserver'):
            cfg['dns'][key] = ['%s:%d' % (fixture.LO, self.test_port)]
        self.assertEqual([l['name'] for l in cfg['listeners']], ['health'])
        cfg['listeners'][0]['port'] = self.health
        return cfg

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def change(self, expected, **updates):
        self.main.update(updates)
        after = self.build()
        self.calls.clear()
        lock_calls = []
        result = hotapply.apply(self.token, self.cfg, after, loaded=self.loaded,
                                before_reload=lambda: lock_calls.append(len(self.calls)))
        self.assertEqual(lock_calls, [0] if expected == 'reload' else [])
        self.assertEqual(result, expected)
        if result == 'reload':
            self.loaded = after
            path, method, body = self.calls[0]
            self.assertEqual((path, method), ('/configs', 'PUT'))
            self.assertEqual(set(body), {'payload'})
            self.assertEqual(json.loads(body['payload']), after)
        elif result == 'selector':
            self.assertTrue(self.calls[0][0].startswith('/proxies/'))
            for path, verb, _ in self.calls[1:]:
                self.assertTrue(path.startswith('/connections/'))
                self.assertEqual(verb, 'DELETE')
        else:
            self.assertEqual(self.calls, [])
        self.cfg = after
        self.assertIsNone(self.proc.poll())
        self.assertEqual(self.pid, self.proc.pid)

    def echo(self, s):
        s.sendall(b'GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
        with http.client.HTTPResponse(s) as response:
            response.begin()
            self.assertEqual(response.read(), b'iproxy-ok')

    @contextlib.contextmanager
    def route(self, *hops):
        self.events.clear()
        with socket.create_connection((fixture.LO, self.health), 3) as s:
            s.sendall(b'\x05\x01\x00')
            self.assertEqual(fixture.read(s, 2), b'\x05\x00')
            s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(fixture.LO)
                      + struct.pack('!H', self.endpoint[1]))
            self.assertEqual(fixture.read(s, 4), b'\x05\x00\x00\x01')
            fixture.read(s, 6)
            self.echo(s)
            dest = self.endpoint
            for name in reversed(hops):
                self.assertIn((name, dest), self.events)
                dest = self.hops[name].server_address
            yield s

    def test_selector_pins_reload_and_existing_socket(self):
        with self.route('preA', 'mainA', 'postA') as old:
            self.change('selector', main_mode='fixed', main_id='mainB')
            self.change('selector', pre_mode='fixed', pre_id='preB')
            self.change('selector', post_mode='fixed', post_id='postB')
            self.change('unchanged', main_switch_ping='250')
            with self.route('preB', 'mainB', 'postB'):
                self.echo(old)
            self.change('selector', main_id='mainA')
            with self.route('preB', 'mainA', 'postB'):
                self.echo(old)
            # Reset the old pin on return to auto. PRE and POST stay pinned.
            self.change('selector', main_id='mainB')
            self.change('reload', main_mode='auto')
            self.assertEqual(switching.current(self.token, 'MAIN'), 'mainA')
            # mainB remained available. postA is absent from the loaded core.
            self.change('selector', main_mode='fixed', main_id='mainB')
            self.change('reload', post_id='postA')
            with self.route('preB', 'mainB', 'postA'):
                self.echo(old)
            self.change('reload', main_id='mainA')
            with self.route('preB', 'mainA', 'postA'):
                self.echo(old)

    def test_interlock_aborts_before_graph_mutation(self):
        def reject():
            raise OSError('fixture lock failure')
        self.main['pre'] = '0'
        with self.assertRaises(hotapply.HotApplyError):
            hotapply.apply(self.token, self.cfg, self.build(), before_reload=reject)
        self.assertEqual(self.calls, [])
        with self.route('preA', 'mainA', 'postA'):
            pass

    def check_dns(self, query, role):
        self.events.clear()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(4)
            s.sendto(query, (fixture.LO, self.dns_port))
            reply = s.recv(4096)
        self.assertEqual(reply[:2], query[:2])
        self.assertIn(fixture.ANSWER, reply)
        self.assertIn((role, self.doh), self.events)

    def test_doh_moves_from_landing_to_main(self):
        # Different names force distinct upstream requests even with caching.
        self.check_dns(fixture.QUERY, 'postA')
        self.change('reload', post='0')
        self.check_dns(fixture.MEDIA_QUERY, 'mainA')

    def test_selector_renews_doh_without_interrupting_user_socket(self):
        self.check_dns(fixture.QUERY, 'postA')
        with self.route('preA', 'mainA', 'postA') as old:
            self.change('selector', post_mode='fixed', post_id='postB')
            self.assertEqual([c[1] for c in self.calls], ['PUT', 'DELETE'])
            self.check_dns(fixture.MEDIA_QUERY, 'postB')
            self.echo(old)

    def test_strict_close_also_retires_doh(self):
        self.check_dns(fixture.QUERY, 'postA')
        monitor.api(self.token, '/connections', 'DELETE')
        self.change('selector', post_mode='fixed', post_id='postB')
        self.assertEqual([c[1] for c in self.calls], ['PUT'])
        self.check_dns(fixture.MEDIA_QUERY, 'postB')

    def test_native_strategy_changes(self):
        for kind in ('url-test', 'select', 'fallback', 'load-balance'):
            with self.subTest(kind=kind):
                name = 'native-' + kind
                self.nodes['main'].append(dict(name=name, type=kind, _id=name,
                                               _kind='group', _members=['mainA', 'mainB']))
                self.change('reload', main_mode='fixed', main_id=name, main_switch_policy='inherit')
                self.assertEqual(switching.current(self.token, 'MAIN'), name)
        self.change('reload', main_switch_policy='custom')
        self.assertEqual(switching.current(self.token, 'MAIN'), 'mainA')

    def test_toggle_stages_and_preserve_unrelated_selector(self):
        monitor.api(self.token, '/proxies/MAIN', 'PUT', {'name': 'mainB'})
        self.change('reload', post='0')
        with self.route('preA', 'mainB'):
            pass
        self.change('reload', pre='0')
        with self.route('mainB'):
            pass
        self.change('reload', post='1', pre='1', post_mode='fixed', post_id='postB')
        with self.route('preA', 'mainB', 'postB'):
            pass


if __name__ == '__main__':
    unittest.main()
