"""Apply a validated stage choice to the supervisor's existing Mihomo process.

The supervisor owns the interlock, validation, durable config and fallback. Keep
the actual loaded graph separate from the effective policy. A custom selector
may still contain alternatives after the user pins one of its leaves.
"""
import json
import re
import time
from urllib.parse import urlsplit

import monitor
import switching
import exit_race

ROLES = switching.ROLES
CHECK_FIELDS = {'ipinfo_enabled', 'strict_interval', 'confirm_retry', 'auto_exitip',
                'exit_retry', 'exit_retry_seconds'} | exit_race.FIELDS
FIELDS = CHECK_FIELDS | {'pre', 'post', 'post_match'} | {
    role.lower() + '_' + field for role in ROLES for field in (
        'mode', 'id', 'switch_policy', 'switch_timed', 'switch_latency',
        'switch_fault', 'switch_capacity', 'switch_interval', 'switch_ping',
        'switch_failures', 'switch_cooldown', 'switch_tolerance', 'switch_probe',
        'switch_strikes')
}
TYPES = {'select': 'Selector', 'url-test': 'URLTest', 'fallback': 'Fallback',
         'load-balance': 'LoadBalance'}


class HotApplyError(RuntimeError):
    """The supervisor must lock and start the validated configuration afresh."""


def eligible(old, new):
    """Compare complete UCI snapshots, including sources, limits and clients."""
    def fixed(settings):
        main = settings['main']
        return dict(settings, main={k: v for k, v in main.items() if k not in FIELDS})

    return (all(isinstance(s, dict) and isinstance(s.get('main'), dict)
                and str(s['main'].get('enabled')) == '1' for s in (old, new))
            and fixed(old) == fixed(new))


def _index(cfg, key):
    return {p['name']: p for p in cfg[key]}


def _base(cfg):
    """Only the final stage reference may vary in existing listeners and rules."""
    out = {k: v for k, v in cfg.items()
           if k not in ('proxies', 'proxy-groups', 'tcp-concurrent')}
    last = 'POST' if 'POST' in _index(cfg, 'proxy-groups') else 'MAIN'

    def rule(s):
        return s[:-len(last)] + '@exit' if s.endswith(',' + last) else s

    def servers(values):
        return [s[:-len(last)] + '@exit' if s.endswith('#' + last) else s for s in values]

    out['listeners'] = [dict(l, proxy='@exit') if l['name'] == 'health'
                        and l.get('proxy') == last else l for l in cfg['listeners']]
    out['rules'] = [rule(r) for r in cfg['rules']]
    out['sub-rules'] = {k: [rule(r) for r in rules] for k, rules in cfg['sub-rules'].items()}
    out['rule-providers'] = {k: dict(v, proxy='@exit') if v.get('proxy') == last else v
                             for k, v in cfg['rule-providers'].items()}
    dns = out['dns'] = dict(cfg['dns'])
    if 'nameserver' in dns:
        dns['nameserver'] = servers(dns['nameserver'])
    if 'nameserver-policy' in dns:
        dns['nameserver-policy'] = {k: servers(v) for k, v in dns['nameserver-policy'].items()}
    return out


def _pins(loaded, wanted):
    """Return the pins that project loaded selectors to the wanted policy.

    A URL-test group with multiple members can fall back even if its fixed
    preference is set. Never use such a preference for a user's explicit pin.
    """
    if loaded == wanted:
        return {}
    if any(loaded.get(k) != wanted.get(k) for k in set(loaded) | set(wanted)
           if k not in ('proxy-groups', 'proxies')):
        return None
    src, dst = (_index(c, 'proxy-groups') for c in (loaded, wanted))
    if src.keys() != dst.keys():
        return None
    nodes, target = (_index(c, 'proxies') for c in (loaded, wanted))
    # Resource IDs deliberately omit credentials. Compare full definitions,
    # including credentials, transport options and every upstream dialer.
    if any(nodes.get(n) != p for n, p in target.items()):
        return None
    pins, dormant = {}, set()
    for name, g in src.items():
        w = dst[name]
        if g == w:
            continue
        if (name not in ROLES or g['type'] != 'select' or w['type'] != 'url-test'
                or len(w['proxies']) != 1 or w['proxies'][0] not in g['proxies']
                or not all(n in nodes for n in g['proxies'])):
            return None
        pins[name] = w['proxies'][0]
        dormant.update(set(g['proxies']) - {pins[name]})
    return pins if nodes.keys() - target.keys() == dormant else None


def _read(secret, cfg):
    """Check the actual graph, including nested groups and dialer links."""
    data = monitor.api(secret, '/proxies', timeout=3)['proxies']
    groups = _index(cfg, 'proxy-groups')
    if 'MAIN' not in groups or any((r in data) != (r in groups) for r in ROLES):
        raise HotApplyError('核心链路层级与配置不一致')
    for n, g in groups.items():
        live = data[n]
        if (live['type'] != TYPES[g['type']] or live['all'] != g['proxies']
                or (g['type'] != 'load-balance' and live.get('now') not in g['proxies'])):
            raise HotApplyError('核心策略组与配置不一致')
    for p in cfg['proxies']:
        if data[p['name']].get('dialer-proxy', '') != p.get('dialer-proxy', ''):
            raise HotApplyError('核心节点上游与配置不一致')
    return {n: data[n].get('now') for n in groups}


def renew_dns(secret, config):
    """Retire only the core's established, tagged DoH transports after a PUT.

    Resolver HTTP keepalives survive a selector edit, even for uncached names.
    An empty inbound name alone also matches nested client dialers. Require an
    exact resolver IP, port, explicit outbound tag and internal TCP metadata.
    Failure must not lead to disconnecting all clients in ordinary mode.
    """
    try:
        dns = (config or {}).get('dns') or {}
        if not dns.get('enable'):
            return True
        urls = set(dns.get('nameserver', []))
        for values in dns.get('nameserver-policy', {}).values():
            urls.update(values)
        targets = set()
        for url in urls:
            u = urlsplit(url)
            if u.scheme == 'https' and u.fragment in ('POST', 'MAIN', 'MEDIA'):
                targets.add((u.hostname, str(u.port or 443), u.fragment))
        if not targets:
            return True
        snapshot = monitor.api(secret, '/connections', timeout=1.5)
        deadline = time.monotonic() + 1.5
        for row in snapshot.get('connections') or ():
            m = row.get('metadata') or {}
            tag = m.get('specialProxy')
            endpoint = (m.get('destinationIP'), str(m.get('destinationPort')), tag)
            ident = row.get('id', '')
            if (endpoint not in targets or tag not in (row.get('chains') or ())
                    or m.get('type') != 'Inner' or m.get('network') != 'tcp'
                    or m.get('inboundName') != '' or str(m.get('sourcePort')) != '0'
                    or m.get('host') or m.get('sourceIP')
                    or not re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', ident)):
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                monitor.api(secret, '/connections/' + ident, 'DELETE', timeout=remaining)
            except monitor.APIError as exc:
                if exc.status != 404:
                    return False
        return True
    except Exception:
        return False


def _select(secret, role, name):
    # role is always a literal PRE, MAIN or POST, never a source-supplied URL.
    monitor.api(secret, '/proxies/' + role, 'PUT', {'name': name}, timeout=2)


def apply(secret, before, after, *, loaded=None, before_reload=None):
    """Return 'selector', 'reload' or 'unchanged' after authenticated readback.

    Call only after eligible(), policy.build() and the bundled core's -t.
    Replace the supervisor's loaded snapshot only on 'reload'. Always install
    the effective 'after' policy for the custom and capacity managers.
    The optional before_reload interlock runs before a graph update only.
    """
    if loaded is None:
        loaded = before
    try:
        if (not secret or any(c['secret'] != secret or c['mode'] != 'rule'
                              or c['profile']['store-selected'] is not False
                              for c in (loaded, before, after))
                or _base(before) != _base(after) or _base(loaded) != _base(before)):
            raise HotApplyError('配置变更超出链路热切换范围')
        current = _read(secret, loaded)
        previous, desired = _pins(loaded, before), _pins(loaded, after)
        # Returning to an automatic policy must also reset a prior user pin.
        # Multiple simultaneous edits use one graph update, never a mixed chain.
        if (previous is not None and desired is not None
                and previous.keys() <= desired.keys()):
            changes = [r for r, n in desired.items()
                       if previous.get(r) != n or current[r] != n]
            if not changes and before == after:
                return 'unchanged'
            if len(changes) == 1:
                role = changes[0]
                _select(secret, role, desired[role])
                actual = _read(secret, loaded)
                if any(actual[r] != n for r, n in desired.items()):
                    raise HotApplyError('未能确认已选择指定节点')
                renew_dns(secret, after)
                return 'selector'

        # Reload exactly the locally validated payload. Never accept a path,
        # force listener recreation, or expose the payload in status/logs.
        prior, next_groups = (_index(c, 'proxy-groups') for c in (before, after))
        keep = {r: current[r] for r in ROLES if r in prior and prior[r]['type'] == 'select'
                and prior[r] == next_groups.get(r) and len(prior[r]['proxies']) > 1}
        payload = json.dumps(after, ensure_ascii=False, allow_nan=False)
        if before_reload is not None:
            before_reload()
        monitor.api(secret, '/configs', 'PUT', {'payload': payload}, timeout=8)
        actual = _read(secret, after)
        # With store-selected=false, Mihomo initializes unchanged selectors to
        # their first member on reload. Retain the other stages' active choices.
        restore = {r: n for r, n in keep.items() if actual[r] != n}
        for r, n in restore.items():
            _select(secret, r, n)
        if restore:
            actual = _read(secret, after)
            if any(actual[r] != n for r, n in keep.items()):
                raise HotApplyError('未能确认其他链路的原有选择')
            renew_dns(secret, after)
        return 'reload'
    except HotApplyError:
        raise
    except Exception:
        # Never relay HTTP errors, source names or core response bodies to LuCI.
        raise HotApplyError('核心热切换未通过核验') from None
