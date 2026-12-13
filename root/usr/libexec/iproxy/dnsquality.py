"""DNS performance diagnostics; no route changes, timing manipulation or fallback.

Only the supervisor's existing DNS health probes populate this bounded window.
Samples describe the local listener, not cache misses, clients or a remote RTT.
"""
from collections import deque
import math
from urllib.parse import urlsplit

MODES = {'balanced': ('lru', 4096), 'speed': ('arc', 8192), 'stable': ('lru', 8192)}
MAX_SAMPLES = 40
CACHE_SIZES = ('auto','1024','2048','4096','8192','16384','32768')


def options(main):
    mode = main.get('dns_quality_mode', 'balanced')
    if not isinstance(mode, str) or mode not in MODES:
        raise ValueError('DNS 优化倾向无效')
    for key in ('dns_optimize', 'dns_consistency'):
        if str(main.get(key, '1')) not in ('0', '1'):
            raise ValueError('DNS 优化开关无效')
    optimize = str(main.get('dns_optimize', '1')) == '1'
    consistency = str(main.get('dns_consistency', '1')) == '1'
    algorithm, size = MODES[mode] if optimize else MODES['balanced']
    capacity=main.get('dns_cache_size','auto') or 'auto'
    if not isinstance(capacity,str) or capacity not in CACHE_SIZES:raise ValueError('DNS 缓存容量无效')
    if capacity!='auto':size=int(capacity)
    return dict(mode=mode, optimize=optimize, consistency=consistency,
                algorithm=algorithm, cache_size=size)


def cache_config(main):
    o = options(main)
    return {'cache-algorithm': o['algorithm'], 'cache-max-size': o['cache_size']}


def binding(config):
    """Inspect configured ordinary and policy DNS bindings, not packet paths.

    Never use this diagnostic to relax guard decisions or change resolvers.
    """
    dns = config.get('dns', {})
    last = next((x.get('proxy') for x in config.get('listeners', []) if x.get('name') == 'health'), None)
    groups = {g.get('name') for g in config.get('proxy-groups', [])}
    if last not in ('MAIN', 'POST') or last not in groups or not dns.get('enable'):
        return dict(ok=None, message='未能核对当前正式链路的 DNS 配置')

    def bound(items, permitted):
        if not isinstance(items, list) or not items:
            return False
        for s in items:
            if not isinstance(s, str) or s.count('#') != 1:
                return False
            endpoint, group = s.rsplit('#', 1)
            try:
                u = urlsplit(endpoint)
                if u.scheme != 'https' or not u.hostname or group not in permitted or group not in groups:
                    return False
            except ValueError:
                return False
        return True

    ok = bound(dns.get('nameserver'), {last})
    # There is no direct fallback in the generated ordinary DNS config.
    ok = ok and not dns.get('fallback') and not dns.get('direct-nameserver')
    allowed = {last, 'MEDIA'}
    policies = dns.get('nameserver-policy', {})
    ok = ok and isinstance(policies, dict) and all(bound(v, allowed) for v in policies.values())
    return dict(ok=bool(ok), group=last,
                message='普通 DNS 配置绑定最终代理组；策略 DNS 仍遵循现有规则' if ok else 'DNS 上游绑定与预期配置不一致，请核对当前配置')


def finite_ms(v):
    return isinstance(v, (float, int)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


class Window:
    def __init__(self):
        self.samples = deque(maxlen=MAX_SAMPLES)
        self.route_key = None
        self.epoch = 0
        self.settings = options({})
        self.bound = dict(ok=None, message='等待正式核心配置')
        self.domain = 'example.org'

    def clear(self):
        self.samples.clear()
        self.epoch += 1

    def start(self, main, config):
        self.settings = options(main)
        self.domain = main.get('dns_test_host') or 'example.org'
        self.bound = binding(config) if self.settings['consistency'] else dict(ok=None, message='一致性诊断已关闭')
        self.route_key = None
        self.clear()

    def path_changed(self, groups):
        key = tuple((g.get('name'), g.get('now'), g.get('resource_id')) for g in groups)
        if key != self.route_key:
            self.route_key = key
            self.clear()
            return True
        return False

    def record(self, checks, epoch):
        if epoch != self.epoch:
            return False
        dns = checks.get('dns', {})
        if not isinstance(dns.get('ok'), bool) or not finite_ms(dns.get('ms')):
            return False
        stamp = checks.get('stamp')
        if not isinstance(stamp, int) or isinstance(stamp, bool) or stamp <= 0:
            return False
        # No timeout classification from mere latency or a generic failure.
        timeout = dns.get('timeout')
        timeout = timeout if isinstance(timeout, bool) else None
        self.samples.append(dict(stamp=stamp, ms=round(dns['ms'], 1), ok=dns['ok'],
                                 timeout=False if dns['ok'] else timeout))
        return True

    def status(self):
        data = list(self.samples)
        successes = sorted(x['ms'] for x in data if x['ok'])
        n = len(successes)
        total = len(data)
        p50 = round((successes[(n-1)//2] + successes[n//2])/2, 1) if n else None
        p95 = successes[(95*n-1)//100] if n else None
        # Only adjacent successful probes; never bridge over failed samples.
        diffs = [abs(a['ms']-b['ms']) for a,b in zip(data,data[1:]) if a['ok'] and b['ok']]
        known = sum(x['timeout'] is not None for x in data)
        timeouts = sum(x['timeout'] is True for x in data)
        return dict(self.settings, binding=dict(self.bound), domain=self.domain,
                    count=total, success=n, failed=total-n, limit=MAX_SAMPLES,
                    mean_ms=round(sum(successes)/n,1) if n else None,
                    p50_ms=p50, p95_ms=p95, jitter_ms=round(sum(diffs)/len(diffs),1) if diffs else None,
                    failure_pct=round(100*(total-n)/total,1) if total else None,
                    timeout_pct=round(100*timeouts/total,1) if total and known==total else None,
                    timeout_count=timeouts, timeout_known=known,
                    cache_hit_pct=None, samples=data, stamp=data[-1]['stamp'] if data else None,
                    scope='本机正式核心 DNS 健康探测；可能命中缓存，不代表客户端全部查询')
