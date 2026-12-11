"""Separate upstream resolution for local node setup, never a client DNS fallback."""
import ipaddress
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

RESOLV_FILES=('/tmp/resolv.conf.d/resolv.conf.auto','/tmp/resolv.conf.auto','/etc/resolv.conf')

def endpoint(value):
    value=str(value).strip()
    if not value or len(value)>1024 or any(c.isspace() for c in value) or '#' in value or '@' in value:
        raise ValueError('DNS 地址无效')
    u=urlsplit(value) if '://' in value else urlsplit('//'+value)
    if u.scheme not in ('','udp','tcp','tls','https') or not u.hostname or u.username or u.password or u.fragment or u.port==0:
        raise ValueError('DNS 地址协议无效')
    addr=ipaddress.IPv4Address(u.hostname)
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr==ipaddress.IPv4Address('255.255.255.255'):
        raise ValueError('不能使用回环、链路本地或广播 DNS')
    if u.scheme=='https':
        if not u.path or not u.path.startswith('/') or u.query:raise ValueError('DoH 需要路径且不接受查询参数')
    elif u.path or u.query:raise ValueError('仅 DoH 支持路径和查询参数')
    return value

def ip_of(value):
    return (urlsplit(value) if '://' in value else urlsplit('//'+value)).hostname

def command(*args):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=2)
        return json.loads(p.stdout) if not p.returncode else None
    except (OSError,ValueError,subprocess.SubprocessError):return None

def local_ips():
    rows=command('ip','-j','-4','addr','show') or []
    return {a.get('local') for r in rows for a in r.get('addr_info',[]) if a.get('family')=='inet'}

def discover(local=None):
    local=local_ips() if local is None else local
    found=[]
    def add(x):
        try:
            x=endpoint(x)
            if ip_of(x) not in local and x not in found:found.append(x)
        except (ValueError,TypeError):pass
    # Prefer netifd's upstream resolver list; never use a loopback stub.
    for path in RESOLV_FILES:
        try:
            for line in Path(path).read_text().splitlines():
                m=re.match(r'^\s*nameserver\s+(\S+)',line)
                if m:add(m.group(1))
        except OSError:pass
        if found:return found[:3],path
    for iface in ('lan','wan'):
        obj=command('ubus','-t','1','call','network.interface.'+iface,'status') or {}
        for addr in obj.get('dns-server',[]):add(addr)
        if found:return found[:3], 'netifd '+iface
    # One-arm routers may not publish a resolver list. The default gateway is
    # only a candidate, and is checked separately; it need not run DNS.
    for r in sorted(command('ip','-j','-4','route','show','default') or [],key=lambda r:r.get('metric',0)):
        if r.get('gateway'):add(r['gateway'])
    return found[:3], '默认网关候选' if found else '未发现上游 DNS'

def resolve(main):
    local=local_ips()
    def manual(value):
        value=endpoint(value)
        if ip_of(value) in local:raise ValueError('引导 DNS 不能指向本机地址，避免递归')
        return value
    primary=str(main.get('bootstrap_dns') or '').strip()
    if primary:
        boot=[manual(primary)];origin='手动配置'
    else:boot,origin=discover(local)
    fallback=main.get('bootstrap_fallback')
    if fallback and manual(fallback) not in boot:boot.append(manual(fallback))
    if not boot:raise ValueError('未发现可用的上游 DNS 配置，请手动设置引导 DNS')
    node=[manual(main['node_dns'])] if main.get('node_dns') else list(boot)
    fallback=main.get('node_dns_fallback')
    if fallback and manual(fallback) not in node:node.append(manual(fallback))
    return boot,node,origin
