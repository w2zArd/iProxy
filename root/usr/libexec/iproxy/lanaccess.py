"""Scoped local IPv4 exceptions. Never adds routes or permits public prefixes.

Automatic exceptions are directly connected private routes on the configured
LAN. Additional CIDRs must be explicitly approved and covered by an actual
non-default private route. The nft rules also check the destination interface.
Normal DNS remains under iProxy control in both live and locked modes.
"""
import ipaddress
import json
import os
import re
import subprocess
import time

PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
IFNAME = re.compile(r'[A-Za-z0-9_.-]{1,15}\Z')
_cache = None


def private(network):
    return any(network.subnet_of(parent) for parent in PRIVATE)


def options(main):
    raw=main.get('lan_networks', [])
    if isinstance(raw,str):raw=raw.split()
    if not isinstance(raw,list) or len(raw)>64:
        raise ValueError('内部网段最多 64 条，请使用 IPv4 CIDR')
    result=[]
    for value in raw:
        try:
            if not isinstance(value,str) or '/' not in value:raise ValueError()
            net=ipaddress.IPv4Network(value,strict=True)
            if not private(net):raise ValueError()
        except ValueError:
            raise ValueError('内部网段必须是规范的 RFC1918 IPv4 CIDR，不允许公网或默认路由') from None
        if net not in result:result.append(net)
    return result


def snapshot():
    global _cache
    now=time.monotonic()
    if _cache is not None and now-_cache[0]<4:return _cache[1]
    try:
        result=subprocess.run(['ip','-j','-4','route','show','table','main'],capture_output=True,text=True,timeout=2,env=dict(os.environ,LC_ALL='C'))
        if result.returncode or result.stderr.strip():raise ValueError()
        rows=json.loads(result.stdout)
        if not isinstance(rows,list):raise ValueError()
    except (OSError,ValueError,subprocess.SubprocessError):rows=[]
    _cache=(now,rows)
    return rows


def resolve(main,mode,rows=None):
    manual=options(main)
    if str(main.get('lan_access','1'))!='1' or (mode=='lock' and str(main.get('lan_lock_access','1'))!='1'):
        return ()
    lan=main.get('lan','br-lan')
    auto=str(main.get('lan_auto','1'))=='1'
    if not auto and not manual:return ()
    if rows is None:
        if not os.path.exists('/sys/class/net/'+lan):return ()
        rows=snapshot()
    candidates=[]
    for row in rows:
        if not isinstance(row,dict):continue
        dev=row.get('dev','')
        if not isinstance(dev,str) or not IFNAME.fullmatch(dev) or dev in ('lo','.','..'):continue
        if row.get('type','unicast')!='unicast' or row.get('nexthops') or 'linkdown' in row.get('flags',[]):continue
        try:
            net=ipaddress.IPv4Network(row.get('dst','default'),strict=True)
        except (ValueError,TypeError):continue
        if not private(net):continue
        connected=row.get('scope')=='link' and not row.get('gateway') and not row.get('via')
        candidates.append((net,dev,connected))
    out=set()
    for net,dev,connected in candidates:
        if auto and connected and dev==lan:out.add((str(net),dev))
    for net in manual:
        # A manual exception must be fully covered by a specific route. Prefer
        # the most specific covering route and reject ambiguous multipath ties.
        covering=[r for r in candidates if net.subnet_of(r[0])]
        if not covering:continue
        best=max(r[0].prefixlen for r in covering)
        devs={r[1] for r in covering if r[0].prefixlen==best}
        if len(devs)==1:out.add((str(net),next(iter(devs))))
    return tuple(sorted(out))
