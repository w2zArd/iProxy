"""Trusted regional rule sets; no user-supplied provider URL or direct DNS fallback.
The optional kernel shortcut is deliberately more conservative than core matching.
"""
import functools
import hashlib
import ipaddress
import os
import shutil
from pathlib import Path

BASE = Path('/usr/share/iproxy/regions')
REGIONS = ('CN', 'HK', 'TW', 'SG', 'US', 'JP')
ORIGIN = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/'


def flag(m,k,default=False):
    return str(m.get(k,'1' if default else '0'))=='1'


def options(m):
    region=m.get('region','none')
    mode=m.get('region_mode','combined')
    if region not in REGIONS+('none',) or mode not in ('combined','ip','fast'):
        raise ValueError('区域绕过模式无效')
    hours=str(m.get('region_hours') or '24')
    if not hours.isdecimal() or not 6<=int(hours)<=168:
        raise ValueError('区域规则更新周期须为 6–168 小时')
    return region,mode,flag(m,'region_update',True),int(hours)*3600


def fastpath(m):
    region,mode,_,_=options(m)
    # Layer 3 cannot establish that an encrypted connection is not a blocked or
    # forced-proxy domain. Fall back to core whenever these precedences matter.
    if mode!='fast' or region!='CN' or not flag(m,'transparent',True):return False
    if any(flag(m,k) for k in ('domain_whitelist','stream')):return False
    if m.get('block_domains') or m.get('proxy_domains'):return False
    # Only the mainland IPv4 snapshot is included in the kernel shortcut.
    return True


def definitions(m,last):
    region,mode,update,seconds=options(m)
    if region=='none':return {}
    r=region.lower()
    def entry(behavior,filename,url,remote):
        out=dict(type='file',behavior=behavior,format='mrs',path='./'+filename)
        if remote:out.update(type='http',url=url,proxy=last,interval=seconds,**{'size-limit':16*1024*1024})
        return out
    # A mutable core IP list must never diverge from the static nft set.
    out={'region':entry('ipcidr',r+'.mrs',ORIGIN+'geoip/'+r+'.mrs',update and not fastpath(m))}
    if region=='CN' and mode!='ip':
        out['region-site']=entry('domain','cn-site.mrs',ORIGIN+'geosite/cn.mrs',update)
    return out


def seed(name,entry):
    filename=Path(entry['path']).name
    return BASE/('cn-site-seed.mrs' if name=='region-site' else filename)


def prepare(config,run):
    for name,entry in config.get('rule-providers',{}).items():
        source=seed(name,entry)
        target=Path(run)/Path(entry['path']).name
        # Always use the bundled snapshot for a file provider (not stale HTTP
        # data). Seed HTTP providers locally so boot never requires a download.
        if entry['type']=='file' or not target.is_file():
            tmp=target.with_name(target.name+'.seed')
            shutil.copyfile(source,tmp);os.chmod(tmp,0o600);os.replace(tmp,target)
        if entry['type']=='http' and target.read_bytes()==source.read_bytes():
            # Start a background update immediately on the first real launch.
            os.utime(target,(1,1))


@functools.lru_cache(maxsize=2)
def _cidrs(path):
    rows=[]
    for line in Path(path).read_text().splitlines():
        n=ipaddress.IPv4Network(line,strict=True)
        if not n.is_global or not n.network_address.is_global or not n.broadcast_address.is_global:
            raise ValueError('区域 IPv4 快速路径规则含非公网地址')
        rows.append(n)
    rows=list(ipaddress.collapse_addresses(rows))
    if not rows or len(rows)>12000:raise ValueError('区域 IPv4 快速路径规则数量异常')
    return tuple(str(n) for n in rows)


def cidrs():return _cidrs(str(BASE/'cn.cidr'))


def status(m,config,run):
    region,mode,update,seconds=options(m)
    rows=[]
    for name,entry in config.get('rule-providers',{}).items():
        source=seed(name,entry);f=Path(run)/Path(entry['path']).name
        try:
            size=f.stat().st_size
            if not 0<size<=16*1024*1024:raise OSError()
            initial=hashlib.sha256(f.read_bytes()).digest()==hashlib.sha256(source.read_bytes()).digest()
            label='内置抖音域名种子' if initial and name=='region-site' else '内置 IP 快照' if initial else '规则缓存（核心更新）'
            rows.append(dict(name=name,source=label,stamp=int(f.stat().st_mtime) if not initial else None,auto=entry['type']=='http'))
        except (OSError,ValueError):rows.append(dict(name=name,source='规则文件不可用',auto=False))
    fast=fastpath(m)
    msg='仅 IP 分流' if region!='CN' or mode=='ip' else '域名 + IP 核心分流'
    if region=='none':msg='区域绕过关闭'
    elif fast:msg='中国大陆 IPv4 防火墙快速路径（固定 IP 快照）+ 核心域名分流'
    elif mode=='fast':msg+='；快速路径条件不满足，已回退核心分流'
    return dict(region=region,mode=mode,fast=fast,update=update,hours=seconds//3600,items=rows,message=msg)
