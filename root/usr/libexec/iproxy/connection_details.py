"""On-demand, bounded, admin-only connection metadata. No traffic payloads or history."""
import ipaddress
import re
import time
import heapq
import json

INBOUNDS={'gateway','gateway-force','lan-socks'}
FILTERS={'all','direct','proxy','other'}
ROLES=('PRE','MAIN','POST','MEDIA')
LIMIT=60  # Per core category; bypass samples have their own budget.
BYPASS_LIMIT=60
RULES={'Domain','DomainSuffix','DomainKeyword','GeoSite','GeoIP','IPCIDR','RuleSet','Match',
       'Network','SubRules','AND','OR','NOT','SrcIPCIDR','DstPort','InName','Unknown'}

def ip(value):
    if not isinstance(value,str) or '%' in value:return ''
    try:return str(ipaddress.ip_address(value))
    except ValueError:return ''

def host(value):
    if not isinstance(value,str) or not 0<len(value)<=253:return ''
    if ip(value):return ip(value)
    s=value.rstrip('.').lower()
    return s if s and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?',p) for p in s.split('.')) else ''

def port(value):
    if isinstance(value,bool) or not isinstance(value,(int,str)) or not re.fullmatch(r'[0-9]{1,5}',str(value)):return None
    n=int(value)
    return n if 0<n<=65535 else None

def count(value):
    return min(value,9007199254740991) if type(value) is int and value>=0 else None

def connection_id(value):
    return value.lower() if isinstance(value,str) and re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',value) else ''

def rule_payload(kind,value):
    if kind in ('Domain','DomainSuffix','DomainKeyword','GeoSite','GeoIP','RuleSet','InName'):
        return host(value)
    if kind in ('IPCIDR','SrcIPCIDR') and isinstance(value,str) and len(value)<=60:
        try:return str(ipaddress.ip_network(value,strict=False))
        except ValueError:pass
    return ''

def core_rows(snapshot,cfg):
    if not isinstance(snapshot,dict) or 'connections' not in snapshot or not isinstance(snapshot['connections'],(list,type(None))):
        raise ValueError('invalid core snapshot')
    proxies={p['name']:p for p in cfg.get('proxies',[]) if isinstance(p,dict) and isinstance(p.get('name'),str)}
    groups={g['name'] for g in cfg.get('proxy-groups',[]) if isinstance(g,dict) and isinstance(g.get('name'),str)}
    for c in snapshot['connections'] or []:
        if not isinstance(c,dict):continue
        meta=c.get('metadata')
        if not isinstance(meta,dict) or meta.get('inboundName') not in INBOUNDS:continue
        chains=c.get('chains')
        names={x for x in chains if isinstance(x,str)} if isinstance(chains,list) else set()
        leaves=names & proxies.keys()
        # Never infer direct from a rule name or from the absence of a proxy.
        if leaves:kind='proxy'
        elif 'DIRECT' in names and not (names & {'REJECT','REJECT-DROP'}) and names<=groups|{'DIRECT'}:kind='direct'
        else:kind='other'
        roles=set(names & set(ROLES))
        via=set()
        for leaf in leaves:
            m=re.fullmatch(r'IPROXY_(PRE|MAIN|POST)_[0-9a-f]{32}',leaf)
            if m:roles.add(m[1])
            d=proxies[leaf].get('dialer-proxy')
            if isinstance(d,str) and d in ROLES:via.add(d)
        route=[r for r in ROLES if r in roles]
        previous=[r for r in ROLES if r in via and r not in roles]
        network=meta.get('network')
        rule=c.get('rule')
        rule=rule if isinstance(rule,str) and rule in RULES else ''
        start=c.get('start')
        if not isinstance(start,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)',start):start=''
        yield dict(id=connection_id(c.get('id')),kind=kind,scope='core',source=ip(meta.get('sourceIP')),
                   source_port=port(meta.get('sourcePort')),target=ip(meta.get('destinationIP')),
                   target_port=port(meta.get('destinationPort')),host=host(meta.get('host')) or host(meta.get('sniffHost')),
                   network=network.lower() if isinstance(network,str) and network.lower() in ('tcp','udp') else '',
                   inbound=meta['inboundName'],rule=rule,payload=rule_payload(rule,c.get('rulePayload')),
                   route=route,configured_dialer=previous,up=count(c.get('upload')),down=count(c.get('download')),start=start)

def bypass_rows(data):
    """Reuse the existing nft flow sets. Elements expire; not a connection table."""
    seen=set();families=set();bad=0;rows=[]
    for obj in data:
        for key in ('set','element'):
            item=obj.get(key,{})
            name=item.get('name')
            if name not in ('flow4','flow6'):continue
            families.add(name)
            for raw in item.get('elem',[]) or []:
                val=raw.get('elem',raw) if isinstance(raw,dict) else {}
                val=val.get('val',val) if isinstance(val,dict) else {}
                vals=val.get('concat') if isinstance(val,dict) else None
                if not isinstance(vals,list) or len(vals)!=5:bad+=1;continue
                source,target=ip(vals[0]),ip(vals[1]);network={6:'tcp',17:'udp','6':'tcp','17':'udp','tcp':'tcp','udp':'udp'}.get(vals[2]) if isinstance(vals[2],(str,int)) else None
                sp,dp=port(vals[3]),port(vals[4])
                if not source or not target or not network or not sp or not dp or (':' in source)!=(':' in target) or (':' in source)!=(name=='flow6'):
                    bad+=1;continue
                identity=(source,target,network,sp,dp)
                if identity in seen:continue
                seen.add(identity)
                rows.append(dict(id='',kind='direct',scope='bypass',source=source,source_port=sp,target=target,target_port=dp,
                                 host='',network=network,inbound='',rule='',payload='',route=[],configured_dialer=[],up=None,down=None,start=''))
    status='partial' if bad or families!={'flow4','flow6'} else 'observed'
    if not families:status='unavailable'
    return rows,status

def select(snapshot,cfg,path='all',query='',observed=None,bypass_status='unavailable',bypass_count=None):
    if not isinstance(path,str) or path not in FILTERS or not isinstance(query,str) or len(query)>128:
        raise ValueError('invalid filter')
    q=query.strip().lower()
    rows=list(core_rows(snapshot,cfg));totals={k:0 for k in ('direct','proxy','other')}
    buckets={k:[] for k in ('direct','proxy','other','bypass')}
    for r in rows:totals[r['kind']]+=1
    rows.extend(observed or [])
    for r in rows:
        if path!='all' and path!=r['kind']:continue
        if q and q not in ' '.join(str(x or '') for x in (r['source'],r['source_port'],r['target'],r['target_port'],r['host'],r['network'],r['rule'],r['payload'],' '.join(r['route']),r['inbound'])).lower():continue
        buckets['bypass' if r['scope']=='bypass' else r['kind']].append(r)
    matching=sum(map(len,buckets.values()))
    visible=[]
    for k,b in buckets.items():
        limit=BYPASS_LIMIT if k=='bypass' else LIMIT
        visible.extend(heapq.nlargest(limit,b,key=lambda r:(r['up'] or 0)+(r['down'] or 0)))
    # Preserve at least one record from every matching category when the RPC budget is hit.
    # Alternate categories, ordered by transfer volume within each category.
    selected={k:[r for r in visible if ('bypass' if r['scope']=='bypass' else r['kind'])==k] for k in buckets}
    visible=[];used=0
    for i in range(LIMIT):
        for b in selected.values():
            if i>=len(b):continue
            r=b[i];size=len(json.dumps(r,ensure_ascii=True))+1
            if used+size>42000:continue
            used+=size;visible.append(r)
    return dict(ok=True,rows=visible,counts=totals,matching=matching,shown=len(visible),truncated=matching>len(visible),
                bypass_status=bypass_status,bypass_count=len(observed or []) if bypass_status=='observed' else bypass_count)


def snapshot(before,cfg,path,query,read_core,read_bypass,after):
    """Only a loopback GET; reject samples across supervisor/core generations."""
    if not before.get('running') or not before.get('diagnostic_run') or not before.get('core_started_at'):
        return dict(ok=False,message='正式核心未运行，暂无连接明细')
    token=cfg.get('secret')
    if cfg.get('external-controller')!='127.0.0.1:17534' or not isinstance(token,str) or not re.fullmatch(r'[0-9a-f]{64}',token):
        return dict(ok=False,message='核心控制器未就绪')
    if not isinstance(path,str) or path not in FILTERS or not isinstance(query,str) or len(query)>128:
        return dict(ok=False,message='筛选参数无效')
    data=read_core(token,'/connections',timeout=1.5)
    stamp=time.time();sample=time.monotonic()
    forward=(before.get('traffic') or {}).get('forward') or {}
    bypass_status='not_requested' if path in ('proxy','other') else 'unavailable'
    observed=None
    if path in ('all','direct') and forward.get('available'):
        try:
            state=read_bypass()
            if state:
                observed,bypass_status=bypass_rows(state[1])
                if bypass_status=='observed' and forward.get('saturated'):bypass_status='partial'
        except Exception:bypass_status='unavailable'
    final=after()
    if not final.get('running') or any(before.get(k)!=final.get(k) for k in ('diagnostic_run','core_started_at')):
        return dict(ok=False,message='核心或线路已变化，等待下一次采样')
    result=select(data,cfg,path,query,observed,bypass_status,count(forward.get('flows')))
    result.update(stamp=stamp,sample=sample,run=before['diagnostic_run'])
    return result
