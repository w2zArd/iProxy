"""Local, per-provider pressure estimates. Never terminate clients or select DIRECT."""
import re
from policy import ConfigError,flag,number

ROLES={'PRE':'前置','MAIN':'主线路','POST':'落地'}
FIELDS=('up_mbps','down_mbps','sessions')

def text(value,length):
    if not isinstance(value,str) or len(value)>length or '://' in value or any(ord(c)<32 or 127<=ord(c)<=159 for c in value):
        raise ConfigError('限额组名或备注有误，请使用短名称，不要填入地址')
    return value.strip()

def mbps(value):
    value=str(value or 0)
    if not re.fullmatch(r'[0-9]{1,7}(\.[0-9]{1,3})?',value) or float(value)>1000000:
        raise ConfigError('上下行上限须为 0–1000000 Mbps，最多三位小数')
    return float(value)

class Manager:
    def __init__(self,settings,labels,config):
        main=settings['main']
        self.auto=flag(main,'capacity_auto',True)
        self.thresh=number(main.get('capacity_threshold') or 85,50,100,'调度阈值')
        self.cool=number(main.get('capacity_cooldown') or 60,10,1800,'切换冷却')
        self.reserve=number(main.get('capacity_reserve') or 0,0,1000,'预留会话')
        self.avoid=flag(main,'capacity_quiet',True)
        definitions={g['name']:g for g in config['proxy-groups']}
        self.parent={p['name']:p.get('dialer-proxy') for p in config['proxies']}
        self.groups={};self.select_groups={};self.stage_members={}
        def leaves(name,depth=0):
            if depth>25:return []
            if name in self.parent:return [name]
            return list(dict.fromkeys(n for child in definitions.get(name,{}).get('proxies',[]) for n in leaves(child,depth+1)))
        for role in ROLES:
            if role not in definitions:continue
            self.stage_members[role]=tuple(leaves(role))
            g=definitions[role]
            # Preserve imported strategy semantics. Only directly selectable
            # url-test groups with leaf members receive pressure-driven pins.
            if g['type']=='select' and len(g['proxies'])==1 and g['proxies'][0] in definitions:
                g=definitions[g['proxies'][0]]
            if g['type']=='url-test' and all(n in self.parent for n in g['proxies']):
                self.groups[role]=tuple(g['proxies']);self.select_groups[role]=g['name']
        self.routes={};self.labels=labels;live=set(self.parent)
        lookup={}
        for name,p in labels.items():
            if name in live:lookup.setdefault(p['id'],[]).append(name)
        self.buckets={}
        self.names={}
        self.limits={}
        self.missing=0
        self.rows=[]
        seen=set()
        for row in settings.values():
            if row.get('.type')!='limit' or not flag(row,'enabled',True):continue
            ident=row.get('node_id','')
            if not re.fullmatch('[0-9a-f]{32}',ident) or ident in seen:
                raise ConfigError('请为每条限额选择不同的节点')
            seen.add(ident)
            if len(seen)>128:raise ConfigError('启用的节点限额不能超过 128 条')
            pool=text(row.get('pool',''),32)
            text(row.get('label',''),64)
            values=(mbps(row.get('up_mbps')),mbps(row.get('down_mbps')),
                    number(row.get('sessions') or 0,0,1000000,'会话数'))
            key=('shared',pool) if pool else ('single',ident)
            current=self.limits.setdefault(key,dict.fromkeys(FIELDS,0))
            for k,x in zip(FIELDS,values):
                if x and (not current[k] or x<current[k]):current[k]=x
            matches=lookup.get(ident,[])
            if not matches:
                self.missing+=1
                continue
            for name in matches:
                p=labels[name]
                self.buckets.setdefault(key,set()).add(p['role'])
                self.names[name]=key
                self.rows.append((name,dict(id=ident,name=p['node'],source=p['source'],role=p['role'],pool=pool)))
        if any(not any(values.values()) for values in self.limits.values()):
            raise ConfigError('请为独立节点或共享组至少填写一项大于 0 的限额')
        self.reduced=self.avoid and any(self.limits[k]['sessions'] for k in self.names.values())
        if self.reduced:config['tcp-concurrent']=False
        self.prev={}
        self.t=None
        self.streak={}
        self.last={}
        self.pins={}
        self.quiet=False

    def unavailable(self):
        self.prev.clear()
        self.t=None
        self.streak.clear()
        self.quiet=False
        return dict(items=[],message='连接采样暂不可用，暂停调度' if self.rows else '',quiet=False)

    def path(self,chains,current):
        # Outer trackers do not include dialer-proxy legs in Mihomo 1.19.
        # Cache the group selection when the LAN session is first observed.
        # DoH pools and independent health connections must not consume user slots.
        explicit={self.labels[name]['role'].upper():name for name in chains if name in self.parent}
        keys=[]
        visited=set()
        missing=False
        for name in explicit.values():
            while name in self.parent and name not in visited:
                visited.add(name)
                if name in self.names:keys.append(self.names[name])
                role=self.parent[name]
                if not role:break
                name=explicit.get(role) or current.get(role)
                if name not in self.stage_members.get(role,()):
                    missing=True
                    break
        return keys,missing

    def usage(self,snapshot,now,current):
        counts={k:dict(active=0,up=0,down=0) for k in self.names.values()}
        elapsed=now-self.t if self.t is not None else 0
        valid=0.15<=elapsed<=10
        prev={}
        routes={}
        self.unknown=0
        for c in snapshot.get('connections') or ():
            meta=c.get('metadata') or {}
            if meta.get('inboundName') not in ('lan-socks','gateway','gateway-force'):
                continue
            token=c['id']
            keys=self.routes.get(token)
            if keys is None:
                keys,missing=self.path(c.get('chains') or (),current)
                if not missing:routes[token]=keys
                else:self.unknown+=1
            else:routes[token]=keys
            for k in keys:
                item=counts[k]
                item['active']+=1
                ident=(k,c['id'])
                pair=(int(c.get('upload') or 0),int(c.get('download') or 0))
                prev[ident]=pair
                if valid and ident in self.prev:
                    old=self.prev[ident]
                    item['up']+=max(0,pair[0]-old[0])
                    item['down']+=max(0,pair[1]-old[1])
        self.t=now
        self.prev=prev
        self.routes=routes
        for k,result in counts.items():
            limit=self.limits[k]
            maximum=limit['sessions']
            concurrency=100*result['active']/max(1,maximum-self.reserve) if maximum else 0
            peak=0
            for direction in ('up','down'):
                speed=result[direction]=round(result[direction]/elapsed) if valid else 0
                cap=limit[direction+'_mbps']
                if cap:peak=max(peak,speed/(1250*cap))
            self.streak[k]=self.streak.get(k,0)+1 if valid and peak>=self.thresh else 0
            result.update(limit,load=round(max(peak,concurrency),2),busy=concurrency>=self.thresh or self.streak[k]>=2)
        return counts

    def sample(self,snapshot,groups,measured,now,select,healthy):
        if not self.rows:
            return dict(items=[],quiet=False,message='限额节点未参与运行，请核对节点列表' if self.missing else '')
        current={g['name']:g.get('now') for g in groups}
        stats=self.usage(snapshot,now,current)
        items=[dict(row,**stats[self.names[name]],current=name in current.values()) for name,row in self.rows]
        self.quiet=self.avoid and any(x['busy'] for x in stats.values())
        notes=[]
        if self.unknown:
            healthy=False
            notes.append('部分上游连接无法精确归属，暂停限额自动调度')
        if self.missing:notes.append('%d 条限额未匹配运行节点'%self.missing)
        for role,members in self.groups.items():
            active=current.get(role)
            if active not in members:continue
            bucket=self.names.get(active)
            use=stats.get(bucket,{})
            hot=use.get('busy')
            title=ROLES[role]
            if len(members)==1 or not self.auto:
                if hot:notes.append(title+'接近上限，保留当前线路')
                continue
            if not healthy:
                if hot:notes.append(title+'等待出口检测或节点测速')
                continue
            previous=self.pins.get(role)
            if now-self.last.get(role,-1e9)<self.cool:
                if previous:notes.append(title+'已分流，冷却中')
                continue
            dest=None
            if hot:
                candidates=[]
                for name in members:
                    k=self.names.get(name)
                    if name==active or k==bucket:continue
                    load=stats.get(k,{}).get('load',0)
                    probe=measured.get(self.labels[name]['id'],{})
                    probe=probe.get('paths',{}).get(role.lower(),probe)
                    delay=probe.get('delay',0)
                    if probe.get('alive') and delay>0 and load<self.thresh:
                        candidates.append((load,delay,name))
                if not candidates:
                    notes.append(title+'繁忙，暂无已测可用的空闲节点')
                    continue
                dest=min(candidates)[-1]
            elif previous:
                if previous==active and any(s['load']>=self.thresh-15 for k,s in stats.items() if role.lower() in self.buckets[k]):
                    notes.append(title+'保持分流，等待占用回落')
                    continue
                # DELETE clears the temporary preference and restores normal url-test selection.
            else:continue
            try:select(self.select_groups[role],dest)
            except Exception:
                notes.append(title+'调度请求失败，将重试')
                self.last[role]=now-self.cool+10
                continue
            self.last[role]=now
            if dest:
                self.pins[role]=dest
                notes.append(title+'繁忙，新建连接优先使用空闲节点')
            else:
                self.pins.pop(role,None)
                notes.append(title+'已恢复自动测速选路')
        if any(x['busy'] for x in stats.values()) and not self.groups:notes.append('已选策略组繁忙，自定义组由独立切换控制器处理')
        if self.reduced:notes.append('已关闭并发拨号')
        return dict(items=items,quiet=self.quiet,unknown=self.unknown,message=' · '.join(notes))
