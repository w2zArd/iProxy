"""Opt-in, per-stage selection controller. A single owner of custom select groups.
No DIRECT, no switching of a pinned single node, no connection teardown.
Measurements are active HTTPS checks, not stale URL-test histories.
"""
import time
import urllib.parse
import monitor

ROLES=('PRE','MAIN','POST')


def options(main,role):
    prefix=role.lower()+'_switch_'
    def v(key,default):return main.get(prefix+key,default)
    def num(key,default,lo,hi):
        s=str(v(key,default))
        if not s.isdecimal() or not lo<=int(s)<=hi:raise ValueError(role+' '+key+' 数值超出范围')
        return int(s)
    def flag(key,default):
        s=str(v(key,'1' if default else '0'))
        if s not in ('0','1'):raise ValueError(role+' '+key+' 开关无效')
        return s=='1'
    post=role=='POST'
    mode=v('policy','inherit')
    if mode not in ('inherit','custom'):raise ValueError('未知的链路自动切换策略')
    return dict(mode=mode,timed=flag('timed',not post),latency=flag('latency',not post),fault=flag('fault',not post),capacity=flag('capacity',not post),
                interval=num('interval',600 if post else 300,30,3600),ping=num('ping',300 if post else 200,1,5000),
                failures=num('failures',3 if post else 2,1,10),cooldown=num('cooldown',120 if post else 60,10,1800),
                tolerance=num('tolerance',50 if post else 30,0,1000),probe=num('probe',15,10,120),
                strikes=num('strikes',2,1,10))


def current(secret,role):
    return monitor.api(secret,'/proxies/'+urllib.parse.quote(role,safe=''),timeout=2).get('now','')


def upstream_signature(secret,roles):
    if not roles:return {}
    data=monitor.api(secret,'/proxies',timeout=2).get('proxies',{})
    out={}
    for role in roles:
        visited=[];name=role
        while name and name not in visited and len(visited)<32:
            visited.append(name);name=data.get(name,{}).get('now','')
        out[role]=tuple(visited)
    return out


def measure(secret,names,url,workers,timeout_ms,cancel=None):
    if not names:return {}
    cfg={'proxies':[{'name':n} for n in names],'proxy-groups':[{'url':url}]}
    return monitor.retest(secret,cfg,workers,cancel=cancel,timeout_ms=timeout_ms)['results']


def plan(o,previous,active,current_result,now,cap_hot):
    # Streaks count distinct fresh tests, never repeated UI samples of one test.
    if previous.get('active')!=active:previous=dict(active=active,last=previous.get('last',-1e9),last_fault=previous.get('last_fault',-1e9),due=previous.get('due',0))
    s=dict(previous)
    alive=bool(current_result.get('alive') and current_result.get('delay',0)>0)
    d=current_result.get('delay',0) if alive else 0
    s.update(active=active,delay=d,alive=alive,failed=0 if alive else s.get('failed',0)+1,
             slow=s.get('slow',0)+1 if alive and d>o['ping'] else 0)
    fault=o['fault'] and s['failed']>=o['failures']
    cool=now-s.get('last',-1e9)>=o['cooldown']
    if fault and now-s.get('last_fault',-1e9)>=10:reason='fault'
    elif cool and alive and o['capacity'] and cap_hot:reason='capacity'
    elif cool and alive and o['latency'] and s['slow']>=o['strikes']:reason='latency'
    elif cool and alive and o['timed'] and now>=s.get('due',0):reason='timed'
    else:reason=''
    return s,reason


def choose(o,reason,active,active_result,results,usage,threshold):
    if not reason:return None
    cur=active_result.get('delay',0)
    active_bucket=usage.get(active,{}).get('bucket')
    choices=[]
    for name,p in results.items():
        if name==active or not p.get('alive') or not 0<p.get('delay',0):continue
        u=usage.get(name,{})
        if u.get('busy') or u.get('load',0)>=threshold:continue
        if reason=='capacity' and active_bucket and u.get('bucket')==active_bucket:continue
        if reason in ('latency','timed') and (cur<=0 or cur-p['delay']<max(1,o['tolerance'])):continue
        choices.append((u.get('load',0) if reason=='capacity' else 0,p['delay'],name))
    return min(choices)[-1] if choices else None


class Manager:
    def __init__(self,main,config,labels):
        self.roles={};self.states={};self.next={};self.cursor={};self.labels=labels
        leaves={p['name'] for p in config['proxies']}
        defs={g['name']:g for g in config['proxy-groups']}
        self.enabled=set(defs)&set(ROLES)
        self.url=next((g['url'] for g in config['proxy-groups'] if g.get('url')),main.get('test_url') or 'https://www.gstatic.com/generate_204')
        self.timeout=int(main.get('probe_timeout') or 15)*1000
        self.threshold=int(main.get('capacity_threshold') or 85)
        self.capacity_auto=str(main.get('capacity_auto','1'))=='1'
        for r in ROLES:
            o=options(main,r)
            g=defs.get(r,{})
            # Only groups compiled as custom selectors are controlled here.
            if o['mode']=='custom' and g.get('type')=='select' and len(g.get('proxies',[]))>1 and all(n in leaves for n in g['proxies']):
                self.roles[r]=(o,tuple(g['proxies']));self.states[r]={};self.next[r]=0;self.cursor[r]=0

    def schedule(self,now,capacity):
        usage={}
        # Samples are pressure estimates. No pressure decision when attribution
        # is ambiguous; health/latency checks remain available.
        if self.capacity_auto and not capacity.get('unknown'):
            byid={(p.get('role'),p.get('id')):name for name,p in self.labels.items()}
            for row in capacity.get('items',[]):
                name=byid.get((row.get('role'),row.get('id')))
                if name:usage[name]=dict(load=row.get('load',0),busy=bool(row.get('busy')),bucket=row.get('pool') or row.get('id'))
        due=[r for r,(o,_) in self.roles.items() if now>=self.next[r] and (o['timed'] or o['latency'] or o['fault'] or (o['capacity'] and self.capacity_auto))]
        if not due:return None
        r=min(due,key=lambda k:(self.next[k],ROLES.index(k)))
        o,members=self.roles[r]
        self.next[r]=now+o['probe']
        return (r,o,members,dict(self.states[r]),usage,self.cursor[r],now)

    def run(self,secret,task,workers,cancel):
        r,o,members,state,usage,cursor,now=task
        # Capture upstream group selections as well. If one changes while this
        # test is running, discard the downstream measurements for switching.
        before=upstream_signature(secret,[k for k in ROLES[:ROLES.index(r)] if k in self.enabled])
        active=current(secret,r)
        if active not in members:return dict(role=r,discard=True)
        first=measure(secret,[active],self.url,1,self.timeout,cancel).get(active)
        if first is None or cancel():return dict(role=r,discard=True)
        s,reason=plan(o,state,active,first,now,usage.get(active,{}).get('busy',False))
        destination=None
        if reason:
            candidates=[n for n in members if n!=active and not usage.get(n,{}).get('busy')]
            # Bounded batch; rotate to cover large subscriptions without a long
            # uninterruptible burst. Under a session cap workers may be one.
            batch_size=max(4,min(64,workers*4))
            if candidates:
                cursor%=len(candidates)
                batch=(candidates[cursor:]+candidates[:cursor])[:batch_size]
                cursor=(cursor+len(batch))%len(candidates)
                result=measure(secret,batch,self.url,workers,self.timeout,cancel)
                destination=choose(o,reason,active,first,result,usage,self.threshold)
            if reason=='timed':s['due']=now+o['interval']
        if cancel():return dict(role=r,discard=True)
        return dict(role=r,state=s,reason=reason,destination=destination,cursor=cursor,upstream=before)

    def finish(self,secret,result,prefer,now):
        r=result.get('role')
        if r not in self.roles or result.get('discard'):return False
        s=result['state'];reason=result['reason'];dest=result['destination'];active=s['active']
        self.cursor[r]=result['cursor']
        self.states[r]=s
        if current(secret,r)!=active or upstream_signature(secret,list(result['upstream']))!=result['upstream']:
            self.states[r]={};return False
        s['message']={'fault':'故障转移','capacity':'限额分流','latency':'延迟超标','timed':'定时优选'}.get(reason,'当前线路检查')
        if dest:
            prefer(r,dest)
            s['last']=now
            if reason=='fault':s['last_fault']=now
            s.update(active=dest,failed=0,slow=0,message=s['message']+'：新连接选用其他已测节点')
            # A changed upstream invalidates measurements of all later stages.
            for k in self.roles:
                if ROLES.index(k)>ROLES.index(r):self.states[k]={};self.next[k]=0
            return True
        if reason:s['message']+='：没有满足条件的候选节点'
        return False

    def status(self):
        return [{'role':r,'mode':'custom','timed':o['timed'],'interval':o['interval'],'latency':o['latency'],'ping':o['ping'],
                 'fault':o['fault'],'failures':o['failures'],'delay':self.states[r].get('delay'),
                 'failed':self.states[r].get('failed',0),'message':self.states[r].get('message','等待首次检测')}
                for r,(o,_) in self.roles.items()]
