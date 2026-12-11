"""Bounded, read-only monitoring helpers. No path selection or firewall changes."""
import ipaddress
import json
import math
import re
import subprocess
import time

ROLES=('PRE','MAIN','POST','MEDIA')
REASONS={'fault':'故障自动转移','latency':'延迟超标','timed':'定时优选',
         'capacity':'线路限额分流','capacity_restore':'限额恢复自动选路',
         'configuration':'配置变更后观察到切换','observed':'核心选路变化（具体原因未提供）'}

def retry_seconds(main):
    if str(main.get('exit_retry','1'))!='1':return 0
    try:n=int(main.get('exit_retry_seconds',60))
    except (ValueError,TypeError):return 60
    return n if n in (15,30,60,120,300) else 60

def clean_name(value):
    s=' '.join(str(value or '').split())[:128]
    if re.search(r'://|(?:password|token|secret|uuid|key)\s*[:=]|[^\s]+:[^\s]+@',s,re.I):return '（名称已隐藏）'
    return s

class History:
    """Observed leaf changes only; exact cause only when a matching controller action succeeded."""
    def __init__(self,previous=None):
        previous=previous if isinstance(previous,dict) else {}
        self.rows=(previous.get('rows') or [])[-100:]
        self.last={k:v for k,v in (previous.get('last') or {}).items() if k in ROLES and isinstance(v,dict)}
        self.pending={}
        self.configured=False

    def mark(self,role,target,reason,metrics=None,now=None):
        if role in ROLES:
            self.pending[role]=(target,reason,dict(metrics or {}),(time.monotonic() if now is None else now)+45)

    def observe(self,groups,now=None,stamp=None):
        now=time.monotonic() if now is None else now
        stamp=int(time.time()) if stamp is None else stamp
        changed=False
        for g in groups:
            role=g.get('name');node=g.get('now')
            if role not in ROLES or not isinstance(node,str) or not node:continue
            label=clean_name(g.get('node') or node)
            cur={'runtime':node,'node':label,'source':clean_name(g.get('source')),'delay':g.get('delay') or 0}
            old=self.last.get(role)
            if old and old.get('runtime')!=node:
                pending=self.pending.pop(role,None)
                reason='configuration' if self.configured else 'observed';metrics={}
                if pending and now<=pending[3] and (pending[0]==node or (pending[0] is None and pending[1]=='capacity_restore')):
                    reason,metrics=pending[1:3]
                record=dict(stamp=stamp,role=role,before=old.get('node',''),after=label,
                            before_source=old.get('source',''),after_source=cur['source'],
                            reason=reason,detail=REASONS.get(reason,REASONS['observed']),
                            before_delay=old.get('delay') or None,after_delay=cur['delay'] or None)
                for k in ('delay','failed','slow','threshold','cooldown','load','sessions'):
                    n=metrics.get(k)
                    if isinstance(n,(int,float)) and math.isfinite(n):record[k]=n
                self.rows=(self.rows+[record])[-100:];changed=True
            if old!=cur:
                if not old or old.get('runtime')!=node:changed=True
                self.last[role]=cur
        self.configured=False
        self.pending={k:v for k,v in self.pending.items() if v[3]>=now}
        return changed

    def snapshot(self):return {'rows':self.rows,'last':self.last}


def interfaces():
    """Actual kernel device names only; no address or command supplied by caller."""
    try:
        p=subprocess.run(['ip','-j','-d','address','show'],capture_output=True,text=True,timeout=3)
        if p.returncode or len(p.stdout)>2*1024*1024:raise ValueError()
        data=json.loads(p.stdout)
        if not isinstance(data,list):raise ValueError()
        rows=[]
        for v in data:
            if not isinstance(v,dict):continue
            name=v.get('ifname','')
            if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',name) or name in ('lo','.','..'):continue
            addresses=[]
            for item in v.get('addr_info',[]):
                if item.get('family')!='inet':continue
                try:addresses.append(str(ipaddress.IPv4Interface(str(item['local'])+'/'+str(item['prefixlen']))))
                except (ValueError,KeyError,TypeError):continue
            kind=v.get('linkinfo',{}).get('info_kind') or v.get('link_type') or ''
            rows.append(dict(name=name,kind=clean_name(kind),up='UP' in v.get('flags',[]),ipv4=addresses[:8]))
        return {'ok':True,'interfaces':sorted(rows,key=lambda x:x['name'])[:256]}
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        return {'ok':False,'interfaces':[],'message':'无法读取系统接口，请使用手动输入'}
