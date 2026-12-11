"""Optional passive observation of forwarded LAN traffic; never sets a verdict or route.
Byte counters count forwarded L3 packets. Flow sets are recent observations, not conntrack totals.
"""
import hashlib
import json
import re
import secrets
import time
import os
import subprocess

def run(*args,data=None):
    p=subprocess.run(args,input=data,text=True,capture_output=True,timeout=1.5,env=dict(os.environ,LC_ALL="C"))
    if p.returncode:raise RuntimeError("observation unavailable")
    return p.stdout

TABLE='iproxy_monitor'
OWNER=re.compile(r'owner_[0-9a-f]{12}_[0-9a-f]{8}$')
EXTERNAL4='ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }'


def fingerprint(lan):
    return hashlib.sha256(lan.encode()).hexdigest()[:12]


def plan(lan, flows=True, nonce=None):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',lan) or lan in ('lo','.','..'):
        raise ValueError('invalid observation interface')
    owner='owner_'+fingerprint(lan)+'_'+(nonce or secrets.token_hex(4))
    out=[f'table inet {TABLE} {{', f'chain {owner} {{ }}']
    if flows:
        for n,typ in ((4,'ipv4_addr'),(6,'ipv6_addr')):
            out.append(f'set flow{n} {{ type {typ} . {typ} . inet_proto . inet_service . inet_service; flags dynamic,timeout; timeout 60s; size 4096; }}')
    out.append('chain observe { type filter hook forward priority 50; policy accept;')
    for n,proto,dst,src in ((4,'ip',EXTERNAL4,EXTERNAL4.replace('daddr','saddr')),(6,'ip6','ip6 daddr 2000::/3','ip6 saddr 2000::/3')):
        up=f'iifname "{lan}" ct direction original {dst}'
        down=f'oifname "{lan}" ct direction reply {src}'
        out.extend((f'{up} counter comment "up{n}"',f'{down} counter comment "down{n}"'))
        if flows:
            out.append(f'{up} meta l4proto {{ tcp, udp }} update @flow{n} {{ {proto} saddr . {proto} daddr . meta l4proto . th sport . th dport }}')
    out.extend(('}','}',''))
    return '\n'.join(out)


def rows():
    tables=json.loads(run('nft','-j','list','tables'))['nftables']
    if not any(x.get('table',{}).get('family')=='inet' and x['table'].get('name')==TABLE for x in tables):return None
    data=json.loads(run('nft','-j','list','table','inet',TABLE))['nftables']
    markers=[x['chain']['name'] for x in data if 'chain' in x and OWNER.fullmatch(x['chain']['name'])]
    if len(markers)!=1:raise RuntimeError('observation table ownership not confirmed')
    return markers[0],data


def parse(data):
    totals={}; sets={}
    for item in data:
        rule=item.get('rule',{})
        if rule.get('chain')=='observe':
            tag=rule.get('comment')
            counters=[e['counter'] for e in rule.get('expr',[]) if isinstance(e.get('counter'),dict)]
            if tag in ('up4','down4','up6','down6') and len(counters)==1:
                totals[tag]=int(counters[0]['bytes'])
        st=item.get('set',{})
        if st.get('name') in ('flow4','flow6'):
            sets[st['name']]=len(st.get('elem',[]))
        # Some nft versions emit the elements in separate objects.
        elem=item.get('element',{})
        if elem.get('name') in ('flow4','flow6'):
            sets[elem['name']]=sets.get(elem['name'],0)+len(elem.get('elem',[]))
    if set(totals)!={'up4','down4','up6','down6'}:raise ValueError('incomplete observer counters')
    return totals['up4']+totals['up6'],totals['down4']+totals['down6'],sum(sets.values()) if len(sets)==2 else None,any(x>=4096 for x in sets.values())


def cleanup():
    try:
        if rows() is not None:run('nft','delete','table','inet',TABLE)
    except Exception:pass # Never prevent core shutdown or guard cleanup for telemetry.


class Observer:
    def __init__(self):self.previous=None;self.retry=0
    def sample(self,main):
        if str(main.get('transparent','1'))!='1':
            cleanup();self.previous=None
            return dict(available=False,reason='未启用透明接管')
        now=time.monotonic();lan=main.get('lan','br-lan')
        if now<self.retry:return dict(available=False,reason='系统转发采集暂不可用')
        try:
            state=rows()
            if state and not state[0].startswith('owner_'+fingerprint(lan)+'_'):
                run('nft','delete','table','inet',TABLE);state=None
            if state is None:
                # One atomic transaction. If flow sets are unavailable, fall back to counters only.
                try:run('nft','-f','-',data=plan(lan,True))
                except Exception:
                    if rows() is not None:raise
                    run('nft','-f','-',data=plan(lan,False))
                state=rows()
            if not state:raise ValueError('observer absent')
            marker,data=state
            up,down,count,saturated=parse(data)
            result=dict(available=True,uploadTotal=up,downloadTotal=down,up=None,down=None,flows=count if not saturated else None,saturated=saturated)
            if self.previous and self.previous[0]==marker:
                _,t,pu,pd=self.previous
                if up>=pu and down>=pd:
                    sec=max(.001,now-t)
                    result.update(up=round((up-pu)/sec),down=round((down-pd)/sec))
            self.previous=(marker,now,up,down)
            return result
        except Exception:
            self.retry=now+30;self.previous=None
            return dict(available=False,reason='系统转发计数器不可用')
