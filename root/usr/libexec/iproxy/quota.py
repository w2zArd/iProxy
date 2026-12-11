"""Subscription-Userinfo is a provider snapshot, independent of proxy byte counters."""
from decimal import Decimal, InvalidOperation
import re
import time

def metadata(header, now=None):
    data={'updated':int(time.time() if now is None else now)}
    for field in re.split('[;,]',(header or '')[:2048].lower()):
        k,sep,v=field.partition('=')
        k,v=k.strip(),v.strip()
        if k not in ('upload','download','total','expire') or not sep or len(v)>32:continue
        try:
            num=Decimal(v)
            if not num.is_finite() or not 0<=num<=9007199254740991:continue
            n=int(num)
            if k=='expire':
                if 10**12<=n<10**13:n//=1000
                if n>253402300799:continue
            if k=='total' and n==0:continue  # zero often means unmetered; never claim a limit
            data[k]=n
        except (InvalidOperation,ValueError,OverflowError):continue
    return data

def describe(data,now=None):
    d={k:data.get(k) for k in ('upload','download','total','expire','updated')}
    now=int(time.time() if now is None else now)
    u,v,t,e=[d[k] for k in ('upload','download','total','expire')]
    used=u+v if None not in (u,v) else None
    d['used']=used
    d['remaining']=max(0,t-used) if t and used is not None else None
    d['days']=max(0,(e-now+86399)//86400) if e else None
    return d
