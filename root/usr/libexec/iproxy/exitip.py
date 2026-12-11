"""On-demand HTTPS check exclusively through the health listener's final group."""
import ipaddress
import json
import re
import math
from exit_guard import public_ip
import time
import monitor
import http.client
import io
HOST='api.ip.sb'
class Stream:
    def __init__(self,packet):self.buf=io.BytesIO(packet)
    def makefile(self,*args):return self.buf

def read_json(packet):
    response=http.client.HTTPResponse(Stream(packet))
    response.begin()
    if response.status!=200:raise ValueError()
    raw=response.read(16385)
    if len(raw)>16384:raise ValueError()
    data=json.loads(raw)
    if not isinstance(data,dict):raise ValueError()
    return data

def parse(packet):
    data=read_json(packet)
    result={'ip':str(ipaddress.ip_address(str(data['ip'])))}
    for field in ('country','country_code','region','city','isp','organization','asn_organization','asn'):
        val=data.get(field)
        if isinstance(val,(str,int)):result[field]=str(val).strip()[:96]
    return result

def lookup(active,info):
    if not active or not info.get('running') or not (info.get('healthy') or info.get('strict_probe')):
        return dict(ok=False,message='链路未就绪，未发起查询')
    try:
        code,metrics,packet=monitor.request_via(17532,'https://'+HOST+'/geoip','GET',timeout=4)
        if code!=200:return dict(ok=False,message='出口查询站点返回 HTTP %d，未回退直连'%code)
        return dict(ok=True,geo=parse(packet),stamp=int(time.time()),ms=metrics['ttfb_ms'])
    except (ValueError,KeyError,TypeError,http.client.HTTPException):
        return dict(ok=False,message='出口查询响应无效，未回退直连')
    except Exception as exc:
        return dict(ok=False,message='代理出口查询'+monitor.detail(exc)+'，未回退直连')

def ipinfo(address):
    """Optional enrichment. Never a source of approval or a direct IP fallback."""
    expected=public_ip(address)
    if not expected:return dict(ok=False,message='等待有效公网地址')
    try:
        code,_,packet=monitor.request_via(17532,'https://ipinfo.io/json','GET',timeout=4)
        if code==429:return dict(ok=False,limited=True,message='IPinfo 查询已限流，稍后自动重试')
        if code!=200:return dict(ok=False,message='IPinfo 返回 HTTP %d，暂不显示定位'%code)
        data=read_json(packet)
        if public_ip(data.get('ip'))!=expected:
            return dict(ok=False,message='IPinfo 与当前出口地址不一致，已隐藏定位。可重新检测 IP / DNS')
        info=dict(ok=True,ip=expected,stamp=int(time.time()))
        for key in ('city','region','country','hostname','org','postal','timezone'):
            value=data.get(key)
            if isinstance(value,str) and value.strip():
                info[key]=' '.join(value.split())[:160]
        raw=data.get('loc')
        if isinstance(raw,str) and len(raw)<=70 and re.fullmatch(r'[-+]?\d{1,3}(?:\.\d+)?,\s*[-+]?\d{1,3}(?:\.\d+)?',raw.strip()):
            lat,lon=map(float,raw.split(','))
            if math.isfinite(lat) and math.isfinite(lon) and abs(lat)<=90 and abs(lon)<=180:
                info.update(lat=lat,lon=lon)
        return info
    except (ValueError,KeyError,TypeError,http.client.HTTPException):
        return dict(ok=False,message='IPinfo 响应无效，暂不显示定位')
    except Exception as exc:
        return dict(ok=False,message='IPinfo 查询'+monitor.detail(exc)+'，未回退直连')
