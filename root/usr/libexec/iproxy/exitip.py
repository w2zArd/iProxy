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
    for field in ('country','country_code','region','city','isp','organization','asn_organization','asn','timezone'):
        val=data.get(field)
        if isinstance(val,(str,int)):result[field]=str(val).strip()[:96]
    # Never coerce null/false into a point in the Gulf of Guinea.
    try:
        pair=[data[k] for k in ('latitude','longitude')]
        if all(type(v) in (str,float,int) for v in pair):
            lat,lon=map(float,pair)
            if abs(lat)<=90 and abs(lon)<=180:
                result.update(lat=lat,lon=lon)
    except (ValueError,KeyError,OverflowError):pass
    return result

def display_info(data,observation):
    """Present only metadata from this IP, without promoting it to evidence."""
    if data.get('ok'):return dict(data,source=data.get('source') or 'IPinfo.io')
    geo=observation.get('geo') or {}
    ip=public_ip(geo.get('ip'))
    if not ip or not observation.get('ok'):return data
    info={k:geo[k] for k in ('city','region','timezone','lat','lon') if k in geo}
    org=geo.get('asn_organization') or geo.get('organization') or geo.get('isp')
    if geo.get('asn'):org=('AS'+geo['asn']+' '+(org or '')).strip()
    if org:info['org']=org
    country=geo.get('country_code') or geo.get('country')
    if country:info['country']=country
    if not info:return data
    return dict(info,ok=True,ip=ip,source='IP.SB',stamp=observation.get('stamp'),
                warning=data.get('message') or 'IPinfo 暂不可用')

def lookup(active,info):
    if not active or not info.get('running') or not (info.get('healthy') or info.get('strict_probe')):
        return dict(ok=False,message='链路未就绪，未发起查询')
    try:
        code,metrics,packet=monitor.request_via(17532,'https://'+HOST+'/geoip','GET',timeout=4)
        if code!=200:return dict(ok=False,retryable=code>=500 or code==408,message='出口查询站点返回 HTTP %d，未回退直连'%code)
        return dict(ok=True,geo=parse(packet),stamp=int(time.time()),ms=metrics['ttfb_ms'])
    except (ValueError,KeyError,TypeError,http.client.HTTPException):
        return dict(ok=False,message='出口查询响应无效，未回退直连')
    except Exception as exc:
        return dict(ok=False,retryable='证书' not in monitor.detail(exc),message='代理出口查询'+monitor.detail(exc)+'，未回退直连')

def ipinfo(address):
    """Optional enrichment. Never a source of approval or a direct IP fallback."""
    expected=public_ip(address)
    if not expected:return dict(ok=False,message='等待有效公网地址')
    try:
        code,_,packet=monitor.request_via(17532,'https://ipinfo.io/'+expected+'/json','GET',timeout=4)
        if code==429:
            import exit_race
            try:_,retry=exit_race.response(packet,429)
            except Exception:retry=None
            return dict(ok=False,limited=True,retry_after=retry or 3600,message='IPinfo 查询已限流，稍后自动重试')
        if code!=200:return dict(ok=False,message='IPinfo 返回 HTTP %d'%code)
        data=read_json(packet)
        if public_ip(data.get('ip'))!=expected:
            return dict(ok=False,message='IPinfo 返回的地址不匹配，已丢弃该响应')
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
        return dict(ok=False,message='IPinfo 响应无效')
    except Exception as exc:
        return dict(ok=False,message='IPinfo 查询'+monitor.detail(exc)+'，未回退直连')


def geo_fallback(address, reason):
    """Independent metadata only; never accept a different observed IP."""
    expected=public_ip(address)
    if not expected:return dict(ok=False,message='等待有效公网地址')
    try:
        code,_,packet=monitor.request_via(17532,'https://'+HOST+'/geoip','GET',timeout=4)
        if code==429:
            import exit_race
            try:_,retry=exit_race.response(packet,429)
            except Exception:retry=None
            return dict(ok=False,limited=True,retry_after=retry or 3600,message='IP.SB 归属地限流')
        if code!=200:return dict(ok=False,message='IP.SB HTTP %d'%code)
        geo=parse(packet)
        if public_ip(geo.get('ip'))!=expected:return dict(ok=False,message='IP.SB 返回地址不匹配')
        return display_info(dict(ok=False,message=reason),dict(ok=True,geo=geo,stamp=int(time.time())))
    except Exception:return dict(ok=False,message='IP.SB 归属地查询失败')
