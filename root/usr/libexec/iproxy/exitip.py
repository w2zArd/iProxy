"""On-demand HTTPS check exclusively through the health listener's final group."""
import ipaddress
import json
import time
import monitor
import http.client
import io
HOST='api.ip.sb'
class Stream:
    def __init__(self,packet):self.buf=io.BytesIO(packet)
    def makefile(self,*args):return self.buf

def parse(packet):
    response=http.client.HTTPResponse(Stream(packet))
    response.begin()
    if response.status!=200:raise ValueError()
    raw=response.read(16385)
    if len(raw)>16384:raise ValueError()
    data=json.loads(raw)
    result={'ip':str(ipaddress.ip_address(str(data['ip'])))}
    for field in ('country','country_code','region','city','isp','organization','asn_organization','asn'):
        val=data.get(field)
        if isinstance(val,(str,int)):result[field]=str(val).strip()[:96]
    return result

def lookup(active,info):
    if not active or not info.get('running') or not info.get('healthy'):
        return dict(ok=False,message='链路未就绪，未发起查询')
    try:
        code,metrics,packet=monitor.request_via(17532,'https://'+HOST+'/geoip','GET',timeout=4)
        if code!=200:raise ValueError()
        return dict(ok=True,geo=parse(packet),stamp=int(time.time()),ms=metrics['ttfb_ms'])
    except Exception:return dict(ok=False,message='代理出口查询失败，未回退直连')
