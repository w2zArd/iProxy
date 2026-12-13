"""Per-path measurements. No website logs or credentials are exposed to LuCI."""
import http.client
import io
import json
import os
import re
import socket
import ssl
import struct
import time
import queue
import threading
import urllib.parse
from pathlib import Path
from app_meta import USER_AGENT

LO='127.0.0.1'

class APIError(OSError):
    def __init__(self,status):
        self.status=status
        super().__init__('核心 HTTP %d'%status)

def api(secret,path,method='GET',body=None,timeout=3,port=17534):
    conn=http.client.HTTPConnection(LO,port,timeout=timeout)
    try:
        conn.request(method,path,None if body is None else json.dumps(body).encode(),
                     {'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
        r=conn.getresponse()
        if not 200<=r.status<300: raise APIError(r.status)
        result=r.read(32*1024*1024+1)
        if len(result)>32*1024*1024:raise OSError('连接信息过大')
        return json.loads(result) if result else {}
    finally:conn.close()

def summarize(snapshot, cfg, previous=None, pid=None):
    """Count client connections only. Nested dialer/DNS trackers are not clients."""
    proxy={p['name'] for p in cfg['proxies']}
    multi={p['name'] for p in cfg['proxies'] if p.get('dialer-proxy')}
    t=time.monotonic()
    up,down=snapshot['uploadTotal'],snapshot['downloadTotal']
    total=proxied=relayed=0
    categories={'direct':dict(up=0,down=0,connections=0),'proxy':dict(up=0,down=0,connections=0)}
    current={}
    old=previous[3] if previous and len(previous)>3 else {}
    totals=previous[4] if previous and len(previous)>4 else {}
    for c in snapshot.get('connections') or ():
        if (c.get('metadata') or {}).get('inboundName') not in ('lan-socks','gateway','gateway-force'):
            continue
        total+=1
        names=set(c.get('chains') or ())
        if names & proxy:proxied+=1
        if names & multi or len(names & proxy)>1:relayed+=1
        key='proxy' if names & proxy else 'direct' if 'DIRECT' in names else None
        if key is None:continue
        entry=categories[key];entry['connections']+=1
        ident=c.get('id')
        if not ident:continue
        u,d=max(0,int(c.get('upload',0))),max(0,int(c.get('download',0)))
        prev=old.get(ident,(key,0,0))
        current[ident]=(key,u,d)
        if prev[0]==key:
            entry['up']+=max(0,u-prev[1]);entry['down']+=max(0,d-prev[2])
    stats=dict(uploadTotal=up,downloadTotal=down,connections=total,proxied=proxied,
               relayed=relayed,up=0,down=0,threads=0,memory=snapshot.get('memory',0))
    if previous:
        seconds=max(0.001,t-previous[0])
        stats.update(up=round(max(0,up-previous[1])/seconds),down=round(max(0,down-previous[2])/seconds))
    next_totals={}
    for key,entry in categories.items():
        pu,pd=totals.get(key,(0,0));u,d=entry['up'],entry['down']
        next_totals[key]=(pu+u,pd+d)
        entry.update(uploadTotal=pu+u,downloadTotal=pd+d,up=round(u/seconds) if previous else None,down=round(d/seconds) if previous else None)
    stats['categories']=categories
    if pid:
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith('Threads:'):stats['threads']=int(line.split()[1])
            if line.startswith('VmRSS:'):stats['memory']=int(line.split()[1])*1024
    return stats,(t,up,down,current,next_totals)

def paths(secret,cfg,labels=None):
    # Reduced router Python builds may omit datetime. Missing timestamps
    # must not make the route or the selected exit unreadable.
    try:from datetime import datetime
    except ImportError:datetime=None
    data=api(secret,'/proxies')['proxies']
    url=next((g['url'] for g in cfg['proxy-groups'] if g.get('url')), 'https://www.gstatic.com/generate_204')
    nodes,groups=[],[]
    delays={};labels=labels or {};measurements={}
    defs={g['name']:g for g in cfg['proxy-groups']}
    def record(name):
        info=(data.get(name,{}).get('extra') or {}).get(url) or {}
        history=info.get('history') or []
        if not history:
            obj=data.get(name,{})
            history=obj.get('history') or []
            info=obj
        delay=int(history[-1].get('delay') or 0) if history else 0
        alive=bool(delay>0 and info.get('alive',True)) if history else None
        sample=dict(delay=delay if alive else 0,alive=alive,history=[int(e.get('delay') or 0) for e in history[-10:]])
        # A delayed /proxies snapshot must not replace a newer manual result.
        if datetime and history and history[-1].get('time'):
            try:sample['stamp']=datetime.fromisoformat(history[-1]['time'].replace('Z','+00:00')).timestamp()
            except (AttributeError,ValueError,OSError,OverflowError,TypeError):pass
        return sample
    def leaf(name):
        seen=set()
        while name in defs:
            if name in seen or defs[name]['type']=='load-balance':return ''
            seen.add(name);name=data.get(name,{}).get('now','')
            if not name:return ''
        return name
    def put(name,m):
        if name not in labels:return
        meta=labels[name];ident=meta['id'];role=meta.get('role','main')
        entry=measurements.setdefault(ident,dict(paths={}))
        entry['paths'][role]=m
        # The picker selects the corresponding stage's measurement. Keep a
        # stable default for clients that do not request a role.
        if 'delay' not in entry or role=='main':entry.update(m)
    for p in cfg['proxies']:
        name=p['name'];m=record(name);nodes.append(dict(name=name,alive=m['alive'],delay=m['delay']))
        put(name,m);delays[name]=m['delay']
    for name,g in defs.items():
        if name in labels:
            selected=leaf(name);m=record(selected) if selected else record(name)
            put(name,m)
    for name in ('PRE','MAIN','POST','MEDIA'):
        if name not in defs:continue
        chosen=data.get(name,{}).get('now','')
        now=leaf(name)
        selected=labels.get(chosen,{})
        meta=dict(labels.get(now,{}))
        if not now and selected:meta.update(selected);meta['node']='按连接分配' if selected.get('type')=='load-balance' else '等待组内选路'
        groups.append(dict(name=name,now=now,delay=delays.get(now,0),resource=selected.get('node',''),
                           resource_id=selected.get('id',''),**meta))
    return dict(nodes=nodes[:300],total_nodes=len(nodes),alive_nodes=sum(bool(n['alive']) for n in nodes),
                groups=groups,measurements=measurements),delays

def read_exact(s,size,remaining=None):
    out=b''
    while len(out)<size:
        if remaining:s.settimeout(remaining())
        block=s.recv(size-len(out))
        if not block:raise EOFError()
        out+=block
    return out

class StageError(OSError):
    """Already redacted. Never include a request URL, query, header or key."""
    def __init__(self, detail):
        super().__init__(detail)

class ProbeFailure(OSError):
    def __init__(self,checks):
        self.checks=checks
        super().__init__('；'.join(checks[k]['message'] for k in ('https','dns') if not checks[k]['ok']))

def _read_get_response(tls, packet, code, remaining, header_only=False):
    """Keep the original wire bytes. A framed response is complete before TLS EOF."""
    data=bytearray(packet)
    limit=180000  # The media check only needs a bounded preview of large pages.

    def more(required=True):
        if len(data)>=limit:return False
        tls.settimeout(remaining())
        block=tls.recv(min(8192,limit-len(data)))
        if not block and required:raise EOFError()
        data.extend(block)
        return bool(block)

    def find(start,marker):
        while (pos:=data.find(marker,start))<0:
            start=max(start,len(data)-len(marker)+1)
            if not more():return -1
        return pos

    end=find(0,b'\r\n\r\n')
    if end<0:raise StageError('HTTPS 响应头过长')
    pos=end+4
    if header_only or code in (204,304):return bytes(data[:pos])
    try:
        headers=http.client.parse_headers(io.BytesIO(data[data.index(b'\r\n')+2:pos]))
    except http.client.HTTPException:
        raise StageError('HTTPS 响应头格式异常') from None
    lengths=headers.get_all('Content-Length',[])
    encodings=headers.get_all('Transfer-Encoding',[])
    if headers.defects or len(lengths)+len(encodings)>1:
        raise StageError('HTTPS 响应头格式异常')
    if lengths:
        size=lengths[0].strip()
        if not re.fullmatch(r'[0-9]{1,20}',size):raise StageError('HTTPS 正文长度异常')
        target=min(limit,pos+int(size))
        while len(data)<target:more()
        return bytes(data[:target])
    if not encodings:
        while more(False):pass  # Close-delimited response.
        return bytes(data)
    if encodings[0].strip().lower()!='chunked':raise StageError('HTTPS 传输编码不支持')
    # Follow chunk boundaries so that a zero-chunk lookalike in a payload cannot
    # prematurely finish a lookup. Include any trailers in the returned packet.
    while pos<limit:
        end=find(pos,b'\r\n')
        if end<0:break
        raw=data[pos:end].split(b';',1)[0].strip()
        if not re.fullmatch(rb'[0-9a-fA-F]{1,16}',raw):raise StageError('HTTPS 分块长度异常')
        size=int(raw,16)
        if size==0:
            final=find(end,b'\r\n\r\n')
            if final>=0:return bytes(data[:final+4])
            break
        pos=end+2+size+2
        while len(data)<pos and more():pass
        if pos>limit:break
        if data[pos-2:pos]!=b'\r\n':raise StageError('HTTPS 响应分块不完整')
    return bytes(data)

def request_via(port, address, method='HEAD', timeout=5, headers_only=False, cancel=None):
    """Verify the full SOCKS route and TLS certificate. No direct retry."""
    u=urllib.parse.urlsplit(address)
    host=u.hostname.encode('idna')
    target=urllib.parse.urlunsplit(('','',u.path or '/',u.query,''))
    ctx=ssl.create_default_context()
    start=time.monotonic()
    deadline=start+timeout
    def remaining():
        seconds=deadline-time.monotonic()
        if seconds<=0:raise socket.timeout()
        return seconds
    stage='本地 SOCKS 入口'
    try:
        with socket.create_connection((LO,port),remaining()) as s:
            if cancel:cancel.track(s)
            stage='SOCKS 协商'
            s.settimeout(remaining())
            s.sendall(bytes([5,1,0]))
            if read_exact(s,2,remaining)!=bytes([5,0]):raise StageError('本地 SOCKS 协商被拒绝')
            stage='SOCKS 连接目标'
            s.sendall(bytes([5,1,0,3,len(host)])+host+struct.pack('!H',u.port or 443))
            s.settimeout(remaining())
            reply=read_exact(s,4,remaining)
            if reply[0]!=5 or reply[1]:
                raise StageError('SOCKS 连接目标失败（响应码 %d）'%reply[1])
            n={1:4,4:16}.get(reply[3])
            if n is None:
                if reply[3]!=3:raise StageError('SOCKS 返回的地址类型不正确')
                n=read_exact(s,1,remaining)[0]
            read_exact(s,n+2,remaining)
            a=time.monotonic()
            stage='TLS 握手'
            s.settimeout(remaining())
            with (ctx.wrap_socket(s,server_hostname=u.hostname,do_handshake_on_connect=False) if cancel else ctx.wrap_socket(s,server_hostname=u.hostname)) as tls:
                if cancel:
                    cancel.track(tls)
                    tls.settimeout(remaining())
                    tls.do_handshake()
                b=time.monotonic()
                stage='HTTPS 首字节'
                tls.settimeout(remaining())
                tls.sendall((method+' '+target+' HTTP/1.1\r\nHost: '+u.netloc+
                             '\r\nUser-Agent: '+USER_AGENT+'\r\nConnection: close\r\n\r\n').encode('ascii'))
                packet=read_exact(tls,1,remaining)
                c=time.monotonic()
                stage='HTTP 响应头'
                while b'\r\n' not in packet and len(packet)<4096:
                    tls.settimeout(remaining())
                    part=tls.recv(4096)
                    if not part:break
                    packet+=part
                status=packet.split(b'\r\n',1)[0].split()
                if len(status)<2 or not status[0].startswith(b'HTTP/') or not status[1].isdigit():
                    raise StageError('HTTPS 响应头格式异常')
                code=int(status[1])
                if method=='GET' and not headers_only:
                    stage='HTTPS 响应正文'
                    packet=_read_get_response(tls,packet,code,remaining,header_only=bool(cancel and code!=200))
                return code,dict(connect_ms=round((a-start)*1000,1),tls_ms=round((b-a)*1000,1),
                                  wait_ms=round((c-b)*1000,1),ttfb_ms=round((c-start)*1000,1)),packet
    except StageError:raise
    except ssl.SSLCertVerificationError:raise StageError('TLS 证书校验失败，请核对系统时间和 CA') from None
    except (TimeoutError,socket.timeout):raise StageError(stage+'超时') from None
    except (EOFError,ConnectionResetError,ssl.SSLEOFError):raise StageError(stage+'时连接被关闭，请检查上游和落地链路') from None
    except ssl.SSLError:raise StageError(stage+'协议错误') from None
    except ConnectionRefusedError:raise StageError(stage+'拒绝连接') from None
    except OSError as e:raise StageError(stage+'失败（系统错误 %s）'%(e.errno or '未知')) from None

_DNS_CORE = (LO, 17530)


def _dns_name(packet, pos):
    """Canonical labels and next offset on the wire, bounded through compression."""
    labels, end, length = [], None, 1
    for _ in range(256):
        if pos >= len(packet):
            raise StageError('DNS 应答截断')
        n = packet[pos]
        if n == 0:
            return tuple(labels), end if end is not None else pos+1
        if n & 0xc0 == 0xc0:
            if pos+1 >= len(packet):
                raise StageError('DNS 应答截断')
            target = ((n & 63) << 8) | packet[pos+1]
            if target < 12 or target >= pos:
                raise StageError('DNS 压缩指针无效')
            if end is None:
                end = pos+2
            pos = target
            continue
        length += n+1
        if n > 63 or length > 255 or pos+n+1 > len(packet):
            raise StageError('DNS 名称无效')
        labels.append(packet[pos+1:pos+1+n].lower())
        pos += n+1
    raise StageError('DNS 名称过长')


def _dns_has_a(reply, query):
    """Only an explicit TC signal requests a retry over the local TCP listener."""
    if len(reply) < 12 or reply[:2] != query[:2] or (reply[2] & 0xf8) != 0x80:
        raise StageError('DNS 应答无效')
    code = reply[3] & 15
    if code:
        desc = {1:'FORMERR',2:'SERVFAIL，请检查 DoH 地址和可达性',3:'NXDOMAIN，请检查测试域名',5:'REFUSED'}.get(code,str(code))
        raise StageError('DNS 返回 '+desc)
    if reply[2] & 2:
        return False
    qd, count = struct.unpack_from('!HH', reply, 4)
    if not count:
        raise StageError('DNS 无 A 记录，请更换测试域名')
    if qd != 1 or count > 512 or reply[12:len(query)].lower() != query[12:].lower():
        raise StageError('DNS 应答问题或记录数无效')
    name, _ = _dns_name(query, 12)
    pos, aliases, addresses = len(query), {}, set()
    for _ in range(count):
        owner, pos = _dns_name(reply, pos)
        if pos+10 > len(reply):
            raise StageError('DNS 应答截断')
        typ, cls, ttl, size = struct.unpack_from('!HHIH', reply, pos)
        pos += 10
        if pos+size > len(reply):
            raise StageError('DNS 应答截断')
        if cls == 1 and typ == 1 and size == 4:
            addresses.add(owner)
        elif cls == 1 and typ == 5:
            target, end = _dns_name(reply, pos)
            if end != pos+size or aliases.get(owner, target) != target:
                raise StageError('DNS 别名无效')
            aliases[owner] = target
        pos += size
    # RR order need not match alias order. Ignore unrelated A records.
    for _ in range(len(aliases)+1):
        if name not in aliases:
            if name in addresses:
                return True
            raise StageError('DNS 无 A 记录，请更换测试域名')
        name = aliases[name]
    raise StageError('DNS 别名循环')


def dns_probe(name, timeout=5):
    deadline = time.monotonic()+timeout
    def remaining():
        seconds = deadline-time.monotonic()
        if seconds <= 0:
            raise TimeoutError()
        return seconds

    def receive(sock, size):
        buf = bytearray()
        while len(buf) < size:
            sock.settimeout(remaining())
            part = sock.recv(size-len(buf))
            if not part:
                raise StageError('DNS TCP 连接提前关闭')
            buf.extend(part)
        return bytes(buf)

    ident=os.urandom(2)
    q=b''.join(bytes([len(p)])+p for p in name.rstrip('.').encode('idna').split(b'.'))
    query=ident+bytes.fromhex('01000001000000000000')+q+bytes.fromhex('0000010001')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(remaining())
        s.connect(_DNS_CORE)
        s.settimeout(remaining())
        s.send(query)
        s.settimeout(remaining())
        reply=s.recv(65535)
    if _dns_has_a(reply,query):
        return
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(remaining())
        s.connect(_DNS_CORE)
        s.settimeout(remaining())
        s.sendall(struct.pack('!H',len(query))+query)
        size=struct.unpack('!H',receive(s,2))[0]
        if not _dns_has_a(receive(s,size),query):
            raise StageError('DNS TCP 应答截断')

def elapsed(start):
    return round(1000*(time.monotonic()-start),1)

def detail(exc):
    if isinstance(exc,StageError):return str(exc)
    if isinstance(exc,TimeoutError):return '超时'
    if isinstance(exc,ConnectionRefusedError):return '本地监听拒绝连接'
    return '失败（'+type(exc).__name__+'）'

def probe(address,dns_host='example.org',timeout=6,fallback=''):
    # Run sequentially even after HTTPS failure. Small plans often have tight session caps.
    stats,attempts={},[]
    http_start=time.monotonic()
    for i,test in enumerate([address]+([fallback] if fallback and fallback!=address else [])):
        start=time.monotonic()
        label='备用' if i else '主'
        try:
            code,stats,_=request_via(17532,test,timeout=timeout)
            # A few 204 services reject HEAD but accept GET. Never count a 200/redirect as success.
            left=timeout-(time.monotonic()-start)
            if code in (405,501,403,200) and left>=1:
                code,stats,_=request_via(17532,test,'GET',timeout=left,headers_only=True)
            attempts.append(label+'站 HTTP '+str(code))
            if code==204:
                https=dict(ok=True,message='HTTPS '+ '，'.join(attempts),ms=elapsed(http_start),fallback=bool(i))
                break
        except Exception as ex:
            attempts.append(label+'站 '+detail(ex))
            if isinstance(ex,StageError) and '证书' in str(ex):
                # An alternate connectivity target must not hide a certificate failure.
                https=dict(ok=False,message='HTTPS '+'，'.join(attempts),ms=elapsed(http_start))
                break
    else:https=dict(ok=False,message='HTTPS '+'，'.join(attempts),ms=elapsed(http_start))
    https.update(primary_ok=https['ok'] and not https.get('fallback',False),
                 fallback_attempted=len(attempts)>1)
    start=time.monotonic()
    try:
        dns_probe(dns_host,timeout)
        dns=dict(ok=True,message='DNS 返回有效应答',ms=elapsed(start),timeout=False)
    except Exception as ex:
        msg=detail(ex)
        dns=dict(ok=False,message=msg if msg.startswith('DNS') else 'DNS '+msg,ms=elapsed(start),timeout=isinstance(ex,TimeoutError))
    checks=dict(https=https,dns=dns,stamp=int(time.time()))
    if not https['ok'] or not dns['ok']:raise ProbeFailure(checks)
    return dict(stats,checks=checks)


def retest(secret,cfg,workers=8,progress=None,cancel=None,timeout_ms=15000,port=17534,priority=None):
    # Explicit, bounded worker pool. Each task is a single proxy instance;
    # group-wide core APIs can fan out without respecting a local worker limit.
    url=next((g['url'] for g in cfg['proxy-groups'] if g.get('url')), 'https://www.gstatic.com/generate_204')
    names=list(dict.fromkeys(p['name'] for p in cfg['proxies']))
    q=urllib.parse.urlencode(dict(url=url,expected=204,timeout=timeout_ms))
    tasks=queue.Queue()
    for name in names:tasks.put(name)
    workers=1 if priority else max(1,min(16,int(workers),len(names) or 1))
    lock=threading.Lock();errors={};results={};stats=dict(total=len(names),done=0,ok=0,failed=0,workers=workers)
    def report(name=None):
        if progress:
            update=dict(stats)
            # Only one small delta per completed request. Don't copy a growing
            # results map or wait for a slow sibling before publishing a sample.
            if name is not None:update['sample']=(name,results[name])
            progress(update)
    def work():
        while not (cancel and cancel()):
            try:name=tasks.get_nowait()
            except queue.Empty:return
            if priority:
                # A single-session plan must yield to health/exit checks
                # between nodes, even in a large batch of unavailable nodes.
                pause,busy=priority
                while True:
                    if cancel and cancel():return
                    if not pause.is_set():
                        busy.set()
                        if not pause.is_set():break
                        busy.clear()
                    time.sleep(.1)
            try:
                result=api(secret,'/proxies/'+urllib.parse.quote(name,safe='')+'/delay?'+q,timeout=timeout_ms/1000+4,port=port)
                ok=int(result.get('delay',0))>0;reason='' if ok else '无有效延迟'
            except APIError as ex:ok=False;reason='核心 HTTP %d：线路检测失败'%ex.status
            except (TimeoutError,socket.timeout):ok=False;reason='检测超时'
            except Exception:ok=False;reason='检测请求失败'
            finally:
                if priority:busy.clear()
            with lock:
                if not ok:errors[name]=reason
                results[name]=dict(alive=ok,delay=int(result.get('delay',0)) if ok else 0,error=reason,stamp=time.time())
                stats['done']+=1;stats['ok' if ok else 'failed']+=1
                report(name)
    report()
    threads=[threading.Thread(target=work,daemon=True) for _ in range(stats['workers'])]
    for t in threads:t.start()
    for t in threads:t.join()
    return dict(stats,errors=errors,results=results)

def media_test(secret,cfg,delays):
    media=next(g for g in cfg['proxy-groups'] if g['name']=='MEDIA-TEST')
    ordered=sorted(media['proxies'],key=lambda n:delays.get(n) or 999999)
    # Two publicly visible catalogue pages. No account, cookies or playback request.
    for candidate in ordered[:6]:
        try:
            api(secret,'/proxies/MEDIA-TEST','PUT',{'name':candidate})
            for title in ('81280792','70143836'):
                status,_,reply=request_via(17533,'https://www.netflix.com/title/'+title,'GET')
                if status!=200 or title.encode() not in reply or b'<title' not in reply.lower():
                    break
            else:
                api(secret,'/proxies/MEDIA','PUT',{'name':candidate})
                return 'Netflix 两个片目页可达，已优先选用该出口'
        except Exception:pass
    api(secret,'/proxies/MEDIA','PUT',{'name':'MEDIA-AUTO'})
    return 'Netflix 片目可用性未确认，流媒体组按延迟选路'
