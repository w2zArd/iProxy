"""Bounded IPv4 DNS diagnostics. Never retry client queries via a direct resolver."""
import http.client
import ipaddress
import os
import socket
import ssl
import struct
import time
from urllib.parse import urlsplit

class DNSError(OSError):pass

def question(name,qtype=1):
    labels=name.rstrip('.').encode('idna').split(b'.')
    if not labels or any(not 0<len(x)<=63 for x in labels) or sum(map(len,labels))+len(labels)>253:raise DNSError('DNS 查询域名无效')
    return os.urandom(2)+bytes.fromhex('01000001000000000000')+b''.join(bytes([len(x)])+x for x in labels)+b'\0'+struct.pack('!HH',qtype,1)

def skip_name(data,pos):
    # Only consume the wire name, not the compression target.
    for _ in range(128):
        if pos>=len(data):raise DNSError('DNS 应答截断')
        n=data[pos];pos+=1
        if n==0:return pos
        if n&192==192:
            if pos>=len(data) or ((n&63)<<8|data[pos])>=len(data):raise DNSError('DNS 压缩指针无效')
            return pos+1
        if n>63 or pos+n>len(data):raise DNSError('DNS 名称无效')
        pos+=n
    raise DNSError('DNS 名称过长')

def answers(data,q):
    if len(data)<12 or data[:2]!=q[:2] or not data[2]&128:raise DNSError('DNS 应答无效')
    code=data[3]&15
    if code:raise DNSError('DNS 返回 '+{1:'FORMERR',2:'SERVFAIL',3:'NXDOMAIN',5:'REFUSED'}.get(code,str(code)))
    if data[2]&2:raise DNSError('DNS 应答截断')
    qd,an=struct.unpack_from('!HH',data,4)
    if qd!=1 or an>512:raise DNSError('DNS 应答格式异常')
    pos=skip_name(data,12)+4
    if data[12:pos].lower()!=q[12:].lower():raise DNSError('DNS 应答问题不匹配')
    qtype=struct.unpack('!H',q[-4:-2])[0]
    found=[]
    for _ in range(an):
        pos=skip_name(data,pos)
        if pos+10>len(data):raise DNSError('DNS 应答截断')
        typ,cls,ttl,n=struct.unpack_from('!HHIH',data,pos);pos+=10
        if pos+n>len(data):raise DNSError('DNS 应答截断')
        if qtype==1 and typ==1 and cls==1 and n==4:
            addr=str(ipaddress.IPv4Address(data[pos:pos+4]))
            if addr not in found:found.append(addr)
        elif qtype==16 and typ==16 and cls==1:
            end=pos+n;idx=pos;strings=[]
            while idx<end:
                length=data[idx];idx+=1
                if idx+length>end:raise DNSError('DNS TXT 格式无效')
                strings.append(data[idx:idx+length].decode('ascii',errors='replace'));idx+=length
            # Only parse Akamai's explicitly labelled recursive nameserver IP.
            # Ignore ECS and client-prefix data.
            if len(strings)==2 and strings[0]=='ns':
                try:addr=str(ipaddress.ip_address(strings[1]))
                except ValueError:addr=None
                if addr and addr not in found:found.append(addr)
        pos+=n
    if not found:raise DNSError('DNS 无 A 记录' if qtype==1 else '未返回有效递归解析器地址')
    return found[:16]

def exact(s,n):
    out=b''
    while len(out)<n:
        part=s.recv(n-len(out))
        if not part:raise DNSError('DNS 连接提前关闭')
        out+=part
    return out

def query(endpoint,name,timeout=3,qtype=1):
    q=question(name,qtype)
    u=urlsplit(endpoint) if '://' in endpoint else urlsplit('//'+endpoint)
    host=u.hostname;scheme=u.scheme or 'udp';port=u.port or {'udp':53,'tcp':53,'tls':853,'https':443}[scheme]
    if scheme=='udp':
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(timeout);s.connect((host,port));s.send(q);data=s.recv(65535)
    elif scheme=='https':
        conn=http.client.HTTPSConnection(host,port,timeout=timeout,context=ssl.create_default_context())
        try:
            path=u.path+('?' + u.query if u.query else '')
            conn.request('POST',path,q,{'Content-Type':'application/dns-message','Accept':'application/dns-message'})
            r=conn.getresponse()
            if r.status!=200:raise DNSError('DoH HTTP '+str(r.status))
            if r.getheader('Content-Type','').split(';')[0].strip().lower()!='application/dns-message':raise DNSError('DoH 内容类型异常')
            data=r.read(65536)
            if len(data)>65535:raise DNSError('DNS 应答过长')
        finally:conn.close()
    else:
        with socket.create_connection((host,port),timeout) as raw:
            s=ssl.create_default_context().wrap_socket(raw,server_hostname=host) if scheme=='tls' else raw
            try:s.sendall(struct.pack('!H',len(q))+q);data=exact(s,struct.unpack('!H',exact(s,2))[0])
            finally:
                if s is not raw:s.close()
    return answers(data,q)

def check(endpoint,name,timeout=3,qtype=1):
    start=time.monotonic()
    try:
        records=query(endpoint,name,timeout,qtype)
        result=dict(ok=True,message='DNS 返回有效 A 记录' if qtype==1 else '外部 DNS 诊断返回递归解析器地址',answers=records)
    except DNSError as exc:result=dict(ok=False,message=str(exc))
    except ssl.SSLCertVerificationError:result=dict(ok=False,message='DNS TLS 证书校验失败')
    except (TimeoutError,socket.timeout):result=dict(ok=False,message='DNS 连接或应答超时')
    except OSError:result=dict(ok=False,message='DNS 网络连接失败')
    except Exception:result=dict(ok=False,message='DNS 检测失败')
    result.update(ms=round((time.monotonic()-start)*1000,1),stamp=int(time.time()))
    return result


def observe_resolver(timeout=2.5):
    """Explicit, on-demand measurement via the live local DNS listener.

    Source: Akamai akahelp.net, best-effort public diagnostic. The returned
    IP identifies the recursive resolver seen by its authority, not the
    client's public IP or a proof of the transport path. No direct retry.
    """
    result=check('127.0.0.1:17530','whoami.ds.akahelp.net',timeout,16)
    result.update(source='Akamai',domain='whoami.ds.akahelp.net')
    return result


def check_bootstrap(initial,node,hostname):
    # Probe the first endpoint of each configured set against the same node
    # hostname; no client destination is ever sent through these resolvers.
    a=check(initial,hostname,3)
    b=a if node==initial else check(node,hostname,3)
    return dict(ok=b['ok'],message=b['message'],ms=b['ms'],stamp=b['stamp'],
                initial_result=a,node_result=b)
