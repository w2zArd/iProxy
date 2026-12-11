"""Import outbound nodes and explicit, bounded strategy-group graphs. Never import inbound, DNS or rules."""
import base64
import hashlib
import ipaddress
import json
import re
import ssl
import urllib.request
from urllib.parse import urlsplit, parse_qsl, unquote
import yaml
import quota
from app_meta import runtime_name, USER_AGENT
from policy import flag, match_names, url, ROLES, number, ConfigError

TYPES = set('ss ssr socks5 http trojan vmess vless hysteria2 hysteria tuic anytls snell'.split())
FIELDS = set(('name type server port username password cipher uuid alterId udp tls skip-cert-verify '
              'sni servername client-fingerprint fingerprint network ws-opts http-opts grpc-opts '
              'reality-opts packet-encoding xudp packet-addr udp-over-tcp smux alpn flow encryption '
              'plugin plugin-opts obfs obfs-opts obfs-param protocol protocol-param ports hop-interval '
              'auth-str obfs-password up down recv-window-conn recv-window disable-mtu-discovery '
              'fast-open reduce-rtt disable-sni udp-relay-mode congestion-controller heartbeat-interval '
              'max-udp-relay-packet-size token psk version h2-opts http-upgrade-opts headers '
              'idle-session-check-interval idle-session-timeout min-idle-session tfo mptcp '
              'xhttp-opts ech-opts ws-headers ip-version name-cert-verify').split())
CACHE_SCHEMA = 5
LIMIT = 4*1024*1024

class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, url(newurl))

def fetch(address):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),_SafeRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url(address),headers={'User-Agent':'mihomo/1.19.34 '+USER_AGENT,
                                                      'Accept-Encoding':'identity'})
    with opener.open(req,timeout=16) as response:
        data = response.read(LIMIT+1)
        if len(data)>LIMIT:
            raise ConfigError('订阅超过 4 MiB')
        return data.decode('utf-8-sig'),quota.metadata(response.headers.get('Subscription-Userinfo'))

def b64(s):
    data = ''.join(s.split())
    return base64.b64decode(data+'='*(-len(data)%4), altchars=b'-_', validate=True).decode('utf-8')

def uri(line):
    scheme, body = line.split('://',1)
    scheme = {'socks':'socks5','hy2':'hysteria2'}.get(scheme,scheme)
    if scheme=='vmess':
        cfg=json.loads(b64(body.split('#')[0]))
        p={'type':'vmess','server':cfg['add'],'port':cfg['port'],'uuid':cfg['id'],
           'alterId':int(cfg.get('aid') or 0),'name':cfg.get('ps'),'cipher':cfg.get('scy') or 'auto',
           'tls':cfg.get('tls')=='tls','udp':True}
        if cfg.get('sni'):p['servername']=cfg['sni']
        net = cfg.get('net','tcp')
        if net=='ws':p.update({'network':'ws','ws-opts':{'path':cfg.get('path','/'),'headers':{'Host':cfg.get('host','')}}})
        elif net=='grpc':p.update({'network':'grpc','grpc-opts':{'grpc-service-name':cfg.get('path','')}})
        elif net not in ('tcp',''): raise ValueError()
        return p
    if scheme=='ss' and '@' not in body.split('#')[0]:
        raw, sep, suffix = body.partition('#')
        line='ss://'+b64(raw)+sep+suffix
    a = urlsplit(line)
    params = dict(parse_qsl(a.query))
    user, passwd = unquote(a.username or ''), unquote(a.password or '')
    p={'type':scheme,'name':unquote(a.fragment),'server':a.hostname,'port':a.port,'udp':True}
    if scheme in ('socks5','http'):
        if user and not passwd:
            user,passwd=b64(user).split(':',1)
        if user:p.update(username=user,password=passwd)
        if scheme=='http':p['udp']=False
    elif scheme=='ss':
        if not passwd:user,passwd=b64(user).split(':',1)
        if params.get('plugin'):raise ValueError()
        p.update(cipher=user,password=passwd)
    elif scheme in ('trojan','vless','hysteria2','anytls'):
        if scheme=='vless':
            p.update(uuid=user,tls=params.get('security','none') in ('tls','reality'))
            if params.get('flow'):p['flow']=params['flow']
            if params.get('security')=='reality':
                p['reality-opts']={'public-key':params['pbk'],'short-id':params.get('sid','')}
        else:
            p['password']=user
        if params.get('sni'):p['servername' if scheme=='vless' else 'sni']=params['sni']
        if params.get('fp'):p['client-fingerprint']=params['fp']
        if params.get('alpn'):p['alpn']=params['alpn'].split(',')
        if params.get('obfs'):
            p.update({'obfs':params['obfs'],'obfs-password':params.get('obfs-password','')})
        net=params.get('type','tcp')
        if net=='ws':
            p.update({'network':'ws','ws-opts':{'path':params.get('path','/'),'headers':{'Host':params.get('host',a.hostname)}}})
        elif net=='grpc':
            p.update({'network':'grpc','grpc-opts':{'grpc-service-name':params.get('serviceName','')}})
        elif net=='xhttp' and scheme=='vless':
            p.update(network='xhttp', **{'xhttp-opts': {k:params[k] for k in ('path','host','mode') if k in params}})
            if params.get('extra'):raise ValueError('advanced XHTTP URI requires YAML')
        elif net not in ('tcp',''):raise ValueError()
    else:raise ValueError()
    return p

def normalize(node):
    if not isinstance(node,dict) or node.get('type') not in TYPES:
        raise ValueError()
    s=node.get('server')
    if not isinstance(s,str) or not s or len(s)>253 or not re.fullmatch(r'[a-zA-Z0-9.:-]+',s):
        raise ValueError()
    if ':' in s:ipaddress.IPv6Address(s)
    p={k:v for k,v in node.items() if k in FIELDS and v is not None}
    p['port']=number(p.get('port',''),1,65535,'节点端口')
    p['name']=caption(p.get('name'),p['type'].upper()+' · 未命名')
    if p.get('plugin') and p['plugin'] not in ('obfs','v2ray-plugin','shadow-tls','restls'):
        raise ValueError()
    # Do not let an untrusted feed opt out of TLS verification or inject paths or routing.
    def clean(value):
        if isinstance(value,dict):
            return {k:clean(v) for k,v in value.items() if k not in ('skip-cert-verify','interface-name','routing-mark','dialer-proxy','certificate','private-key')}
        if isinstance(value,list):return [clean(v) for v in value]
        return value
    p=clean(p)
    for k in ('password','username','uuid','psk','token','auth-str'):
        if k in p: p[k]=str(p[k])
    if len(json.dumps(p,allow_nan=False))>16384:raise ValueError()
    return p

class _Loader(yaml.SafeLoader):
    # Keep numeric strings such as passwords intact, while bounding YAML expansion.
    count=0
    def construct_mapping(self, node, deep=False):
        for k,v in node.value:
            if (isinstance(k,yaml.ScalarNode) and isinstance(v,yaml.ScalarNode)
                    and k.value in ('username','password','uuid','psk','token','auth-str','short-id','name')):
                v.tag='tag:yaml.org,2002:str'
        return super().construct_mapping(node, deep=deep)
    def compose_node(self,parent,index):
        self.count+=1
        if self.check_event(yaml.events.AliasEvent) or self.count>160000:
            raise ValueError()
        return super().compose_node(parent,index)

def parse_document(text):
    groups=[]
    text=text.strip()
    if not text or len(text)>LIMIT:raise ConfigError('订阅为空或过大')
    out=[]
    is_links=bool(re.match(r'^[A-Za-z0-9]+://',text))
    if '://' not in text and 'proxies:' not in text and not text.startswith(('{','[')):
        try:
            text=b64(text).strip()
            is_links='://' in text.splitlines()[0]
        except (ValueError,IndexError):
            pass
    if is_links:
        items=text.splitlines()
    else:
        d=yaml.load(text,Loader=_Loader)
        items=d.get('proxies',[]) if isinstance(d,dict) else d
        if isinstance(d,dict):groups=d.get('proxy-groups',[]) or []
    if not isinstance(items,list):raise ConfigError('需要 Clash YAML 或 URI 订阅')
    for item in items:
        try:
            out.append(normalize(uri(item.strip()) if isinstance(item,str) else item))
        except (IndexError,ValueError,KeyError,TypeError,AttributeError,UnicodeError):
            continue
    if not out:raise ConfigError('订阅中没有可导入的节点')
    if not isinstance(groups,list) or len(groups)>512:raise ConfigError('策略组格式无效或超过 512 个')
    safe=[]
    for g in groups:
        if not isinstance(g,dict) or g.get('type') not in GROUP_TYPES:continue
        if g.get('use') or any(g.get(k) for k in ('include-all','include-all-proxies','include-all-providers')):continue
        members=g.get('proxies')
        if not isinstance(members,list) or not all(isinstance(x,str) for x in members) or len(members)>1500:continue
        name=caption(g.get('name'),'')
        if not name or name.upper() in SPECIAL:continue
        entry=dict(name=name,type=g['type'],proxies=[caption(x,'') for x in members])
        if g['type']=='load-balance':
            strategy=g.get('strategy','consistent-hashing')
            if strategy not in ('consistent-hashing','round-robin','sticky-sessions'):continue
            entry['strategy']=strategy
        safe.append(entry)
    return out,safe

def parse(text):
    return parse_document(text)[0]

GROUP_TYPES={'select','url-test','fallback','load-balance'}
SPECIAL={'DIRECT','REJECT','REJECT-DROP','PASS','COMPATIBLE','GLOBAL'}

def caption(value,fallback):
    text=' '.join(str(value or '').split())
    if not text or '://' in text or re.search(r'(?:password|token|key)=|:[^ ]+@',text,re.I):
        return fallback
    return text[:90]

def resource_id(s,kind,fields):
    origin=hashlib.sha256(s.get('url','').encode()).hexdigest() if s['.type']=='source' else ''
    payload=[kind,s['.type'],origin,s.get('label','')]+fields
    return hashlib.sha256(json.dumps(payload,ensure_ascii=False).encode()).hexdigest()[:32]

def node_id(role,s,p):
    # Public identity is independent of the stage in which it is used.
    return resource_id(s,'node',[p['name'] if s['.type']=='source' else '',p['type'],p['server'].lower(),
                  p['port'],p.get('network'),p.get('sni'),p.get('servername')])

def group_resources(s,label,nodes,definitions):
    # Resolve only local names, with unique identities and a bounded acyclic graph.
    byname={}
    for p in nodes:byname.setdefault(p['_original'],[]).append(p)
    for g in definitions:
        if not isinstance(g,dict) or g.get('type') not in GROUP_TYPES or not isinstance(g.get('name'),str) or not isinstance(g.get('proxies'),list):continue
        name=g['name']
        if name.upper() in SPECIAL or len(name)>90:continue
        p=dict(name=name,type=g['type'],_kind='group',_original=name,_source=label,
               _id=resource_id(s,'group',[name]),_definition=g)
        byname.setdefault(name,[]).append(p)
    done={};failed=set();visiting=set()
    def resolve(name,depth=0):
        if name in failed or depth>24 or name in visiting:raise ValueError('invalid group graph')
        if name in done:return done[name]
        items=byname.get(name,[])
        if len(items)!=1:raise ValueError('missing or ambiguous group member')
        p=items[0]
        if p.get('_kind')!='group':return p
        visiting.add(name)
        try:
            members=[]
            for child in p['_definition']['proxies']:
                if not isinstance(child,str):raise ValueError()
                if child.upper() in SPECIAL:continue
                # A node filter intentionally removes unmatched nodes; remaining references
                # must resolve or this group is not offered.
                if child not in byname and s.get('filter') and not match_names([child],s['filter']):continue
                q=resolve(child,depth+1)
                if q['_id'] not in members:members.append(q['_id'])
            if not members:raise ValueError('empty group')
            p['_members']=members
            if p['type']=='load-balance':
                strategy=p['_definition'].get('strategy','consistent-hashing')
                if strategy not in ('consistent-hashing','round-robin','sticky-sessions'):raise ValueError()
                p['_strategy']=strategy
            del p['_definition']
            done[name]=p
            return p
        except ValueError:
            failed.add(name);raise
        finally:visiting.discard(name)
    for name,items in byname.items():
        if len(items)==1 and items[0].get('_kind')=='group':
            try:resolve(name)
            except ValueError:pass
    out=[done[name] for name in byname if name in done]
    if nodes:
        out.append(dict(name='全部节点',type='url-test',_kind='subscription',_original='全部节点',_source=label,
                        _id=resource_id(s,'subscription',[]),_members=list(dict.fromkeys(p['_id'] for p in nodes))))
    return out

def collect(settings,cache,refresh=False,*,catalog=False,prefetch=False):
    resources=[]
    report,staged,used=[],{},set()
    for i,s in enumerate(settings.values(),1):
        kind=s.get('.type')
        if kind not in ('source','node') or not flag(s,'enabled',True):continue
        label=caption(s.get('label'),f'#{i}')[:48]
        definitions=[]
        if kind=='source':
            try:
                address=url(s.get('url',''))
                match_names([],s.get('filter',''))
            except ConfigError:
                if not catalog and not prefetch:raise
                report.append(dict(label=label,count=0,state='地址或筛选无效'));continue
            f=cache/(hashlib.sha256(address.encode()).hexdigest()+'.json')
            used.add(f);items=meta=None
            state='本地缓存'
            old_cache=False
            if f.exists():
                try:
                    saved=json.loads(f.read_text())
                    old_cache=not isinstance(saved,dict) or saved.get('node_schema')!=CACHE_SCHEMA
                except Exception:old_cache=True
            if not catalog and (refresh or not f.exists() or old_cache):
                try:
                    response=fetch(address)
                    data,meta=response if isinstance(response,tuple) else (response,quota.metadata(None))
                    items,definitions=parse_document(data)
                    staged[f]=json.dumps(dict(nodes=items,groups=definitions,usage=meta,node_schema=CACHE_SCHEMA),ensure_ascii=False,allow_nan=False)
                    state='已下载'
                except Exception:state='更新失败，旧缓存需重新同步' if old_cache else '更新失败，使用缓存'
            if items is None:
                if old_cache and state=='本地缓存':state='旧缓存需重新同步'
                try:
                    saved=json.loads(f.read_text())
                    if isinstance(saved,dict):
                        if not meta or len(meta)==1:meta=saved.get('usage',{})
                        definitions=saved.get('groups',[]);saved=saved['nodes']
                    items=[normalize(p) for p in saved]
                except Exception:items=[];state='下载失败，无缓存'
            keep=set(match_names([x['name'] for x in items],s.get('filter','')))
            items=[x for x in items if x['name'] in keep]
        else:
            if prefetch:continue
            p={'type':'socks5','server':s.get('server'),'port':s.get('port',1080),'name':label,'udp':True}
            if s.get('username') or s.get('password'):
                if not s.get('username') or not s.get('password'):
                    if catalog:continue
                    raise ConfigError('SOCKS5 认证信息需成对填写')
                p.update(username=s['username'],password=s['password'])
            try:items=[normalize(p)]
            except (ValueError,TypeError):
                if catalog:continue
                raise ConfigError('独立 SOCKS5 节点无效')
        nodes=[]
        for item in items:
            p=dict(item)
            p.update(_original=p['name'],_source=label,_id=node_id(None,s,p),_kind='node')
            nodes.append(p)
        resources.extend(nodes)
        if kind=='source':
            groups=group_resources(s,label,nodes,definitions)
            resources.extend(groups)
            report.append(dict(label=label,count=len(nodes),groups=sum(p['_kind']=='group' for p in groups),
                state=state,quota=quota.describe(meta or {})))
    if len(resources)>2400:raise ConfigError('公共资源池过大，请缩小订阅筛选范围')
    pools={r:[dict(p,name=runtime_name(r,p['_id'])) for p in resources] for r in ROLES}
    return pools,report,staged,used

def public(node):
    return dict(id=node['_id'],node=node['_original'],source=node['_source'],type=node['type'],kind=node.get('_kind','node'))

def page(pools,measurements,groups,params):
    offset=max(0,int(params.get('offset') or 0))
    limit=min(100,max(1,int(params.get('limit') or 100)))
    current={}
    for g in groups:
        if g.get('name') not in ('PRE','MAIN','POST'):continue
        for ident in (g.get('id'),g.get('resource_id')):
            if ident:current.setdefault(ident,set()).add(g['name'].lower())
    pool=pools.get('main',[])
    version=hashlib.sha256()
    nodes=[]
    for i,p in enumerate(pool):
        ident=p['_id'];version.update(ident.encode());version.update(json.dumps(p.get('_members',[])).encode())
        if not offset<=i<offset+limit:continue
        m=measurements.get(ident,{})
        nodes.append(dict(id=ident,name=p['_original'],source=p['_source'],kind=p.get('_kind','node'),
            type=p['type'],count=len(p.get('_members',[])),delay=m.get('delay',0),alive=m.get('alive'),
            history=m.get('history',[]),current=ident in current,current_roles=sorted(current.get(ident,[])),paths=m.get('paths',{})))
    return dict(nodes=nodes,total=len(pool),offset=offset,version=version.hexdigest()[:20])
