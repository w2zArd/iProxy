"""Build a complete, credential-local Mihomo config. No subscription supplies policy."""
import ipaddress
import re
import bootstrap
import lanaccess
import dnsquality
import regional
import switching
from urllib.parse import urlsplit

ROLES = ('pre', 'main', 'post')
REGIONS = ('CN','HK','TW','SG','US','JP')
DEFAULT_TEST = 'https://www.gstatic.com/generate_204'
SECONDARY_TEST = 'https://cp.cloudflare.com/generate_204'

def health_fallback(main):
    # Existing installations have no explicit fallback. An opt-out disables
    # only the automatic default, not an explicitly configured alternate.
    primary=main.get('test_url') or DEFAULT_TEST
    explicit=main.get('test_fallback')
    if explicit:return explicit if explicit!=primary else ''
    if not flag(main,'test_fallback_auto',True):return ''
    return DEFAULT_TEST if primary==SECONDARY_TEST else SECONDARY_TEST

STREAM_DOMAINS = ('netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net '
                  'disneyplus.com disney-plus.net bamgrid.com dssott.com '
                  'youtube.com youtu.be ytimg.com googlevideo.com youtubei.googleapis.com '
                  'hulu.com huluim.com max.com hbomax.com primevideo.com amazonvideo.com').split()

class ConfigError(ValueError):
    """Only messages of this class are suitable for the UI."""

class SelectionError(ConfigError):
    """A pinned exit cannot be substituted, including on a scheduled refresh."""

def flag(d, k, default=False):
    return str(d.get(k, '1' if default else '0')) == '1'

def number(value, start, end, label):
    if not str(value).isdecimal() or not start <= int(value) <= end:
        raise ConfigError(f'{label} 必须在 {start}–{end} 之间')
    return int(value)

def url(value, dns=False):
    try:
        x = urlsplit(value)
        if (x.scheme != 'https' or not x.hostname or x.username is not None or '#' in value
                or len(value) > 4096 or any(ord(c) <= 32 for c in value) or x.port == 0):
            raise ValueError
        if dns:
            ipaddress.IPv4Address(x.hostname)
            if not x.path:
                raise ValueError
    except (ValueError, TypeError):
        raise ConfigError('请填写以 IPv4 地址为主机的 HTTPS DoH URL' if dns else '需要有效的 HTTPS 地址，不含用户名和 # 片段')
    return value

def domains(v):
    if isinstance(v, str):
        v = [v] if v else []
    result = []
    for name in v:
        name = str(name).lower().strip().strip('.')
        if not (0 < len(name) <= 253 and all(re.fullmatch('[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?', p) for p in name.split('.'))):
            raise ConfigError('分流域名仅支持域名后缀，请去除通配符，中文域名请转 Punycode')
        if name not in result:
            result.append(name)
    return result

def match_names(names, regex):
    if not regex:
        return list(names)
    if len(regex)>255:
        raise ConfigError('节点过滤表达式过长')
    try:
        pattern = re.compile(regex, re.I)
    except re.error:
        raise ConfigError('节点筛选正则表达式格式错误')
    return [n for n in names if pattern.search(n)]

def apply_clients(settings):
    m=settings['main']
    m['_clients']=[]
    if not flag(m,'transparent',True):return m
    choices=('proxy','block','direct','global')
    if m.get('device_default','global') not in choices:raise ConfigError('未知的默认设备策略')
    seen=set()
    for row in settings.values():
        if row.get('.type')!='client' or not flag(row,'enabled',True):continue
        ident=row.get('id','').strip().lower()
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',ident):
            try:ident=str(ipaddress.IPv4Address(ident))
            except ValueError:raise ConfigError('设备标识需要 IPv4 或 MAC 地址')
        if ident in seen:raise ConfigError('存在重复的设备规则')
        seen.add(ident)
        action=row.get('action','global')
        if action not in choices:raise ConfigError('设备动作无效')
        m['_clients'].append(dict(id=ident,action=action))
    if len(seen)>128:raise ConfigError('同时启用的设备规则不能超过 128 条')
    return m

def build(main, pools, secret):
    import exit_race
    try:exit_race.options(main)
    except ValueError as exc:raise ConfigError(str(exc)) from None
    if main.get('kill_mode','global') not in ('global','selective'):
        raise ConfigError('断网保护模式无效')
    test = url(main.get('test_url') or DEFAULT_TEST)
    dns_url = url(main.get('dns') or 'https://1.1.1.1/dns-query', True)
    backup=main.get('dns_fallback','').strip()
    if not backup and flag(main,'dns_fallback_auto',False):
        backup='https://9.9.9.9/dns-query' if dns_url!='https://9.9.9.9/dns-query' else 'https://1.1.1.1/dns-query'
    try:
        boot_dns,node_dns,_=bootstrap.resolve(main)
    except ValueError as exc:raise ConfigError(str(exc)) from None
    try:
        dns_cache=dnsquality.cache_config(main)
    except ValueError as exc:raise ConfigError(str(exc)) from None
    dns_servers=[dns_url]
    if backup and backup!=dns_url:dns_servers.append(url(backup,True))
    if main.get('test_fallback'):url(main['test_fallback'])
    if str(main.get('test_fallback_auto','1')) not in ('0','1'):raise ConfigError('自动备用检测开关无效')
    host=main.get('dns_test_host') or 'example.org'
    if not isinstance(host,str) or not domains(host) or '.' not in host or host.strip('.')!=host or host.replace('.','').isdigit():
        raise ConfigError('DNS 探测域名必须是完整域名')
    number(main.get('test_timeout',6),3,12,'出口检测超时')
    transparent = flag(main, 'transparent', True)
    strict = flag(main,'strict_exit')
    if strict and (not transparent or not flag(main,'kill_switch',True) or flag(main,'stream')):
        raise ConfigError('严格出口模式要求透明代理及断网保护开启，且关闭独立流媒体出口')
    interval = number(main.get('interval',300),30,3600,'检测间隔')
    number(main.get('update_hours',12),1,720,'更新间隔')
    tolerance = number(main.get('tolerance',50),0,1000,'延迟容差')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',main.get('lan','br-lan')):
        raise ConfigError('LAN 设备名格式错误')
    try:
        lanaccess.options(main)
        region_defs=regional.options(main)
        switch_opts={role:switching.options(main,role.upper()) for role in ROLES}
    except ValueError as exc:raise ConfigError(str(exc)) from None
    groups, proxies, listeners, rules = [], [], [], []
    def auto(name, candidates):
        if not candidates:
            raise ConfigError(f'{name} 没有可用节点，请检查订阅、角色及过滤条件')
        groups.append({'name':name, 'type':'url-test','proxies':candidates,'url':test,
                       'interval':interval,'tolerance':tolerance,'timeout':probe_ms,
                       'lazy':False,'expected-status':'204','empty-fallback':'REJECT'})
    number(main.get('probe_workers',8),1,16,'并发检测数')
    probe_ms=number(main.get('probe_timeout',15),5,30,'节点测速超时')*1000
    last = ''
    for role in ROLES:
        if role != 'main' and not flag(main,role):continue
        pool=pools.get(role,[])
        mode=main.get(role+'_mode','fixed' if role=='post' else 'auto')
        if mode not in ('auto','fixed'):raise SelectionError('节点选择模式无效')
        byid={}
        for p in pool:
            if p.get('_id'):byid.setdefault(p['_id'],[]).append(p)
        role_name=role.upper()
        custom=switch_opts[role]['mode']=='custom'
        group_start=len(groups)
        def selector(candidates):
            if not candidates:raise SelectionError('自定义策略没有可用候选')
            groups.append({'name':role_name,'type':'select','proxies':list(dict.fromkeys(candidates)),'url':test,'empty-fallback':'REJECT'})
        leaves=[];compiled={};visiting=set()
        def emit(node,depth=0):
            name=node['name'];kind=node.get('_kind','node')
            if depth>24 or name in visiting:raise SelectionError('策略组存在循环或嵌套过深')
            if name in compiled:return name
            if kind=='node':
                p={k:v for k,v in node.items() if not k.startswith('_')}
                p.pop('dialer-proxy',None)
                if last:p['dialer-proxy']=last
                proxies.append(p);leaves.append(name);compiled[name]=True
                return name
            visiting.add(name)
            members=[]
            for ident in node.get('_members',[]):
                matches=byid.get(ident,[])
                if len(matches)!=1:raise SelectionError('策略组成员缺失或不唯一，请重新同步')
                child=emit(matches[0],depth+1)
                if child not in members:members.append(child)
            visiting.remove(name)
            if not members:raise SelectionError('策略组没有可用成员')
            typ=node['type']
            if typ not in ('select','url-test','fallback','load-balance'):raise SelectionError('不支持的策略组')
            g=dict(name=name,type=typ,proxies=members,url=test,interval=interval,timeout=probe_ms,
                   lazy=True,**{'expected-status':'204','empty-fallback':'REJECT'})
            if typ=='url-test':g['tolerance']=tolerance
            if typ=='load-balance':g['strategy']=node.get('_strategy','consistent-hashing')
            groups.append(g);compiled[name]=True
            return name
        if mode=='fixed':
            pin=main.get(role+'_id','')
            chosen=byid.get(pin,[])
            # Only retained for programmatic legacy test fixtures. New resource pools use IDs.
            if not chosen and not pin and pool and all('_kind' not in p for p in pool):
                key=main.get('post_match','').strip().casefold() if role=='post' else ''
                chosen=[p for p in pool if p.get('_original',p['name']).casefold()==key] if key else pool
            if len(chosen)!=1:raise SelectionError({'pre':'前置','main':'主线路','post':'落地'}[role]+'所选方案不存在或不唯一，请重新选择')
            resource=chosen[0]
            root=emit(resource)
            if resource.get('_kind','node')=='node':auto(role_name,[root])
            elif custom:
                # Explicit opt-in: flatten only this selected resource's members.
                # Remove native groups so no hidden second scheduler can switch.
                del groups[group_start:]
                selector(leaves)
            else:
                # A single subscription/group retains its native strategy. The stage wrapper
                # has no alternate path or DIRECT member.
                groups.append(dict(name=role_name,type='select',proxies=[root],url=test,
                                   **{'empty-fallback':'REJECT'}))
        else:
            nodes=[p for p in pool if p.get('_kind','node')=='node']
            if len({p['name'] for p in nodes})!=len(nodes):raise SelectionError('存在重复节点资源')
            children=[emit(p) for p in nodes]
            if custom:selector(children)
            else:auto(role_name,children)
        last=role_name
        candidates=leaves
        candidate_labels={p['name']:p.get('_source','')+' / '+p.get('_original',p['name']) for p in pool}
    if strict and any(g['type']=='load-balance' or (g['type']!='select' and len(g['proxies'])>1) for g in groups):
        raise ConfigError('严格出口模式要求固定节点或 iProxy 自定义切换，不能使用核心自主切换的多节点组')
    if len(proxies)>1500:
        raise ConfigError('启用的节点总数超过 1500，请缩小筛选范围')
    def local(name, port, group):
        listeners.append({'name':name,'type':'socks','listen':'127.0.0.1',
                          'port':port, 'udp':False, 'proxy':group})
    local('health',17532,last)
    if transparent:
        listeners.append({'name':'gateway','type':'tproxy','listen':'0.0.0.0','port':17531,'udp':True})
    force = transparent and (main.get('device_default')=='proxy' or
                             any(c['action']=='proxy' for c in main.get('_clients',[])))
    if force:
        listeners.append({'name':'gateway-force','type':'tproxy','listen':'0.0.0.0',
                          'port':17535,'udp':True,'rule':'force'})
    if flag(main,'socks_lan'):
        u,p = main.get('socks_user',''),main.get('socks_pass','')
        port = number(main.get('socks_port',1080),1024,65535,'SOCKS5 端口')
        if port in range(17530,17536) or not 0 < len(u.encode()) < 256 or len(p)<8 or len(p.encode())>255:
            raise ConfigError('检查 SOCKS5 端口、账号及密码（至少 8 个字符，最多 255 字节）')
        listeners.append({'name':'lan-socks','type':'socks','listen':'0.0.0.0',
                          'port':port,'users':[{'username':u,'password':p}], 'udp':False})
    if flag(main,'block_stun', True):
        rules.append('DST-PORT,3478-3481/5349/19302-19309,REJECT')
    if flag(main,'block_dot',True):
        rules.append('DST-PORT,853,REJECT')
    if flag(main,'block_quic'):
        rules.append('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT')
    for net in ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/4'):
        rules.append(f'IP-CIDR,{net},REJECT,no-resolve')
    rules.append('IP-CIDR6,::/0,REJECT,no-resolve')
    dns = {'enable':True,'listen':('0.0.0.0' if transparent else '127.0.0.1')+':17530',
           'ipv6':False,'enhanced-mode':'redir-host','use-hosts':False,'use-system-hosts':False,
           'default-nameserver':boot_dns,'proxy-server-nameserver':node_dns,
           'nameserver':[server+'#'+last for server in dns_servers],'prefer-h3':False, **dns_cache}
    for d in domains(main.get('block_domains',[])):
        rules.append('DOMAIN-SUFFIX,'+d+',REJECT')
    only=flag(main,'domain_whitelist')
    direct=domains(main.get('bypass_domains',[]))
    protected=domains(main.get('proxy_domains',[]))
    if len(direct)+len(protected)>256:raise ConfigError('直连和强制代理域名合计最多 256 个')
    if only:
        allow=direct+protected
        if not allow:raise ConfigError('域名白名单已启用，请至少指定一个直连或代理域名')
        terms=','.join('(DOMAIN-SUFFIX,'+d+')' for d in allow)
        rules.append('NOT,((OR,('+terms+'))),REJECT')
    for d in protected:
        rules.extend(['DOMAIN-SUFFIX,'+d+','+last, 'DOMAIN-SUFFIX,'+d+',REJECT'])
    if flag(main,'stream'):
        allowed=match_names([candidate_labels.get(n,n) for n in candidates],main.get('stream_filter',''))
        media=[n for n in candidates if candidate_labels.get(n,n) in allowed]
        if any(g['name']==last and g['type']=='select' for g in groups):
            media=[last]  # Keep the configured landing strategy authoritative
        auto('MEDIA-AUTO',media)
        groups.append({'name':'MEDIA','type':'select','proxies':['MEDIA-AUTO']+media})
        if flag(main,'stream_check'):
            groups.append({'name':'MEDIA-TEST','type':'select','proxies':media})
            local('media-check',17533,'MEDIA-TEST')
        ds = domains(main.get('stream_domains') or STREAM_DOMAINS)
        for d in ds:
            rules.append('DOMAIN-SUFFIX,'+d+',MEDIA')
            rules.append('DOMAIN-SUFFIX,'+d+',REJECT')  # No UDP fall-through to a bypass rule
        dns['nameserver-policy'] = {'+.'+d:[server+'#MEDIA' for server in dns_servers] for d in ds
                                    if not any(d==a or d.endswith('.'+a) for a in protected)}
        for d in protected:
            dns['nameserver-policy']['+.'+d]=[server+'#'+last for server in dns_servers]
    sub={'force':rules+['MATCH,'+last,'MATCH,REJECT']} if force else {}
    for d in direct:
        rules.append('DOMAIN-SUFFIX,'+d+',DIRECT')
    providers=regional.definitions(main,last)
    if 'region-site' in providers:rules.append('RULE-SET,region-site,DIRECT')
    if 'region' in providers:rules.append('RULE-SET,region,DIRECT')
    rules.append('MATCH,'+last)
    rules.append('MATCH,REJECT')  # Core skips a proxy with no UDP and otherwise defaults to DIRECT
    return {'mode':'rule','log-level':main.get('log_level','warning') if main.get('log_level') in ('warning','info','error','debug') else 'warning','ipv6':False,'allow-lan':False,
            'unified-delay':flag(main,'unified_delay',True),'tcp-concurrent':flag(main,'tcp_concurrent',True),
            'external-controller':'127.0.0.1:17534','secret':secret,
            'find-process-mode':'off','profile':{'store-selected':False,'store-fake-ip':False},
            'sniffer':{'enable':flag(main,'sniff',True),'force-dns-mapping':True,'parse-pure-ip':True,
                       'override-destination':False,'sniff':{'HTTP':{'ports':[80,8080]},
                       'TLS':{'ports':[443,8443]},'QUIC':{'ports':[443,8443]}}},
            'listeners':listeners,'proxies':proxies,'proxy-groups':groups,'dns':dns,
            'sub-rules':sub,'rule-providers':providers,'rules':rules}
