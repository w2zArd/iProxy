#!/usr/bin/python3
"""iStoreOS / iProxy 2.2.6-r1 只读检查。用法见 python3 -IB router-check.py --help。"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True
STATUS = '/var/run/iproxy/status.json'
APP = '/usr/libexec/iproxy'
TARGETS = (('主站', 'chatgpt.com'), ('身份服务', 'auth.openai.com'),
           ('ChatGPT 通知', 'ws.chatgpt.com'), ('静态资源', 'cdn.oaistatic.com'),
           ('验证服务', 'challenges.cloudflare.com'))
ACTIONS = {'global': '按全局规则', 'proxy': '设备强制中转', 'block': '阻断', 'direct': '设备直连'}
REASONS = {'configuration': '配置变更', 'observed': '观察到变化，原因未知',
           'latency': '延迟', 'timed': '定时', 'fault': '故障',
           'capacity': '限额', 'capacity_restore': '限额恢复'}


def read(*args):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
                           timeout=3, check=True)
        return p.stdout.decode('utf-8').strip()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def status(key):
    # 通过系统 jsonfilter 只提取指定状态，避免加载控制密钥、确认令牌或订阅明细。
    return read('jsonfilter', '-i', STATUS, '-e', '@.' + key)


def option(key, default='0'):
    value = read('uci', '-q', 'get', 'iproxy.main.' + key)
    return default if value is None else value


def yes(value):
    return {'1': '是', 'true': '是', '0': '否', 'false': '否'}.get(value, '未知')


def age():
    try:
        delta = int(time.time() - os.stat(STATUS).st_mtime)
        return delta if delta >= 0 else None
    except OSError:
        return None


def runtime():
    delta = age()
    running = status('running')
    if delta is None or running is None:
        print('状态不可读。请确认 iProxy 正在运行且系统提供 jsonfilter。')
        return False
    print(f'状态快照距今 {delta} 秒' + ('，可能已过时' if delta > 30 else ''))
    for keys in (('运行', 'running', '总健康', 'healthy', '转发锁定', 'forwarding_locked'),
                 ('HTTPS 通过', 'checks.https.ok', 'DNS 通过', 'checks.dns.ok', '引导/节点检测通过', 'bootstrap.ok')):
        print('  '.join(keys[i] + ' ' + yes(status(keys[i+1])) for i in range(0, len(keys), 2)))
    if yes(status('strict_exit.enabled')) == '是':
        print('严格出口确认已启用，严格锁定', yes(status('strict_exit.blocked')))
    group = {'MAIN': '主线路', 'POST': '落地'}.get(status('dns_quality.binding.group'), '未报告')
    print('普通 DNS 绑定组', group, '  配置核验通过', yes(status('dns_quality.binding.ok')))
    print('以上是核心自检，不能证明客户端查询或工作空间接口正常。')
    interrupted = status('last_interruption') or ''
    valid_time = re.match(r'^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d', interrupted)
    if valid_time:
        kind = next((label for key,label in (('严格','严格出口'),('DNS','DNS 自检'),
                    ('HTTPS','HTTPS 自检'),('选路','选路')) if key in interrupted),'未分类')
        print('上次中断（路由器本地时间）',valid_time[0],kind)
    if status('dns_transport_note'):
        print('核心报告换线后无法确认旧 DoH 连接已关闭。')
    stamps = (status('switch_history[*].stamp') or '').split()
    if stamps and all(s.isdecimal() and len(s) <= 12 for s in stamps):
        secs = int(time.time())
        n = sum(0 <= secs - int(s) <= 600 for s in stamps)
        key = 'switch_history[%d].' % (len(stamps)-1)
        role = {'PRE':'前置', 'MAIN':'主线路', 'POST':'落地', 'MEDIA':'流媒体'}.get(status(key+'role'), '未知环节')
        reason = REASONS.get(status(key+'reason'), '原因未知')
        since = secs - int(stamps[-1])
        print('近十分钟记录到的线路变化', n, '次，最近一次', role, reason,
              (str(since)+' 秒前') if since >= 0 else '时间异常')
    else:
        print('无可用的线路变更记录。')
    return delta <= 30 and yes(running) == '是'


def neighbour(ip):
    lan = option('lan', 'br-lan')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', lan):
        return None
    rows = json.loads(read('ip','-j','-4','neigh','show','to',ip,'dev',lan) or '[]')
    macs = {r['lladdr'].lower() for r in rows if r.get('dst') == ip and r.get('lladdr')
            and not set(r.get('state') or []) & {'FAILED', 'INCOMPLETE'}}
    return next(iter(macs)) if len(macs) == 1 else None


def client(ip):
    if not ip:
        print('未指定设备。以下按全局设备策略举例。')
        return 'global'
    # inlet 与分流链按相同顺序匹配设备。跳过仅限 IPv6 的兜底阻断。
    result = read('nft','-j','list','chain','inet','iproxy','inlet')
    rules = json.loads(result or '{}').get('nftables', [])
    mac, uncertain = neighbour(ip), False
    for item in rules:
        expr = item.get('rule', {}).get('expr', [])
        target = next((x['goto']['target'] for x in expr if 'goto' in x), '')
        if target not in ('in_' + a for a in ACTIONS):
            continue
        matches = [x['match'] for x in expr if 'match' in x]
        how = '默认策略'
        for m in matches:
            left, right = m.get('left', {}), m.get('right')
            if m.get('op') != '==':
                return None
            if left.get('meta', {}).get('key') == 'nfproto':
                if right not in ('ipv4', 'ip', 2):
                    break
                continue
            payload = left.get('payload', {})
            if payload.get('field') != 'saddr' or not isinstance(right, str):
                return None
            if payload.get('protocol') == 'ether':
                if not mac:
                    uncertain = True
                    break
                if mac != right.lower():
                    break
                how = 'MAC 规则（根据已有邻居缓存估算）'
            elif payload.get('protocol') == 'ip':
                if ip != right:
                    break
                how = 'IPv4 规则'
            else:
                return None
        else:
            if uncertain:
                print('更靠前的 MAC 规则可能优先，邻居缓存不足以判断。')
                return None
            action = target[3:]
            print('设备匹配', ACTIONS[action], '来自', how)
            return action
    return None


def route(host, action, domains, white, stream, region):
    hit = lambda key: any(host == d or host.endswith('.'+d) for d in domains[key])
    if hit('block'):
        return '域名阻断'
    if white and not (hit('proxy') or hit('bypass')):
        return '白名单未包含，阻断'
    if hit('proxy'):
        return '域名强制中转'
    if stream and hit('stream'):
        return '流媒体组'
    if action == 'proxy':
        return '设备强制中转'
    if hit('bypass'):
        return '域名直连'
    return '可能区域直连，否则中转' if region else '默认中转'


def policy(ip):
    if read('uci', '-q', 'get', 'iproxy.main') != 'main':
        print('配置不可读，跳过策略推算。')
        return
    print('已保存的配置（可能尚未生效）')
    for row in ((('总开关','enabled','0'),('透明代理','transparent','1'),('严格确认','strict_exit','0')),
                (('域名嗅探','sniff','1'),('阻断 UDP 443','block_quic','0'),('断网保护','kill_switch','1'))):
        print('  '.join(label+' '+yes(option(key,d)) for label,key,d in row))
    stream, white = option('stream') == '1', option('domain_whitelist') == '1'
    region = option('region','none') != 'none'
    print('白名单', '开' if white else '关', '  流媒体', '开' if stream else '关',
          '  区域绕过', '开' if region else '关')
    if option('transparent','1') != '1':
        print('透明代理配置已关，跳过受管设备推算。')
        return
    for name, chain in (('透明代理','proxy_v4'), ('DNS','dns_v4')):
        print(name+'入口链', '可见' if read('nft','-j','list','chain','inet','iproxy',chain)
              else '未见或不可读')
    action = client(ip)
    if action is None:
        print('无法确定设备策略，跳过分流推算。')
        return
    if action in ('direct','block'):
        print('设备策略不走受管域名分流。')
        return
    domains = {k: [s.lower().strip('.') for s in option(k+'_domains','').split()]
               for k in ('block','proxy','bypass','stream')}
    print('按域名已识别、未锁定且配置已生效推算。仅供对照，不代表实际命中。')
    # 2.2.6-r1 内置流媒体后缀不含本脚本的样本，用户自定义列表另计。
    for label, host in TARGETS:
        print(label, route(host, action, domains, white, stream, region))


def dns():
    sys.path.insert(0, APP)
    import dnsdiag
    print('本机核心 A 记录样本，可能命中缓存。仅显示公网地址。')
    for label, host in TARGETS[:3]:
        r = dnsdiag.check('127.0.0.1:17530',host,3)
        if r.get('ok') is True:
            rows = [ipaddress.IPv4Address(s) for s in r.get('answers',[])]
            print(label, ' '.join(str(a) if a.is_global and not a.is_multicast else '非公网地址已隐藏' for a in rows))
        else:
            code = next((s for s in ('SERVFAIL','NXDOMAIN','REFUSED','超时','截断','无 A 记录')
                         if s in r.get('message','')), '未取得有效应答')
            print(label, code)


def summarize_logs(ip):
    # Never print raw log text. Accept only bounded fields from a fixed local file.
    if not ip:
        print('汇总日志需要指定设备内网 IPv4。')
        return
    try:
        with open('/var/run/iproxy/core.log','rb') as f:
            tail=f.read(256000).decode('utf-8','replace').splitlines()[-160:]
    except OSError:
        print('没有可读的核心日志。')
        return
    src = re.compile(r'(?<![\w.])'+re.escape(ip)+r'(?=:\d+\b|\s)')
    host = re.compile(r'(?<![\w.-])(?:[\w-]+\.)*(?:chatgpt\.com|openai\.com|oaistatic\.com|oaiusercontent\.com|oaistatsig\.com|challenges\.cloudflare\.com)(?=[:\s/]|$)', re.I)
    classes = [('DNS',r'dns resolve failed|dns lookup|no such host|dns query failed'),
               ('拒绝策略',r'\breject\b|blocked by rule'),('连接重置',r'connection reset|broken pipe'),
               ('超时',r'timeout|timed out|deadline exceeded'),('证书或 TLS',r'certificate|tls handshake|x509:'),
               ('连接拒绝',r'connection refused'),('无法到达',r'unreachable|no route to host')]
    seen={}
    for line in tail:
        if not src.search(line) or not host.search(line):
            continue
        label = next((label for label,pat in classes if re.search(pat,line,re.I)), '其他记录')
        seen[label]=seen.get(label,0)+1
    print('核心日志末段，限该设备及相关域名。可能含先前活动，未命中不代表成功。')
    print('  '.join(f'{k} {n} 行' for k,n in seen.items()) or '未匹配到记录。')


def main(args):
    query = '--dns' in args
    values = [v for v in args if v not in ('--dns', '--logs')]
    if len(values) > 1 or any(v.startswith('-') for v in values):
        print('python3 -IB router-check.py [设备内网IPv4] [--dns] [--logs]')
        print('--logs 仅对指定设备在本地汇总相关域名的核心日志类别，不输出原文。')
        print('默认不发包。--dns 向本地核心查询主站、身份及 ChatGPT 通知服务，可触发已配置的上游 DNS 请求。')
        return 0 if '--help' in args else 2
    ip = None
    if values:
        try:
            addr = ipaddress.IPv4Address(values[0])
            if not any(addr in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
                raise ValueError()
            ip = str(addr)
        except ValueError:
            print('设备地址需为 RFC1918 内网 IPv4。')
            return 2
    print('iProxy 2.2.6-r1 路由器只读检查')
    print('检查时间 UTC',time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime()))
    ready = runtime()
    policy(ip)
    if '--logs' in args:
        summarize_logs(ip)
    if query:
        if ready and yes(status('forwarding_locked'))=='否' and yes(status('healthy'))=='是' and yes(status('strict_exit.blocked'))!='是':
            dns()
        else:
            print('核心未就绪、状态不明或转发锁定，已跳过本机 DNS 查询。')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception:
        print('检查未完成。请核对版本、命令及读取权限。')
        raise SystemExit(1)
