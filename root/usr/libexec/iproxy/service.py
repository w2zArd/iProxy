"""iProxy service manager. Only the supervisor may start Mihomo or promote a candidate."""
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
from collections import deque
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import firewall
import capacity
import quota
import telemetry
import dnsquality
import regional
import switching
import observability
import exit_guard
import exit_race
import hotapply
from app_meta import runtime_name, VERSION as APP_VERSION
from policy import apply_clients, build, flag, ConfigError, SelectionError, DEFAULT_TEST, health_fallback

BASE=Path('/usr/share/iproxy')
CORE=Path('/usr/libexec/iproxy/mihomo')
BIN_HASH='e1140de751b2848973350edcf0ba32d37a1a8ea5833019d8eb6af67151ed4f7a'
VERSION='v1.19.34'
RUN=Path('/var/run/iproxy')
CACHE=Path('/etc/iproxy/cache')
STATUS=RUN/'status.json'
STOP=threading.Event()
LOCK=RUN/'supervisor.lock'
PID=RUN/'core.pid'

def private(d):
    d.mkdir(0o700,parents=True,exist_ok=True)
    if d.is_symlink() or d.stat().st_uid!=os.getuid():raise OSError('Bad working directory')
    d.chmod(0o700)

def atomic(path,data):
    temp=path.with_name('.tmp-'+secrets.token_hex(8))
    try:
        with temp.open('x',encoding='utf-8') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(data)
        os.replace(temp,path)
    finally:temp.unlink(missing_ok=True)

def safe_log(text):
    text=re.sub(r'(?i)\b(?:https?|socks5|vless|vmess|trojan|ss)://[^\s\"\']+', '[URL 已隐藏]',text)
    text=re.sub(r'(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b','[UUID 已隐藏]',text)
    text=re.sub(r'(?i)(password|token|secret|uuid|authorization|private-key)\s*[:=]\s*[^\s,}]+',r'\1=[已隐藏]',text)
    return text

def capture_log(stream):
    lines=deque(maxlen=160)
    try:
        for raw in iter(lambda:stream.readline(4096),b''):
            lines.append(safe_log(raw.decode(errors='replace')))
            atomic(RUN/'core.log',''.join(lines)[-64000:])
    except OSError:pass
    finally:stream.close()

def read(path,default=''):
    try:return path.read_text().strip()
    except OSError:return default

def save_state(state):
    atomic(STATUS,json.dumps(state,ensure_ascii=False))

def settings(validate_clients=True):
    # UCI's JSON export preserves list values and escaping in subscription URLs.
    result=subprocess.check_output(['ubus','call','uci','get','{"config":"iproxy"}'],timeout=8)
    cfg=json.loads(result)['values']
    if cfg['main']['.type']!='main':raise ConfigError('没有 main 配置')
    if validate_clients:apply_clients(cfg)
    return cfg

def verify():
    try:
        with CORE.open('rb') as f:
            h=hashlib.sha256()
            for buf in iter(lambda:f.read(524288),b''):h.update(buf)
        return h.hexdigest()==BIN_HASH
    except OSError:return False

def cleanup_orphan():
    raw=read(PID)
    if raw.isdecimal() and int(raw)>1:
        try:
            proc=Path('/proc')/raw
            if os.path.samefile(proc/'exe',CORE) and str(RUN).encode() in (proc/'cmdline').read_bytes().split(b'\0'):
                os.kill(int(raw),signal.SIGKILL)
        except (FileNotFoundError,ProcessLookupError):pass
    PID.unlink(missing_ok=True)

def main_config():
    # Available before netifd, even when rpcd has not yet registered its UCI object.
    def value(key,d):
        p=subprocess.run(['uci','-q','get','iproxy.main.'+key],capture_output=True,text=True)
        return p.stdout.strip() if not p.returncode else d
    try:
        return settings()['main']
    except Exception:pass
    return {k:value(k,v) for k,v in dict(lan='br-lan',transparent='1',kill_switch='1',
                                         socks_lan='0',socks_port='1080',strict_exit='0',
                                         lan_access='1',lan_auto='1',lan_lock_access='1').items()}

def validate(cfg,refresh,token):
    import subscriptions
    main=cfg['main']
    if not flag(main,'enabled'):raise ConfigError('配置已停用')
    if main.get('schema')!='4':raise ConfigError('配置版本不匹配，请检查 iProxy 配置格式及 schema 版本')
    if flag(main,'transparent',True):
        for k in ('flow_offloading','flow_offloading_hw'):
            v=subprocess.run(['uci','-q','get','firewall.@defaults[0].'+k],capture_output=True,text=True)
            if v.stdout.strip() in ('1','on','true'):
                raise ConfigError('检测到流量分载。请先关闭软件及硬件流量分载，重启防火墙后重新启动代理')
    pools,report,staged,used=subscriptions.collect(cfg,CACHE,refresh)
    labels={p['name']:dict(subscriptions.public(p),role=role) for role,pool in pools.items() for p in pool}
    try:
        config=build(main,pools,token)
        live={p['name'] for p in config['proxies']+config['proxy-groups']}
        labels={k:v for k,v in labels.items() if k in live}
        manager=capacity.Manager(cfg,labels,config)
    except ConfigError as error:
        error.sources=report
        if isinstance(error,SelectionError):
            error.catalog_updates=(report,staged,used)
        raise
    if config['rule-providers']:
        regional.prepare(config,RUN)
    temp=RUN/('check-'+secrets.token_hex(8)+'.yaml')
    try:
        atomic(temp,json.dumps(config,ensure_ascii=False,allow_nan=False))
        check=subprocess.run([CORE,'-d',RUN,'-f',temp,'-t'],capture_output=True,timeout=30)
        if check.returncode:
            atomic(RUN/'core.log',safe_log((check.stdout+check.stderr).decode(errors='replace')[-16000:]))
            raise ConfigError('内核拒绝候选配置。请查看核心日志')
    finally:temp.unlink(missing_ok=True)
    return config,report,staged,used,labels,manager

def candidate(cfg,refresh,token):
    # Hold this fd from the first cache read until the supervisor accepts or
    # discards the candidate. Only a worker thread may wait on this lock.
    handle=(RUN/'cache.lock').open('a')
    try:
        fcntl.flock(handle,fcntl.LOCK_EX)
        try:return handle,validate(cfg,refresh,token)
        except SelectionError as missing:return handle,missing
    except Exception:
        handle.close()
        raise

def commit(report,staged,used,prune=True):
    for f,text in staged.items():
        if read(f)!=text:atomic(f,text)
    if staged:atomic(CACHE/'last',time.strftime('%Y-%m-%d %H:%M:%S'))
    if prune:
        for f in CACHE.glob('*.json'):
            if f not in used:f.unlink(missing_ok=True)
    snapshot=json.dumps(report,ensure_ascii=False)
    if read(CACHE/'summary')!=snapshot:atomic(CACHE/'summary',snapshot)

def busy(path=None):
    with (path or LOCK).open('a') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return True
    return False

def sync_state():
    info=json.loads(read(RUN/'sync.json','{}'))
    active=busy(RUN/'sync.lock')
    return dict(busy=active,stamp=info.get('stamp',0),
                message='正在同步订阅' if active else info.get('message',''))

def start_sync():
    # Pass already-locked file descriptors to the detached child. Concurrent
    # RPC calls see the busy flag immediately and cannot start a second job.
    with (RUN/'sync.lock').open('a') as marker,(RUN/'cache.lock').open('a') as cache:
        try:
            for fd in (marker,cache):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(ok=False,message='正在同步或校验订阅，请稍后重试')
        subprocess.Popen([sys.executable,'-B',__file__,'prefetch'],start_new_session=True,
                         pass_fds=(marker.fileno(),cache.fileno()),stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return dict(ok=True,message='已提交订阅同步，当前线路保持不变')

def sync_worker():
    # Only start_sync invokes this process, with inherited locks. Never write
    # the live config, signal a reload, start Mihomo or modify the firewall.
    import subscriptions
    message='订阅同步失败，请检查配置和网络'
    try:
        private(CACHE)
        cfg=settings(False)
        _,report,staged,used=subscriptions.collect(cfg,CACHE,True,prefetch=True)
        if settings(False)!=cfg:
            message='同步时配置已改变，请重新同步'
        else:
            commit(report,staged,used,prune=False)
            count=sum(row['state']=='已下载' for row in report)
            message=(f'已同步 {count}/{len(report)} 个订阅' if report else '没有启用的订阅')
            if count<len(report):message+='，部分订阅失败，已有缓存保留'
    except Exception:pass
    atomic(RUN/'sync.json',json.dumps(dict(stamp=int(time.time()),message=message),ensure_ascii=False))

def catalog(params):
    import subscriptions
    pools,_,_,_=subscriptions.collect(settings(False),CACHE,catalog=True)
    state=json.loads(read(STATUS,'{}')) if busy() else {}
    metrics=json.loads(read(RUN/'measurements.json','{}')) if state.get('running') else {}
    page=subscriptions.page(pools,metrics,state.get('groups',[]),params)
    cache=json.loads(read(RUN/'standalone-results.json','{}'))
    # Before 2.2.5 this file contained the offline ID-to-sample map only.
    independent=cache.get('independent',cache)
    manual=cache.get('paths',{}) if state.get('running') and cache.get('diagnostic_run')==state.get('diagnostic_run') else {}
    errors=state.get('probe',{}).get('errors',{})
    for node in page['nodes']:
        if node['id'] in independent:node['independent']=independent[node['id']]
        for role in ('pre','main','post'):
            name=runtime_name(role,node['id'])
            path=node['paths'].get(role,{})
            sample=manual.get(name)
            # If the core did not provide timestamps, prefer its non-empty
            # history again after the next few scheduled path snapshots.
            passive=path.get('stamp',time.time()-30 if path.get('history') else 0)
            if sample and sample['stamp']>=passive:
                history=path.get('history',[])
                if not history or history[-1]!=sample['delay']:history=history+[sample['delay']]
                node['paths'][role]=dict(sample,history=history[-10:])
            elif errors.get(name):
                node['paths'].setdefault(role,{}).update(error=errors[name])
        default=node['paths'].get('main') or next(iter(node['paths'].values()),{})
        for k in ('delay','alive','history'):
            if k in default:node[k]=default[k]
    return page

def prereq(cfg):
    # Listener start errors need not make Mihomo exit. Check all expected ports.
    result={}
    for kind in ('tcp','udp'):
        ports=set()
        for suffix in ('','6'):
            for row in read(Path('/proc/net/'+kind+suffix)).splitlines()[1:]:
                cols=row.split()
                if len(cols)>3 and (kind=='udp' or cols[3]=='0A'):
                    ports.add(int(cols[1].split(':')[-1],16))
        result[kind]=ports
    tcp={17530,17534}
    udp={17530}
    for l in cfg['listeners']:
        tcp.add(l['port'])
        if l.get('udp'):udp.add(l['port'])
    return (tcp,udp,result)

def occupied(cfg):
    tcp,udp,ports=prereq(cfg)
    return (tcp & ports['tcp']) | (udp & ports['udp'])

def listening(cfg):
    tcp,udp,ports=prereq(cfg)
    return tcp<=ports['tcp'] and udp<=ports['udp']

class HealthWindow:
    """Short history of successful, end-to-end health probes. Kept in RAM."""
    def __init__(self):
        self.samples=deque(maxlen=20)
        self.phases={k:deque(maxlen=20) for k in ('connect_ms','tls_ms','wait_ms')}
        self.fallback=None

    def clear(self):
        self.samples.clear()
        for series in self.phases.values():series.clear()
        self.fallback=None

    def record(self,metrics,fallback):
        # Do not mix sites. Rounding of individual phases is independent.
        if self.fallback!=fallback:
            self.clear()
            self.fallback=fallback
        t=metrics['ttfb_ms']
        self.samples.append(t)
        times=sorted(self.samples)
        n=len(times)
        median=round((times[(n-1)//2]+times[n//2])/2,1)
        p95=times[(95*n-1)//100]
        recent=list(self.samples)[-11:]
        jitter=sum(abs(x-y) for x,y in zip(recent,recent[1:]))
        metrics['jitter_ms']=round(jitter/(len(recent)-1),1) if n>1 else None
        metrics['window']=dict(count=n,p50_ms=median,p95_ms=p95,
            spread_ms=round(p95-median,1),fallback=fallback,wait_ms=metrics.get('wait_ms'))
        phase_window={}
        for key,series in self.phases.items():
            v=metrics.get(key)
            if isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v) and v>=0:
                series.append(v)
            if series:
                ordered=sorted(series);n=len(ordered)
                phase_window[key]=dict(count=n,p50_ms=round((ordered[(n-1)//2]+ordered[n//2])/2,1),p95_ms=ordered[(95*n-1)//100])
        metrics['phase_window']=phase_window


def verified_health(address,dns_host,timeout,fallback,confirm):
    """At most one additional short round. A failed round is never a pass."""
    import monitor
    try:return monitor.probe(address,dns_host,timeout,fallback)
    except monitor.ProbeFailure as first:
        if not confirm() or '证书' in str(first) or STOP.wait(.35) or not confirm():raise
        try:
            outcome=monitor.probe(address,dns_host,min(3,timeout),fallback)
        except monitor.ProbeFailure as second:
            second.checks['rechecked']=True
            raise
        outcome['checks']['rechecked']=True
        return outcome


class Supervisor:
    def __init__(self):
        self.child=None
        self.config=None
        self.loaded_config=None
        self.active_settings=None
        self.pending_settings=None
        self.hot_candidate=False
        self.reload_pending=False
        self.state=dict(running=False,healthy=False,guard=firewall.active(),core=VERSION)
        self.last=None
        self.window=HealthWindow()
        self.dns_quality=dnsquality.Window()
        self.dns_sample_epoch=self.dns_quality.epoch
        self.jobs={}
        self.worker_ids={}
        self.probe_pause=threading.Event()
        self.probe_busy=threading.Event()
        self.messages=queue.Queue()
        self.serial=0
        self.token=secrets.token_hex(32)
        self.next_update=self.next_health=self.next_paths=self.next_sample=self.next_media=self.next_boot=0
        self.problem=''
        self.media=''
        self.delay={}
        self.labels={}
        self.capacity=None
        self.switcher=None
        self.switch_owner=None
        self.next_region=0
        self.measured={}
        self.paths_at=0
        self.main=main_config()
        self.mode='lock'
        self.fail=0
        self.started=0
        self.core_started_wall=0
        self.connected_wall=0
        self.observer=telemetry.Observer()
        self.exit_detector=exit_race.Detector()
        self.exit_auto_key=None
        self.exit_auto_generation=0
        self.exit_wait_paths=False
        self.exit_retry_at=0
        self.exit_failures=0
        self.exit_request=None
        self.exit_id=None
        self.info_address=None
        self.info_epoch=0
        self.info_job_target=None
        self.next_hint=0
        self.info_cache=None
        self.info_limited_until=0
        self.info_geo={}
        self.manual_lookup=False
        self.path_epoch=self.path_job_epoch=0
        self.need_close=False
        self.next_close=0
        self.latency_epoch=0
        self.latency_job_epoch=0
        try:prior=json.loads(read(RUN/'switch-history.json','{}'))
        except (ValueError,OSError):prior={}
        self.history=observability.History(prior)
        self.strict=None
        self.state['switch_history']=self.history.rows

    def strict_period(self):
        return observability.retry_seconds({'exit_retry':'1','exit_retry_seconds':self.main.get('exit_retry_seconds',60)})

    def strict_interval(self):
        value=str(self.main.get('strict_interval','0'))
        return int(value) if value in ('60','120','300','600','900') else self.strict_period()

    def report_retry(self,label,ok):
        self.state['last_check_retry']=time.strftime('%H:%M:%S')+' · '+label+('复检通过' if ok else '复检仍失败')

    def interruption(self,reason):
        # Keep only local diagnostic labels. Never persist IPs, URLs or keys here.
        label=safe_log(str(reason))[:200]
        self.state['last_interruption']=time.strftime('%Y-%m-%d %H:%M:%S')+' · '+label
        events=self.state.setdefault('interruptions',[])
        checks=self.state.get('checks') or {}
        events.append(dict(stamp=int(time.time()),reason=label,mode=self.main.get('kill_mode','global'),
            https=checks.get('https',{}).get('ok'),dns=checks.get('dns',{}).get('ok'),
            route_generation=self.state.get('diagnostic_run'),core_started_at=self.core_started_wall))
        del events[:-50]

    def strict_gate(self):
        if not flag(self.main,'strict_exit'):
            self.strict=None
            self.state.pop('strict_exit',None)
            return None
        if self.strict is None:
            try:
                approved=json.loads(read(CACHE.parent/'approved-exit.json','{}')).get('ip')
            except (ValueError,AttributeError,OSError):approved=None
            self.strict=exit_guard.Guard(approved)
        return self.strict

    def strict_route(self):
        # A route can be measured while LAN forwarding and health are still down.
        # Only strict_status() can combine this with health to authorize forwarding.
        if not self.state.get('running') or self.exit_wait_paths or not self.config:return None
        defs={g['name']:g for g in self.config.get('proxy-groups',[])}
        leaves={p['name'] for p in self.config.get('proxies',[])}
        if not flag(self.main,'transparent',True) or not flag(self.main,'kill_switch',True) or flag(self.main,'stream'):return None
        if any(g['type']=='load-balance' or (g['type']!='select' and len(g['proxies'])>1) for g in defs.values()):return None
        stages={'PRE','MAIN','POST'} & defs.keys()
        observed={g['name']:g.get('now') for g in self.state.get('groups',[]) if g.get('name') in ('PRE','MAIN','POST')}
        if 'MAIN' not in stages or observed.keys()!=stages:return None
        for role,name in observed.items():
            if name not in leaves:return None
            # A valid leaf from another stage is not evidence for this one.
            stack=[role];visited=set()
            while stack:
                member=stack.pop()
                if member==name:break
                if member in defs and member not in visited:
                    visited.add(member)
                    stack.extend(defs[member]['proxies'])
            else:return None
        return auto_exit_route(self.state)

    def strict_lock(self):
        # Do not open the LAN or make a direct exception for a measurement.
        # tick() audits the real rules on every sample, including when blocked.
        # Repeated UI/status computations should not spawn more nft processes.
        if self.mode!='lock':
            was_live=self.mode=='live'
            firewall.apply(self.main,'lock')
            self.mode='lock'
            if was_live and self.child is not None:self.need_close=True
        if self.need_close and time.monotonic()>=self.next_close and 'close' not in self.jobs:
            import monitor
            self.job('close',monitor.api,self.token,'/connections','DELETE')

    def strict_status(self):
        gate=self.strict_gate()
        if gate is None:return True
        route=self.strict_route()
        state=gate.status(route,self.strict_interval()+12)
        if not self.state.get('running'):
            state['reason']=self.problem or self.state.get('message') or '等待代理核心启动'
        elif not route:
            state['reason']='等待核心返回当前线路，随后自动检测出口'
        elif self.need_close:
            state['reason']='正在清理旧线路连接，保持锁定'
        elif not self.state.get('healthy'):
            checks=self.state.get('checks') or {}
            failures=[checks[k].get('message') or k.upper()+' 检测失败' for k in ('https','dns') if checks.get(k,{}).get('ok') is False]
            reason='、'.join(failures) or '等待 HTTPS 和 DNS 检测'
            state['reason']=(state['reason']+'。' if state['challenge'] else '')+reason
        elif not gate.current and self.state.get('exit_ip',{}).get('pending'):
            state['reason']='路由器正在通过当前代理检测出口，受管设备保持锁定'
        state['blocked']=bool(state['blocked'] or not self.state.get('healthy') or self.need_close)
        self.state['strict_exit']=state
        if state['blocked']:
            if self.mode=='live':self.interruption(state['reason'])
            self.strict_lock()
        return not state['blocked']

    def strict_confirm(self,token):
        gate=self.strict_gate()
        if gate is None or 'exitip_auto' in self.jobs or 'config' in self.jobs or self.exit_wait_paths:return False
        def persist(ip):
            atomic(CACHE.parent/'approved-exit.json',json.dumps({'ip':ip}))
        accepted=gate.approve(token,self.strict_route(),self.strict_interval()+12,persist)
        self.strict_status()
        return accepted

    def clear_latency(self,keep_connection=False):
        self.latency_epoch+=1
        self.window.clear()
        self.state.pop('request_latency',None)
        self.state['metrics']={}
        self.state['checks']={}
        if not keep_connection:self.connected_wall=0
        self.next_health=0

    def route_changed(self):
        # A selector update is not itself a lost transport. Strict routes,
        # however, have to prove the new exit before traffic can resume.
        strict=self.strict_gate() is not None
        self.clear_auto_exit()
        if strict:
            if self.mode=='live':self.interruption('严格模式换线，等待核对新出口')
            self.state['healthy']=False
            self.strict_lock()
        self.clear_latency(keep_connection=not strict and self.mode=='live')
        self.state['diagnostic_run']=secrets.token_hex(8)
        self.next_sample=0

    def observe_switches(self,groups):
        previous=tuple((g.get('name'),g.get('now')) for g in self.state.get('groups',[]) if g.get('name') in ('PRE','MAIN','POST'))
        current=tuple((g.get('name'),g.get('now')) for g in groups if g.get('name') in ('PRE','MAIN','POST'))
        if previous and previous!=current:
            self.route_changed()
        if self.history.observe(groups):
            self.state['switch_history']=self.history.rows
            try:atomic(RUN/'switch-history.json',json.dumps(self.history.snapshot(),ensure_ascii=False))
            except OSError:pass

    def announce(self,detail=''):
        if detail:self.state['message']=detail
        self.state['running']=self.child is not None and self.child.poll() is None
        self.strict_status()
        self.state['guard']=firewall.active()
        self.state['forwarding_locked']=self.mode=='lock'
        self.state['kill_mode']=self.main.get('kill_mode','global')
        if self.exit_detector is not None:self.state['exit_detection']=self.exit_detector.status()
        self.state['updated']=read(CACHE/'last')
        now=time.time()
        if self.state['running'] and self.state.get('healthy') and not self.state.get('strict_exit',{}).get('blocked'):
            if not self.connected_wall:self.connected_wall=now
            events=self.state.get('interruptions') or []
            if events and 'recovered_at' not in events[-1]:events[-1]['recovered_at']=int(now)
        else:self.connected_wall=0
        self.state['core_started_at']=self.core_started_wall if self.state['running'] else 0
        self.state['connected_at']=self.connected_wall
        self.state['server_time']=now
        save_state(self.state)

    def job(self,name,fn,*args):
        if name in self.jobs:return
        serial=self.serial
        self.jobs[name]=time.monotonic()
        # A timed-out worker must never satisfy a newer check with the same name.
        ticket=self.worker_ids[name]=object()
        def call():
            try:result=fn(*args);err=None
            except Exception as exc:result=None;err=exc
            self.messages.put((serial,name,result,err,ticket))
        threading.Thread(target=call,daemon=True).start()

    def terminate(self):
        self.clear_auto_exit()
        self.exit_wait_paths=False
        self.serial+=1
        self.jobs.clear()
        self.worker_ids.clear()
        self.probe_pause.clear()
        self.need_close=False
        self.next_close=0
        self.exit_request=None
        self.loaded_config=None
        self.active_settings=None
        self.hot_candidate=False
        self.reload_pending=False
        if self.child is not None:
            if self.child.poll() is None:
                self.child.terminate()
                try:self.child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.child.kill();self.child.wait()
            self.child=None
        PID.unlink(missing_ok=True)
        (RUN/'measurements.json').unlink(missing_ok=True)
        self.state.update(healthy=False,running=False,traffic={},groups=[],nodes=[],metrics={},total_nodes=0,alive_nodes=0,
                          checks={},capacity={},probe={},bootstrap={},switching=[],regional={},dns_quality={})
        self.capacity=None
        self.switcher=None
        self.switch_owner=None
        self.next_region=0
        self.measured={}
        self.paths_at=0
        self.delay={}
        self.last=None
        self.clear_latency()
        self.state.pop('dns_transport_note',None)
        self.state.pop('switch_error',None)
        self.history.pending.clear()
        self.dns_quality.clear()
        self.dns_quality.route_key=None
        self.media=''
        self.fail=0
        self.next_health=self.next_paths=self.next_sample=self.next_media=self.next_boot=0

    def lock(self):
        firewall.apply(self.main,'lock')
        self.mode='lock'
        self.state['healthy']=False
        self.clear_auto_exit()

    def reload(self,force=False,cfg=None):
        # UCI's config.change and the explicit LuCI notification may both
        # arrive for the same edit. Idempotence matters even during validation.
        if not force and 'config' in self.jobs:
            if cfg is None:cfg=settings()
            if self.pending_settings==cfg:
                self.reload_pending=False
                return
        if not force and self.child is not None and self.child.poll() is None and self.config:
            if cfg is None:cfg=settings()
            if hotapply.eligible(self.active_settings,cfg):
                if 'config' in self.jobs:
                    self.reload_pending=True
                    return
                if self.active_settings==cfg:return
                if self.checks_only(cfg):
                    self.configure_checks(cfg)
                    return
                if not verify():raise ConfigError('Mihomo 文件校验失败，请重新安装原始 IPK')
                self.announce('正在校验新线路，原线路保持运行')
                self.load(False,cfg,hot=True)
                return
        self.lock()
        self.terminate()
        self.config=None
        self.problem=''
        self.state['sources']=[]
        old=self.main
        self.main=cfg['main'] if cfg is not None else main_config()
        self.history.configured=any(old.get(k)!=self.main.get(k) for k in hotapply.FIELDS)
        self.lock()
        self.announce('正在校验节点与订阅')
        if not verify():raise ConfigError('Mihomo 文件校验失败，请重新安装原始 IPK')
        self.load(False,cfg)

    def checks_only(self,cfg):
        old=self.active_settings['main']
        new=cfg['main']
        changed={k for k in set(old)|set(new) if old.get(k)!=new.get(k)}
        return bool(changed) and changed<=hotapply.CHECK_FIELDS

    def configure_checks(self,cfg):
        # Called only after complete settings comparison in hotapply.eligible().
        # These options never change the graph or switch timers.
        old=self.main
        prior_interval=self.strict_interval()
        self.main=cfg['main']
        self.active_settings=cfg
        if any(old.get(k)!=self.main.get(k) for k in exit_race.FIELDS):
            self.clear_auto_exit()
        x=self.state.get('exit_ip') or {}
        if flag(self.main,'ipinfo_enabled',True)!=flag(old,'ipinfo_enabled',True):
            self.info_epoch+=1
            self.info_cache=None
            self.state.pop('ipinfo',None)
            if not flag(self.main,'ipinfo_enabled',True):self.state['ipinfo']={'disabled':True}
        if (self.strict and self.strict.current and
                not self.strict.fresh(self.strict_route(),min(prior_interval,self.strict_interval())+12)):
            # Never revive an expired observation, including during a renewal.
            self.strict.invalidate()
        if not x.get('pending'):
            if x.get('ok') and self.strict_gate() is not None:
                if not self.strict.current:self.exit_retry_at=time.monotonic()
                else:self.exit_retry_at=min(self.exit_retry_at or time.monotonic(),self.strict.observed_at+self.strict_interval())
                x['next_check_at']=int(time.time()+max(0,self.exit_retry_at-time.monotonic()))
            elif x and not x.get('ok'):
                delay=self.strict_period() if self.strict_gate() else (
                    observability.retry_seconds(self.main) if flag(self.main,'auto_exitip',True) else 0)
                if x.get('retry_seconds')!=delay:
                    self.exit_retry_at=time.monotonic()+delay if delay else 0
                    x.update(retry_seconds=delay,retry_at=int(time.time())+delay if delay else None)
        self.next_sample=0
        self.state['apply_mode']='unchanged'
        self.announce('检测设置已更新，现有选路保持不变')

    def load(self,refresh,cfg=None,hot=False):
        if cfg is None:cfg=settings()
        if not hot and self.child is not None and self.active_settings!=cfg:
            self.reload(cfg=cfg)
            return
        if not hot:self.main=cfg['main']
        self.pending_settings=cfg
        self.hot_candidate=hot
        self.next_update=time.monotonic()+90
        self.job('config',candidate,cfg,refresh,self.token)

    def apply_hot(self,config,manager):
        import monitor
        if self.child is None or self.child.poll() is not None or any(x in self.jobs for x in ('media','close')):
            raise hotapply.HotApplyError('现有核心尚未就绪')
        # Only the supervisor performs selector changes. Drop all asynchronous
        # observations before using the old process for the new path.
        self.serial+=1
        self.jobs.clear()
        self.worker_ids.clear()
        self.probe_pause.clear()
        self.history.pending.clear()
        self.history.configured=True
        strict=self.strict_gate() is not None
        continuous=bool(not strict and self.mode=='live' and self.state.get('healthy'))
        self.clear_auto_exit()
        self.clear_latency(keep_connection=continuous)
        self.exit_wait_paths=True
        self.state.update(healthy=continuous,groups=[],nodes=[],probe={},switching=[],capacity={},
                          diagnostic_run=secrets.token_hex(8),total_nodes=0,alive_nodes=0)
        self.state.pop('switch_error',None)
        self.state.pop('dns_transport_note',None)
        self.measured={}
        self.paths_at=0
        self.delay={}
        self.fail=0
        self.media=''
        self.next_sample=self.next_health=self.next_paths=self.next_media=self.next_boot=0
        (RUN/'measurements.json').unlink(missing_ok=True)
        protected=flag(self.main,'transparent',True) and flag(self.main,'kill_switch',True)
        if strict:
            if self.mode=='live':self.interruption('严格模式切换节点，等待核对新出口')
            self.lock()
            # Do not let a delayed asynchronous close kill new probes or leave
            # a stream on the old address after the user confirms the new one.
            try:monitor.api(self.token,'/connections','DELETE',timeout=3)
            except Exception:raise hotapply.HotApplyError('旧连接清理未确认') from None
            self.need_close=False
        self.announce('正在应用新线路，等待核对实际选路')
        method=hotapply.apply(self.token,self.config,config,loaded=self.loaded_config,
                              before_reload=self.lock if protected and not strict else None)
        if self.child.poll() is not None or not listening(config):
            raise hotapply.HotApplyError('热切换后未确认全部监听端口')
        atomic(RUN/'config.yaml',json.dumps(config,ensure_ascii=False))
        if method=='reload':
            self.loaded_config=config
            self.state['healthy']=False
        self.config=config
        self.capacity=manager
        self.switcher=switching.Manager(self.main,config,self.labels)
        self.state['apply_mode']=method
        self.start_diagnostics()
        self.announce('已保留核心进程，正在复检新线路、出口和 DNS')

    def accepted(self,result):
        config,report,staged,used,self.labels,manager=result
        hot=self.hot_candidate
        self.hot_candidate=False
        cfg=self.pending_settings
        self.main=cfg['main']
        commit(report,staged,used)
        self.state.update(sources=report,report_at=time.time())
        self.problem='部分订阅下载失败，请检查订阅状态' if any('失败' in s['state'] for s in report) else ''
        period=int(self.main.get('update_hours',12))*3600
        if flag(self.main,'auto_update',True):
            age=max([max(0,time.time()-f.stat().st_mtime) for f in used if f.exists()] or [0])
            self.next_update=time.monotonic()+(300 if self.problem else max(10,period-age))
            # Unchanged cached bytes still count as a successful refresh.
            if staged and not self.problem:self.next_update=time.monotonic()+period
        else:self.next_update=float('inf')
        if config!=self.config or not self.child:
            if hot:
                try:self.apply_hot(config,manager)
                except hotapply.HotApplyError:
                    self.problem='热切换未通过核验，已转为受保护重启。'+self.problem
                else:
                    self.active_settings=cfg
                    return
            self.lock()
            self.terminate()
            # Old controller workers must never be able to mutate a successor.
            self.token=secrets.token_hex(32)
            config['secret']=self.token
            self.config=config
            self.capacity=manager
            self.switcher=switching.Manager(self.main,config,self.labels)
            self.state['apply_mode']='fallback' if hot else 'restart'
            self.launch()
        else:
            if hot:
                # Scheduler-only changes need neither a graph change nor a restart.
                self.switcher=switching.Manager(self.main,config,self.labels)
                self.state['switching']=self.switcher.status()
                self.state['apply_mode']='unchanged'
            self.announce(('选路参数已更新，现有连接保留。' if hot else '订阅核验完成，现有连接保留。')+self.problem)
        self.active_settings=cfg

    def launch(self):
        if occupied(self.config):raise ConfigError('入口或内部端口被占用，请检查 17530–17535 和 SOCKS5 端口')
        f=RUN/'config.yaml'
        atomic(f,json.dumps(self.config,ensure_ascii=False))
        self.child=subprocess.Popen([CORE,'-d',RUN,'-f',f],stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        atomic(RUN/'core.log','')
        threading.Thread(target=capture_log,args=(self.child.stdout,),daemon=True).start()
        atomic(PID,str(self.child.pid))
        self.started=time.monotonic()
        self.core_started_wall=time.time()
        self.connected_wall=0
        self.state['diagnostic_run']=secrets.token_hex(8)
        self.loaded_config=self.config
        self.start_diagnostics()
        self.announce('正在确认真实出口及 DNS 连通性')

    def start_diagnostics(self):
        self.dns_quality.start(self.main,self.config)
        self.dns_quality.settings['repeat_allowed']=bool(self.capacity is not None and not any(v['sessions'] for v in self.capacity.limits.values()))
        self.state['dns_quality']=self.dns_quality.status()
        dns=self.config.get('dns',{})
        self.state['bootstrap']={'configured':[x.split('?')[0] for x in dns.get('default-nameserver',[])],
                                 'node':[x.split('?')[0] for x in dns.get('proxy-server-nameserver',[])],
                                 'message':'等待节点域名检查'}

    def result(self,name,value,error):
        import monitor
        now=time.monotonic()
        if name=='config':
            if self.reload_pending:
                self.reload_pending=False
                if value:value[0].close()
                self.reload()
                return
            if error:
                self.hot_candidate=False
                if isinstance(error,SelectionError):
                    self.lock()
                    self.terminate()
                    self.config=None
                if hasattr(error,'sources'):self.state.update(sources=error.sources,report_at=time.time())
                self.problem=str(error) if isinstance(error,ConfigError) else '读取订阅或校验配置失败'
                self.next_update=now+120
                self.announce(self.problem+('，保留上次配置' if self.child else ''))
                return
            with value[0]:
                if isinstance(value[1],SelectionError):
                    # Keep the old core stopped. Preserve the newly downloaded
                    # roster so neither a restart nor the picker revives a lost pin.
                    self.result('config',None,value[1])
                    commit(*value[1].catalog_updates,prune=False)
                else:self.accepted(value[1])
        elif name=='close':
            if self.need_close:
                self.need_close=error is not None
                self.next_close=now+2 if error else 0
                self.next_sample=0
        elif name=='hints':
            if not error and value:self.state['_hints']=value
        elif name=='bootstrap':
            self.next_boot=now+60
            self.state.setdefault('bootstrap',{}).update(value or dict(ok=False,message='引导 DNS 检测未完成'))
        elif name=='health':
            if self.single_session():self.next_sample=0
            if self.latency_job_epoch!=self.latency_epoch:
                self.next_health=0
                return
            checks=getattr(error,'checks',{}) if error else (value or {}).get('checks',{})
            if checks.get('rechecked'):self.report_retry('HTTPS / DNS ',not error)
            if self.dns_quality.record(checks,self.dns_sample_epoch):
                self.state['dns_quality']=self.dns_quality.status()
            if error:
                detail=str(error) if isinstance(error,monitor.ProbeFailure) else '检测任务未完成'
                self.state['checks']=checks
                if self.mode=='live' and self.state.get('healthy'):self.interruption(detail)
                self.fail+=1
                self.window.clear()
                self.state.pop('request_latency',None)
                self.state['metrics']={'failures':self.fail}
                self.next_health=now+min(60,8*2**min(self.fail-1,3))
                if self.strict_gate() is not None:
                    # Revoke forwarding immediately. Repeated health failures must
                    # not erase an independent IP result or cancel its retry timer.
                    if self.mode=='live':self.clear_auto_exit()
                    self.state['healthy']=False
                    self.strict_lock()
                elif self.mode=='live' and flag(self.main,'transparent',True) and flag(self.main,'kill_switch',True):
                    self.lock()
                    self.job('close',monitor.api,self.token,'/connections','DELETE')
                else:
                    self.state['healthy']=False
                    self.clear_auto_exit()
                self.state['checks']=getattr(error,'checks',{})
                # A health-site failure is not an instruction to benchmark
                # the entire subscription. The switch manager handles failover.
                self.announce('出口检测未通过，等待恢复。'+detail+'。'+self.problem)
            else:
                self.fail=0
                self.state['checks']=value.pop('checks',{})
                fallback=bool(self.state['checks'].get('https',{}).get('fallback'))
                self.window.record(value,fallback)
                value['failures']=0
                self.state['metrics']=value
                self.state['request_latency']=dict(stamp=self.state['checks'].get('stamp'),
                    ttfb_ms=value.get('ttfb_ms'),https_ms=self.state['checks'].get('https',{}).get('ms'),
                    connect_ms=value.get('connect_ms'),tls_ms=value.get('tls_ms'),wait_ms=value.get('wait_ms'),
                    dns_ms=self.state['checks'].get('dns',{}).get('ms'),jitter_ms=value.get('jitter_ms'),
                    window=dict(value.get('window',{})),phase_window=dict(value.get('phase_window',{})))
                self.next_health=now+15
                self.state.update(healthy=True)
                if self.strict_status():
                    if self.mode!='live' or not firewall.intact(self.main,'live'):
                        firewall.apply(self.main,'live')
                        self.mode='live'
                    self.announce(' · '.join(filter(None,['出口及 DNS 正常',self.media,self.problem])))
                else:self.announce('链路检测正常，严格出口检查尚未放行')
        elif name=='ipinfo':
            self.finish_ipinfo(value,error)
            self.next_sample=0
        elif name=='exitip_auto':
            self.finish_auto_exit(value,error)
            self.next_sample=0
        elif name=='paths' and self.path_job_epoch!=self.path_epoch:
            # A selector changed while the old snapshot was being read.
            self.next_paths=self.next_sample=0
        elif name=='paths' and error:
            if self.strict_gate() is not None:
                if self.mode=='live':self.interruption('核心未返回当前选路，严格模式锁定')
                self.exit_wait_paths=True;self.state['healthy']=False;self.clear_auto_exit();self.clear_latency();self.strict_lock()
                self.next_paths=now+2
            elif self.exit_wait_paths:self.next_paths=now+2
        elif name=='paths' and not error:
            summary,self.delay=value
            if self.exit_wait_paths or self.exit_auto_key is None:self.next_sample=0
            self.exit_wait_paths=False
            self.measured=summary.pop('measurements')
            self.paths_at=now
            atomic(RUN/'measurements.json',json.dumps(self.measured))
            self.observe_switches(summary.get('groups',[]))
            self.state.update(summary)
            if self.exit_auto_key is not None and self.exit_auto_key!=auto_exit_route(self.state):
                self.clear_auto_exit()
            if self.dns_quality.path_changed(summary.get('groups',[])):
                self.state['dns_quality']=self.dns_quality.status()
            if self.next_media>now and 'media' not in self.jobs:
                selected=next((g.get('now') for g in summary['groups'] if g['name']=='MEDIA'),None)
                if selected and self.delay.get(selected)==0 and self.media.startswith('Netflix 两个'):
                    self.next_media=0
        elif name=='switch':
            if self.switcher and self.switch_owner is self.switcher:
                if not error and value:
                    try:self.switcher.finish(self.token,value,lambda role,node:self.prefer(role,node,value.get('reason'),value.get('state')),now)
                    except Exception:self.state['switch_error']='自动切换请求未完成，将重试'
                    else:self.state.pop('switch_error',None)
                else:self.state['switch_error']='自动线路检测暂不可用'
                self.state['switching']=self.switcher.status()
        elif name=='test':
            # A manual measurement must never force unrelated media selection,
            # close sessions or restart the health/exit verification cycle.
            self.next_paths=0
            result=dict(self.state.get('probe',{}),**(value or {}))
            if error:
                result.update(error=True,message=str(error) if isinstance(error,ConfigError) else '线路检测未完成，请稍后重试')
            self.state['probe']=dict(result,running=False)
        elif name=='media':
            self.media='流媒体检测暂不可用' if error else value
            self.next_media=now+1800
            if self.state.get('healthy'):self.announce(' · '.join(filter(None,['出口及 DNS 正常',self.media,self.problem])))

    def start_probe(self,check_id):
        import standalone
        previous=self.state.get('probe') or {}
        if 'test' in self.jobs:return previous.get('check_id')==check_id
        if check_id==previous.get('check_id') and not previous.get('running'):return True
        if 'switch' in self.jobs:
            self.state['probe']=dict(check_id=check_id,running=True,done=0,total=0,message='正在等待已有检测结束')
            return False
        if not self.config or (self.capacity and self.capacity.quiet):
            message='线路繁忙，已暂停额外检测' if self.config else '核心未就绪，请稍后重试'
            self.state['probe']=dict(check_id=check_id,running=False,done=0,total=0,error=True,message=message)
            return True
        workers=int(self.main.get('probe_workers') or 8)
        if self.capacity:
            caps=[v['sessions'] for v in self.capacity.limits.values() if v['sessions']]
            if caps:workers=max(1,min(workers,min(caps)-self.capacity.reserve-1))
        serial=self.serial
        priority=(self.probe_pause,self.probe_busy) if self.single_session() else None
        if priority and any(k in self.jobs for k in ('health','exitip_auto','ipinfo','media','close')):
            self.probe_pause.set()
        # One live request can block the next strict exit renewal. Limit that
        # request only on a single-session plan; preserve other user timeouts.
        timeout=int(self.main.get('probe_timeout') or 15)
        if priority and flag(self.main,'strict_exit'):timeout=min(timeout,5)
        def cancel():
            return self.serial!=serial or STOP.is_set() or bool(self.capacity and self.capacity.quiet)
        self.state['probe']=dict(check_id=check_id,running=True,done=0,total=0,workers=workers,message='正在准备线路检测')
        def progress(value):
            self.messages.put((serial,'probe-progress',value,None))
        cfg=dict(self.active_settings or {},main=dict(self.main,probe_timeout=timeout))
        # A hot pin may preserve dormant alternatives in a custom selector.
        # They already have real controller paths, including upstream dialers.
        loaded=dict(self.loaded_config or self.config,secret=self.token)
        self.job('test',standalone.online,sys.modules[__name__],check_id,cfg,
                 workers,progress,cancel,loaded,self.state.get('diagnostic_run'),priority)
        return True

    def probe_progress(self,result):
        if 'test' not in self.jobs or result.get('check_id')!=self.state.get('probe',{}).get('check_id'):return
        samples=result.pop('samples',{})
        if samples:
            for node in self.state.get('nodes',[]):
                row=samples.get(node['name'])
                if row:node.update(alive=row['alive'],delay=row['delay'])
            if self.state.get('total_nodes')==len(self.state.get('nodes',[])):
                self.state['alive_nodes']=sum(bool(n.get('alive')) for n in self.state.get('nodes',[]))
            for group in self.state.get('groups',[]):
                row=samples.get(group.get('now'))
                if row:group['delay']=row['delay']
        self.state['probe']=result

    def prefer(self,role,node,reason=None,metrics=None):
        import monitor
        from urllib.parse import quote
        # Invalidate before PUT, even if the controller applies it but times out.
        self.path_epoch+=1
        self.exit_wait_paths=True
        self.route_changed()
        self.next_paths=0
        monitor.api(self.token,'/proxies/'+quote(role,safe=''),'PUT' if node else 'DELETE',
                    {'name':node} if node else None,timeout=1.5)
        if not hotapply.renew_dns(self.token,self.config):
            self.state['dns_transport_note']='未确认旧 DoH 连接已结束，请复查出口 DNS'
        else:self.state.pop('dns_transport_note',None)
        logical=role
        if self.capacity:
            logical=next((r for r,g in self.capacity.select_groups.items() if g==role),role)
        self.history.mark(logical,node,reason or ('capacity' if node else 'capacity_restore'),metrics)
        self.dns_quality.clear()
        self.state['dns_quality']=self.dns_quality.status()

    def clear_auto_exit(self):
        # Drop results and in-flight generations immediately on loss or route change.
        if self.exit_detector is not None:self.exit_detector.cancel()
        self.exit_auto_key=None
        self.exit_auto_generation+=1
        self.info_geo={}
        self.exit_retry_at=0
        self.exit_failures=0
        self.state.pop('exit_ip',None)
        self.state.pop('ipinfo',None)
        self.info_epoch+=1
        if self.strict is not None:self.strict.invalidate()

    def request_exit(self):
        marker=RUN/'exit-recheck'
        if not marker.exists():return
        try:request=json.loads(read(marker,'{}'))
        except ValueError:request={}
        marker.unlink(missing_ok=True)
        current=self.state.get('exit_ip') or {}
        # One worker serves automatic, periodic and manual requests. A late
        # marker that predates a completed check must not launch a second one.
        if current.get('pending') and 'exitip_auto' in self.jobs:return
        if current.get('check_id') and 'previous_id' in request and current['check_id']!=request['previous_id']:return
        self.exit_request=request.get('check_id') or secrets.token_hex(8)
        self.exit_retry_at=0
        self.next_sample=0

    def single_session(self):
        return bool(self.capacity and any(v.get('sessions')==1 for v in self.capacity.limits.values()))

    def auto_exit(self):
        strict=self.strict_gate() is not None
        enabled=flag(self.main,'auto_exitip',True)
        if not self.state.get('running') or (not strict and not self.state.get('healthy')):
            if self.exit_auto_key is not None or 'exit_ip' in self.state:self.clear_auto_exit()
            return
        key=self.strict_route() if strict else auto_exit_route(self.state)
        if not key or self.exit_wait_paths or self.need_close or 'close' in self.jobs:return
        if self.exit_auto_key is not None and self.exit_auto_key!=key:self.clear_auto_exit()
        if not self.exit_request:
            if not strict and not enabled:return
            if self.exit_auto_key==key and (not self.exit_retry_at or time.monotonic()<self.exit_retry_at):return
        # switch is read-only until prefer() invalidates the generation. Do
        # not wait behind a slow scan. A pending manual request also takes
        # priority over a periodic read of an already known path.
        if 'exitip_auto' in self.jobs or ('paths' in self.jobs and not strict and not self.exit_request):return
        if self.exit_detector is not None and any(k in self.jobs for k in ('health','ipinfo','media','switch','test')):return
        if self.single_session():
            self.probe_pause.set()
            if self.probe_busy.is_set() or any(k in self.jobs for k in ('health','ipinfo','switch','media')):return
        import exitip
        self.exit_auto_key=key
        self.exit_auto_generation+=1
        generation=self.exit_auto_generation
        self.manual_lookup=bool(self.exit_request)
        self.exit_id=self.exit_request or secrets.token_hex(8)
        self.exit_request=None
        info=dict(running=True,healthy=bool(self.state.get('healthy')))
        if strict:info['strict_probe']=True
        self.exit_retry_at=0
        stale=(self.state.get('exit_ip') or {}).get('last_observation')
        self.state['exit_ip']=dict(pending=True,check_id=self.exit_id,stamp=int(time.time()),failures=self.exit_failures)
        if stale:self.state['exit_ip']['last_observation']=stale
        # A second attempt is only for a transient transport/5xx failure while
        # an approval is still fresh. Never re-roll a real (changed) address.
        confirm=(strict and self.mode=='live' and info['healthy'] and flag(self.main,'confirm_retry',True)
                 and self.strict.allowed(key,self.strict_interval()+12))
        expires=(self.strict.observed_at+self.strict_interval()+12) if confirm else 0
        detector=self.exit_detector
        config=dict(self.main)
        single=self.single_session()
        capacity=None
        if self.capacity:
            caps=[v['sessions'] for v in self.capacity.limits.values() if v.get('sessions')]
            if caps:capacity=max(1,min(caps)-self.capacity.reserve-1)
            if self.capacity.quiet:capacity=1
        def query():
            try:
                if detector is not None:
                    result=detector.lookup(config,single,lambda:generation==self.exit_auto_generation and not STOP.is_set(),capacity=capacity)
                    return generation,key,result
                result=exitip.lookup(True,info)
                if (confirm and not result.get('ok') and result.get('retryable')
                        and not STOP.wait(.35) and generation==self.exit_auto_generation
                        and time.monotonic()<expires and self.mode=='live'):
                    result=dict(exitip.lookup(True,info),rechecked=True)
            except Exception:result=dict(ok=False,message='代理出口检测未完成')
            return generation,key,result
        self.job('exitip_auto',query)

    def finish_auto_exit(self,value,error):
        gate=self.strict_gate()
        route=self.strict_route() if gate is not None else auto_exit_route(self.state)
        if error:
            if route and route==self.exit_auto_key and (gate is not None or self.state.get('healthy')):
                self.schedule_exit_retry(dict(ok=False,message='代理出口检测未完成'))
            return
        if not value:return
        generation,key,result=value
        if generation!=self.exit_auto_generation or key!=self.exit_auto_key or key!=route:return
        if result.get('rechecked'):self.report_retry('公网出口',bool(result.get('ok')))
        if gate is not None:
            if not gate.fresh(route,self.strict_interval()+12):gate.invalidate()
            gate.observe(key,result)
            if result.get('ok') and not gate.current:result=dict(ok=False,message='查询未返回有效公网地址，保持锁定')
        elif not self.state.get('healthy'):return
        if result.get('ok'):
            address=(result.get('geo') or {}).get('ip')
            if self.info_address!=address:
                self.info_address=address
                self.info_epoch+=1
                self.state.pop('ipinfo',None)
            self.exit_retry_at=time.monotonic()+self.strict_interval() if gate is not None else 0
            self.info_geo=result
            if self.manual_lookup and self.info_cache and not self.info_cache[2].get('ok') and not self.info_cache[2].get('limited'):
                self.info_cache=None
            self.exit_failures=0
            self.state['exit_ip']=dict(result,check_id=self.exit_id,stamp=result.get('stamp',int(time.time())))
            if gate is not None:
                self.state['exit_ip']['next_check_at']=int(time.time())+self.strict_interval()
                self.strict_status()
        else:self.schedule_exit_retry(result)

    def schedule_exit_retry(self,result):
        self.exit_failures+=1
        previous=self.info_geo
        stale=(self.state.get('exit_ip') or {}).get('last_observation')
        self.info_geo={}
        self.state.pop('ipinfo',None)
        self.info_epoch+=1
        gate=self.strict_gate()
        if gate is not None:
            gate.invalidate(result.get('message','公网出口检测失败')+'，保持锁定')
        delay=self.strict_period() if gate is not None else (
            observability.retry_seconds(self.main) if flag(self.main,'auto_exitip',True) else 0)
        if self.exit_detector is not None and delay:delay=min(900,delay*2**min(self.exit_failures-1,4))
        self.exit_retry_at=time.monotonic()+delay if delay else 0
        self.state['exit_ip']=dict(result,check_id=self.exit_id,stamp=int(time.time()),failures=self.exit_failures,
            retry_at=int(time.time())+delay if delay else None,retry_seconds=delay)
        if previous.get('ok'):stale=dict(geo=previous.get('geo'),stamp=previous.get('stamp'))
        if stale:self.state['exit_ip']['last_observation']=stale
        if gate is not None:self.strict_status()

    def info_target(self):
        x=self.state.get('exit_ip') or {}
        # In-flight metadata can finish during a same-path verification.
        # clear_auto_exit and schedule_exit_retry always drop this binding.
        if x.get('pending'):x=self.info_geo
        if not self.state.get('running') or self.exit_wait_paths or not x.get('ok'):return None
        ip=exit_guard.public_ip((x.get('geo') or {}).get('ip'))
        key=auto_exit_route(self.state)
        if not ip or not key or key!=self.exit_auto_key:return None
        if self.strict is not None and self.strict.current!=ip:return None
        return (self.info_epoch,key,ip)

    def auto_ipinfo(self):
        # Share one bounded in-memory result across LuCI and all monitor windows.
        # Neither coordinates nor availability participate in the release decision.
        if not flag(self.main,'ipinfo_enabled',True):
            self.state['ipinfo']={'disabled':True}
            self.info_cache=None
            return
        if (self.state.get('exit_ip') or {}).get('pending'):return
        target=self.info_target()
        if not target:
            self.state.pop('ipinfo',None)
            return
        now=time.monotonic()
        import exitip
        if self.info_cache and self.info_cache[0]==target and now<self.info_cache[1]:
            self.state['ipinfo']=exitip.display_info(self.info_cache[2],self.info_geo)
            return
        if now<self.info_limited_until:
            self.state['ipinfo']=exitip.display_info(dict(ok=False,message='IPinfo 查询已限流，稍后自动重试'),self.info_geo)
            return
        self.state['ipinfo']={'pending':True}
        if not self.state.get('healthy') or self.need_close or 'ipinfo' in self.jobs:return
        if (self.exit_detector is not None or self.single_session()) and any(job in self.jobs for job in ('switch','test','health','exitip_auto','media')):return
        detector=self.exit_detector
        if detector is not None and not detector.metadata_reserve(self.main):
            self.state['ipinfo']=dict(ok=False,message='IPinfo 检测额度或冷却限制')
            return
        def fetch():
            try:data=exitip.ipinfo(target[-1])
            except Exception:data=dict(ok=False,message='IPinfo 查询未完成')
            if detector is not None:
                detector.metadata_finish(data)
                if not data.get('ok') and target==self.info_target() and detector.metadata_reserve(self.main,'ipsb'):
                    fallback=exitip.geo_fallback(target[-1],data.get('message','IPinfo 暂不可用'))
                    detector.metadata_finish(fallback,'ipsb')
                    if fallback.get('ok'):data=fallback
            return target,data
        self.info_job_target=target
        self.job('ipinfo',fetch)

    def finish_ipinfo(self,value,error):
        if error or not value:return
        target,data=value
        if (target!=self.info_target() or not flag(self.main,'ipinfo_enabled',True)
                or data.get('ok') and data.get('ip')!=target[-1]):return
        ttl=data.get('retry_after',3600) if data.get('limited') else 3600 if data.get('ok') else 300
        expiry=time.monotonic()+ttl
        if data.get('limited'):self.info_limited_until=expiry
        import exitip
        self.info_cache=(target,expiry,data)
        self.state['ipinfo']=exitip.display_info(data,self.info_geo)

    def start_health(self,now,timeout):
        if now<self.next_health or 'health' in self.jobs or self.need_close:return
        if self.exit_detector is not None and any(k in self.jobs for k in ('exitip_auto','ipinfo','media')):return
        if self.single_session():
            self.probe_pause.set()
            if self.probe_busy.is_set() or any(k in self.jobs for k in ('exitip_auto','ipinfo','switch','media')):return
        self.dns_sample_epoch=self.dns_quality.epoch
        self.latency_job_epoch=self.latency_epoch
        serial,epoch=self.serial,self.latency_epoch
        def confirm():
            if not (serial==self.serial and epoch==self.latency_epoch and self.mode=='live'
                    and self.state.get('healthy') and flag(self.main,'confirm_retry',True)):return False
            if self.strict is None:return True
            return self.strict.allowed(self.strict_route(),self.strict_interval()+12)
        self.job('health',verified_health,self.main.get('test_url') or DEFAULT_TEST,
                 self.main.get('dns_test_host') or 'example.org',timeout,health_fallback(self.main),confirm)

    def check_deadlines(self,now,timeout):
        # Expire only a stalled diagnostic, never restart a running core for it.
        for name,limit in (('health',3*timeout+16),('exitip_auto',exit_race.ROUND+3 if self.exit_detector is not None else 12),('ipinfo',12 if self.exit_detector is not None else 8),('paths',9)):
            if now-self.jobs.get(name,now)<=limit:continue
            self.jobs.pop(name,None)
            self.worker_ids.pop(name,None)
            if name=='exitip_auto' and self.exit_detector is not None:self.exit_detector.cancel()
            if name=='ipinfo':
                target=self.info_job_target
                if target:self.finish_ipinfo((target,dict(ok=False,message='IPinfo 检测超时')),None)
            else:
                self.result(name,None,TimeoutError())

    def start_paths(self,now):
        import monitor
        if 'paths' in self.jobs:return
        self.next_paths=now+10
        self.path_job_epoch=self.path_epoch
        serial=self.serial
        epoch=self.path_epoch
        live_strict=(self.strict is not None and self.mode=='live' and flag(self.main,'confirm_retry',True))
        def snapshot(token,config,labels):
            try:return monitor.paths(token,config,labels)
            except (TimeoutError,ConnectionError,monitor.APIError):
                if not live_strict or STOP.wait(.15) or self.serial!=serial or self.path_epoch!=epoch:raise
                return monitor.paths(token,config,labels)
        self.job('paths',snapshot,self.token,self.config,self.labels)

    def tick(self):
        import monitor
        now=time.monotonic()
        request=RUN/'exit-confirm.json'
        self.request_exit()
        for cmd in ('restart-core','reload','refresh','probe'):
            f=RUN/cmd
            if not f.exists():continue
            if cmd=='probe':
                if self.start_probe(read(f) or secrets.token_hex(8)):f.unlink(missing_ok=True)
                continue
            f.unlink(missing_ok=True)
            if cmd=='restart-core':
                (RUN/'reload').unlink(missing_ok=True)
                self.reload(force=True)
            elif cmd=='reload':
                self.reload()
            elif cmd=='refresh':
                if 'config' not in self.jobs:self.load(True)
        while not self.messages.empty():
            serial,name,result,error,*ticket=self.messages.get_nowait()
            if serial!=self.serial:
                if name=='config' and result:result[0].close()
                continue
            if ticket and self.worker_ids.get(name) is not ticket[0]:continue
            if name=='probe-progress':
                self.probe_progress(result);continue
            self.jobs.pop(name,None)
            self.worker_ids.pop(name,None)
            self.result(name,result,error)
        if request.exists() and not any(k in self.jobs for k in ('exitip_auto','config')):
            token=read(request);request.unlink(missing_ok=True)
            if self.strict_confirm(token):
                self.next_health=0
            else:self.state['message']='确认已失效，请核对当前出口地址'
            self.next_sample=0
        if 'config' in self.jobs and now-self.jobs['config']>180:
            raise ConfigError('更新超时，将重试')
        if now>=self.next_update and 'config' not in self.jobs:
            self.load(True)
        if now<self.next_sample:return
        self.next_sample=now+2
        if self.strict_gate() is not None:self.strict_status()
        if not firewall.intact(self.main,self.mode):
            if self.mode=='live':self.interruption('保护规则或策略路由需要恢复')
            self.lock()
            self.next_health=0
        if self.child is None:
            self.state['traffic']={'forward':self.observer.sample(self.main)}
            self.announce()
            return
        if self.child.poll() is not None:
            raise ConfigError('内核进程退出，将在保护下重启')
        if not listening(self.config):
            if now-self.started>15:raise ConfigError('监听端口未全部就绪，请检查 TPROXY 和端口冲突')
            return
        timeout=int(self.main.get('test_timeout') or 6)
        if now>=self.next_hint and 'hints' not in self.jobs:
            import protection
            self.next_hint=now+15
            self.job('hints',protection.hints,self.main.get('lan','br-lan'))
        if now>=self.next_boot and 'bootstrap' not in self.jobs:
            import ipaddress
            import dnsdiag
            host=''
            for p in self.config['proxies']:
                candidate=p.get('server','')
                if not candidate:continue
                try:ipaddress.ip_address(candidate)
                except ValueError:host=candidate;break
            ns=self.config.get('dns',{}).get('proxy-server-nameserver',[])
            boot=self.config.get('dns',{}).get('default-nameserver',[])
            if host and ns and boot:
                self.job('bootstrap',dnsdiag.check_bootstrap,boot[0],ns[0],host)
            else:
                self.next_boot=now+60
                self.state.setdefault('bootstrap',{}).update(message='当前节点为 IP 地址或无可检测域名')
        self.check_deadlines(now,timeout)
        single=self.single_session()
        # Renew before an equally due health job. Always revalidate the current
        # route again before publication in case capacity decisions change it.
        if single and (self.strict_gate() is not None or self.exit_request):self.auto_exit()
        self.start_health(now,timeout)
        if now>=self.next_paths:self.start_paths(now)
        snap=None
        try:
            snap=monitor.api(self.token,'/connections',timeout=1.5)
            self.state['traffic'],self.last=monitor.summarize(snap,self.config,self.last,self.child.pid)
        except Exception:self.state['traffic']={}
        self.state['traffic']['forward']=self.observer.sample(self.main)
        if self.capacity:
            try:
                if snap is None:raise OSError()
                self.state['capacity']=self.capacity.sample(snap,self.state.get('groups',[]),self.measured,
                      now,self.prefer,self.state.get('healthy') and now-self.paths_at<25 and 'paths' not in self.jobs)
                if self.next_paths==0:self.start_paths(now)
            except Exception:self.state['capacity']=self.capacity.unavailable()
        if now>=self.next_region:
            self.next_region=now+15
            try:self.state['regional']=regional.status(self.main,self.config,RUN)
            except (OSError,ValueError):self.state['regional']=dict(message='区域规则状态暂不可用')
        self.auto_exit()
        self.auto_ipinfo()
        # One-session lines interleave work between individual measurements.
        priority=single and (any(k in self.jobs for k in ('exitip_auto','health','ipinfo','media','close'))
                or self.need_close or now>=self.next_health
                or (self.exit_request and not self.exit_wait_paths and (self.strict is not None or self.state.get('healthy')))
                or (self.strict is not None and self.exit_retry_at and now>=self.exit_retry_at))
        if priority:self.probe_pause.set()
        else:self.probe_pause.clear()
        if (self.switcher and not any(x in self.jobs for x in ('switch','test','config'))
                and not (RUN/'probe').exists() and not priority
                and not (self.exit_detector is not None and any(k in self.jobs for k in ('health','exitip_auto','ipinfo','media','close')))):
            cap=self.state.get('capacity',{}) if self.state.get('healthy') else {'unknown':True}
            task=self.switcher.schedule(now,cap)
            if task:
                workers=int(self.main.get('probe_workers') or 8)
                if self.capacity:
                    caps=[v['sessions'] for v in self.capacity.limits.values() if v['sessions']]
                    if caps:workers=max(1,min(workers,min(caps)-self.capacity.reserve-1))
                    if self.capacity.quiet:workers=1
                serial=self.serial
                self.switch_owner=self.switcher
                if single and self.strict is not None:self.switcher.timeout=min(self.switcher.timeout,5000)
                self.job('switch',self.switcher.run,self.token,task,workers,
                         lambda:self.serial!=serial or STOP.is_set() or (single and self.probe_pause.is_set()))
                self.state['switching']=self.switcher.status()
        if (flag(self.main,'stream') and flag(self.main,'stream_check') and now>=self.next_media
                and self.state.get('healthy') and not (self.capacity and self.capacity.quiet)
                and not (single and (priority or 'test' in self.jobs or 'switch' in self.jobs))
                and not (self.exit_detector is not None and any(k in self.jobs for k in ('health','exitip_auto','ipinfo','switch','test','close')))):
            self.job('media',monitor.media_test,self.token,self.config,self.delay)
        # Approval or a fresh matching result can unlock only after health and path checks.
        if self.strict_gate() is not None and self.strict_status() and self.state.get('healthy') and self.mode!='live':
            firewall.apply(self.main,'live');self.mode='live'
            self.state['message']='出口及 DNS 正常，严格出口已确认'
        self.announce()

    def run(self):
        signal.signal(signal.SIGTERM,lambda *_:STOP.set())
        signal.signal(signal.SIGINT,lambda *_:STOP.set())
        cleanup_orphan()
        (RUN/'reload').touch()
        try:
            while not STOP.is_set():
                try:self.tick()
                except Exception as ex:
                    if self.child is not None:
                        self.interruption(str(ex) if isinstance(ex,ConfigError) else '管理进程异常，重新启动核心')
                    try:self.lock()
                    except Exception:pass
                    self.terminate()
                    msg=str(ex) if isinstance(ex,(ConfigError,RuntimeError)) else '服务异常 '+type(ex).__name__
                    self.announce(msg)
                    (RUN/'reload').touch()
                    STOP.wait(10)
                STOP.wait(0.4)
        finally:
            try:self.lock()
            finally:self.terminate()
            self.announce('服务退出，等待释放或重启')

def auto_exit_route(info):
    # MEDIA is independent of the ordinary health listener.
    groups=[(g.get('name'),g.get('id'),g.get('now'),g.get('resource_id'))
            for g in info.get('groups',[]) if g.get('name') in ('PRE','MAIN','POST')]
    if not info.get('diagnostic_run') or not any(g[0]=='MAIN' for g in groups):return None
    return (info['diagnostic_run'],tuple(groups))

def diagnostic_route(info):
    return (info.get('diagnostic_run'),info.get('running'),info.get('healthy'),
            [(g.get('name'),g.get('id'),g.get('now'),g.get('resource_id')) for g in info.get('groups',[])])

def dns_route(info):
    return diagnostic_route(dict(info,groups=[g for g in info.get('groups',[]) if g.get('name')!='MEDIA']))

def action(cmd):
    if cmd=='standalone_probe':
        import standalone
        return standalone.start(sys.modules[__name__])
    if cmd=='dnsclear':
        import dns_cache
        import monitor
        params=json.loads(os.read(0,1024) or b'{}')
        if not isinstance(params,dict) or params.get('scope') not in dns_cache.SCOPES:
            return dict(ok=False,message='清理范围无效')
        with (RUN/'dns-maintenance.lock').open('a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return dict(ok=False,message='已有 DNS 缓存清理请求，请稍后重试')
            def core():
                def after():return json.loads(read(STATUS,'{}')) if busy() else {}
                before=after()
                cfg=json.loads(read(RUN/'config.yaml','{}')) if before.get('running') else {}
                return dns_cache.core(before,cfg,monitor.api,after)
            return dns_cache.clear(params['scope'],core,dns_cache.router)
    if cmd=='connections':
        import connection_details
        import monitor
        params=json.loads(os.read(0,4096) or b'{}')
        if not isinstance(params,dict):return dict(ok=False,message='筛选参数无效')
        if not busy():return dict(ok=False,message='正式核心未运行，暂无连接明细')
        # One detail request at a time. No polling from the supervisor or stored browsing history.
        with (RUN/'connection-details.lock').open('a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return dict(ok=False,message='另一个连接明细请求正在读取，稍后重试')
            before=json.loads(read(STATUS,'{}'))
            cfg=json.loads(read(RUN/'config.yaml','{}'))
            def after():return json.loads(read(STATUS,'{}')) if busy() else {}
            return connection_details.snapshot(before,cfg,params.get('path','all'),params.get('query',''),monitor.api,telemetry.rows,after)
    if cmd=='logs':return dict(text=read(RUN/'core.log')[-64000:])
    if cmd=='interfaces':return observability.interfaces()
    if cmd=='catalog':return catalog(json.loads(os.read(0,8192) or b'{}'))
    if cmd=='sync':return start_sync()
    if cmd=='dnscheck':
        import dnsdiag
        info=json.loads(read(STATUS,'{}'))
        if not busy() or not info.get('running'):
            return dict(ok=False,message='正式核心未运行，未发起出口 DNS 查询')
        cfg=json.loads(read(RUN/'config.yaml','{}'))
        dns=cfg.get('dns',{})
        name='example.org'
        result=dnsdiag.check('127.0.0.1:17530',name,2.5)
        if result['ok']:
            # Repeat only on explicit user request and when no session limit is known.
            # A faster repeat is NOT proof of a cache hit.
            capacity_state=info.get('capacity') or {}
            quality=info.get('dns_quality') or {}
            if (info.get('healthy') and quality.get('optimize') and quality.get('repeat_allowed')
                    and not capacity_state.get('quiet') and not capacity_state.get('unknown')
                    and not any(x.get('sessions') for x in capacity_state.get('items',[]))):
                again=dnsdiag.check('127.0.0.1:17530',name,2.5)
                result['repeat']={k:again[k] for k in ('ok','ms','message') if k in again}
            result['resolver']=dnsdiag.observe_resolver(2.5)
        # A concurrent restart or observed route change invalidates the result.
        if not busy() or dns_route(info)!=dns_route(json.loads(read(STATUS,'{}'))):
            return dict(ok=False,changed=True,message='检测期间普通线路已变化，等待自动复检')
        result.update(domain=name,upstreams=[x.split('?')[0] for x in dns.get('nameserver',[])],
                      scope='本机核心 DNS 监听；可能命中缓存')
        return result
    if cmd in ('selfreport','stack','timing'):
        import selfreport
        before=json.loads(read(STATUS,'{}'))
        check={'selfreport':selfreport.lookup,'stack':selfreport.stack,'timing':selfreport.timing}[cmd]
        result=check(busy(),before)
        if result.get('ok'):
            if not busy() or diagnostic_route(before)!=diagnostic_route(json.loads(read(STATUS,'{}'))):
                return dict(ok=False,changed=True,message='检测期间线路已变化，请重测')
            result['run']=before.get('diagnostic_run')
        return result
    if cmd=='exitconfirm':
        params=json.loads(os.read(0,1024) or b'{}')
        token=params.get('challenge')
        info=json.loads(read(STATUS,'{}'))
        strict=info.get('strict_exit') or {}
        if not busy() or not strict.get('blocked') or not strict.get('current') or not isinstance(token,str) or not re.fullmatch('[0-9a-f]{32}',token) or token!=strict.get('challenge'):
            return dict(ok=False,message='出口确认已失效，请重新检测')
        atomic(RUN/'exit-confirm.json',token)
        return dict(ok=True,message='已提交本次出口确认，等待后台核验与放行')
    if cmd=='exitip':
        before=json.loads(read(STATUS,'{}'))
        if not busy() or not before.get('running'):
            return dict(ok=False,message='代理核心未运行，未发起查询')
        if not before.get('healthy') and not (before.get('strict_exit') or {}).get('enabled'):
            return dict(ok=False,message='等待代理链路就绪')
        last=before.get('exit_ip') or {}
        if last.get('pending') and last.get('check_id'):
            return dict(ok=True,pending=True,check_id=last['check_id'],message='正在检测出口，将使用本次结果')
        # All clicks on one published sample share an ID even before the next tick.
        seed=json.dumps([before.get('diagnostic_run'),last.get('check_id'),before.get('groups') and auto_exit_route(before)])
        request=dict(check_id=hashlib.sha256(seed.encode()).hexdigest()[:16],previous_id=last.get('check_id'))
        atomic(RUN/'exit-recheck',json.dumps(request))
        return dict(request,ok=True,pending=True,message='已提交出口检测，等待后台结果')
    if cmd=='status':
        import protection
        info=json.loads(read(STATUS,'{}'))
        if not busy():
            info=dict(guard=firewall.active(),running=False,healthy=False,
                      message='服务未启动。请先配置主线路，再启用服务并保存应用。')
            info['sources']=json.loads(read(CACHE/'summary','[]'))
            try:info['switch_history']=json.loads(read(RUN/'switch-history.json','{}')).get('rows',[])
            except (ValueError,OSError):info['switch_history']=[]
            for item in info['sources']:item['state']='上次记录'
        info.update(protection.report(info,busy()))
        info.pop('_hints',None)
        info['sync']=sync_state()
        import standalone
        info['standalone']=standalone.state(sys.modules[__name__])
        if info['sync']['stamp']>info.pop('report_at',0):
            info['sources']=json.loads(read(CACHE/'summary','[]'))
        for item in info.get('sources',[]):
            item['quota']=quota.describe(item.get('quota') or {})
        info['version']=APP_VERSION
        info['core']=VERSION if CORE.is_file() else ''
        info['updated']=read(CACHE/'last')
        return info
    if cmd=='install':
        ok=verify()
        return dict(ok=ok,message='内核 SHA-256 校验通过' if ok else '内核缺失或不匹配，请重装本插件')
    if cmd in ('stop','restart'):
        try:p=subprocess.run(['/etc/init.d/iproxy',cmd],capture_output=True,timeout=22)
        except subprocess.TimeoutExpired:
            return dict(ok=False,message='核心操作超时，请稍后核对运行和保护状态')
        err=str(p.stderr or '')
        for marker,reason in (
            ('IPROXY_ROUTE_ERROR','策略路由清理未完成，请核对表 17531 和 ip-full'),
            ('IPROXY_GUARD_ERROR','未能确认断网保护已生效，请检查 LAN 接口和 nftables'),
            ('IPROXY_RELEASE_ERROR','未能释放 iProxy 规则，请检查防火墙状态'),
            ('IPROXY_STOP_TIMEOUT','核心管理进程仍在退出，请稍后再试'),
            ('Dump terminated','查询策略路由失败，请核对 ip-full 版本及路由表 17531')):
            if marker in err:return dict(ok=False,message=reason)
        ok=p.returncode==0
        message='已提交启动请求'
        if cmd=='stop':
            def configured(key,default):
                r=subprocess.run(['uci','-q','get','iproxy.main.'+key],capture_output=True,text=True,timeout=3)
                return default if r.returncode else r.stdout.strip()=='1'
            guard=configured('enabled',False) and (configured('strict_exit',False) or (configured('transparent',True) and configured('kill_switch',True)))
            if busy():return dict(ok=False,message='核心管理进程尚未退出，请稍后核对状态')
            if firewall.active()!=guard:
                return dict(ok=False,message='未确认断网保护已加载，请检查 LAN 接口' if guard else '断网保护尚未释放，请核对防火墙状态')
            message='核心已停，断网保护保留，请在面板确认 LAN 绑定' if guard else '已停用核心'
        return dict(ok=ok,message=message if ok else '系统服务命令失败，返回码 %d。请查看 logread -e iproxy'%p.returncode)
    if cmd=='probe':
        info=json.loads(read(STATUS,'{}'))
        if not busy() or not info.get('running'):
            return dict(ok=False,message='核心未运行，请使用独立检测')
        previous=info.get('probe') or {}
        if previous.get('running') and previous.get('check_id'):
            return dict(ok=True,pending=True,check_id=previous['check_id'],message='正在检测，将使用本次结果')
        seed=json.dumps([info.get('diagnostic_run'),previous.get('check_id')])
        check_id=hashlib.sha256(seed.encode()).hexdigest()[:16]
        atomic(RUN/'probe',check_id)
        return dict(ok=True,pending=True,check_id=check_id,message='已提交线路检测')
    if cmd in ('refresh','reload'):
        if not busy():return dict(ok=False,message='请先启用服务并保存应用')
        (RUN/cmd).touch()
        return dict(ok=True,message='已提交任务，结果会在面板自动刷新')
    raise ValueError()

def main(args):
    os.umask(0o077)
    private(RUN)
    if args.startswith('rpc-'):
        try:out=action(args[4:])
        except Exception:out={'ok':False,'message':'操作失败，请检查服务与系统日志'}
        print(json.dumps(out,ensure_ascii=False))
    elif args=='standalone':
        import standalone
        standalone.run(sys.modules[__name__])
    elif args=='prefetch':
        signal.alarm(165)
        sync_worker()
    elif args in ('notify','force-restart'):
        if not busy():raise SystemExit(1)
        (RUN/('reload' if args=='notify' else 'restart-core')).touch()
    elif args=='arm':
        if not busy():
            firewall.apply(main_config(),'lock')
    elif args=='release':
        import protection
        protection.cleanup(False)
    elif args=='run':
        private(CACHE)
        with LOCK.open('a') as l:
            fcntl.flock(l,fcntl.LOCK_EX|fcntl.LOCK_NB)
            Supervisor().run()
    else:action(args)

if __name__=='__main__':main(sys.argv[1])
