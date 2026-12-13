"""Bounded, cancellable HTTPS exit observations. No direct network fallback."""
import concurrent.futures as futures
from collections import deque
import email.utils
import http.client
import io
import socket
import threading
import time
from exit_guard import public_ip
import monitor

PROVIDERS = {
    'ipify': 'https://api.ipify.org',
    'aws': 'https://checkip.amazonaws.com',
    'ipsb': 'https://api.ip.sb/ip',
    'icanhazip': 'https://icanhazip.com',
    'ifconfig': 'https://ifconfig.me/ip',
    'ipinfo': 'https://ipinfo.io/ip',
}
ROUND = 20
HEDGE = .3
FIELDS = {'exit_strategy', 'exit_workers', 'exit_timeout', 'exit_hourly_limit'} | {'exit_source_'+k for k in PROVIDERS}


def options(main):
    def bounded(key, default, low, high):
        value = str(main.get(key, default))
        if not value.isdecimal() or not low <= int(value) <= high:
            raise ValueError('出口检测设置无效：'+key)
        return int(value)
    mode = main.get('exit_strategy', 'adaptive')
    if mode not in ('serial', 'parallel', 'adaptive'):
        raise ValueError('出口检测策略无效')
    sources = []
    for name in PROVIDERS:
        flag = str(main.get('exit_source_'+name, '1'))
        if flag not in ('0','1'):raise ValueError('出口检测服务设置无效')
        if flag == '1':sources.append(name)
    if not sources:raise ValueError('至少启用一个出口检测服务')
    return mode, bounded('exit_workers',3,1,6), bounded('exit_timeout',10,3,20), bounded('exit_hourly_limit',60,1,3600), sources


class Cancel:
    def __init__(self):
        self.event = threading.Event()
        self.lock = threading.Lock()
        self.sock = None

    def track(self, sock):
        with self.lock:
            if self.event.is_set():
                sock.close()
                raise OSError('canceled')
            self.sock = sock

    def cancel(self):
        with self.lock:
            self.event.set()
            if self.sock is not None:
                try:self.sock.shutdown(socket.SHUT_RDWR)
                except OSError:pass


class _Stream:
    def __init__(self, packet):self.packet = packet
    def makefile(self, *args):return io.BytesIO(self.packet)


def response(packet, code):
    reply = http.client.HTTPResponse(_Stream(packet))
    reply.begin()
    if reply.status != code:raise ValueError('status mismatch')
    if code == 429:
        value = reply.getheader('Retry-After','').strip()
        try:
            seconds = int(value) if value.isdecimal() else email.utils.parsedate_to_datetime(value).timestamp()-time.time()
            return None, max(1, min(86400, int(seconds)))
        except (ValueError, TypeError, OverflowError, AttributeError):return None, None
    if code != 200:return None, None
    body = reply.read(129)
    if len(body)>128:raise ValueError('body too long')
    ip = public_ip(body.decode('ascii').strip())
    if not ip:raise ValueError('not a public IP')
    return ip, None


class Detector:
    """Process-local service budgets and a single in-flight round across route changes."""
    def __init__(self):
        self.lock = threading.Lock()
        self.round_lock = threading.Lock()
        self.rows = {name:dict(times=deque(), requests=0, successes=0, failures=0, canceled=0,
                               streak=0, cooldown=0., ms=None, last='') for name in PROVIDERS}
        self.active = []

    def cancel(self):
        with self.lock:
            for token in self.active:token.cancel()

    def status(self):
        now=time.monotonic()
        with self.lock:
            return {name:dict(requests=row['requests'],successes=row['successes'],failures=row['failures'],
                canceled=row['canceled'],hourly=sum(t>now-3600 for t in row['times']),
                ms=row['ms'],cooldown=max(0,int(row['cooldown']-now+.999)),last=row['last'])
                for name,row in self.rows.items()}

    def _available(self, sources, cap):
        now=time.monotonic()
        with self.lock:
            for row in self.rows.values():
                while row['times'] and row['times'][0]<=now-3600:row['times'].popleft()
            names=[k for k in sources if self.rows[k]['cooldown']<=now and len(self.rows[k]['times'])<cap]
            def score(k):
                row=self.rows[k]
                # Unknown providers retain a reasonable chance to be tried.
                return (row['streak']*3000 + (row['ms'] if row['ms'] is not None else 900), sources.index(k))
            return sorted(names,key=score)

    def metadata_reserve(self, main, provider='ipinfo'):
        _,_,_,cap,_=options(main)
        now=time.monotonic()
        with self.lock:
            row=self.rows[provider]
            while row['times'] and row['times'][0]<=now-3600:row['times'].popleft()
            if row['cooldown']>now or len(row['times'])>=cap:return False
            row['times'].append(now);row['requests']+=1
            return True

    def metadata_finish(self, result, provider='ipinfo'):
        with self.lock:
            row=self.rows[provider]
            if result.get('ok'):row['successes']+=1;row['last']='归属地通过'
            else:
                row['failures']+=1;row['last']='归属地失败'
                if result.get('limited'):
                    row['cooldown']=max(row['cooldown'],time.monotonic()+result.get('retry_after',3600))
                    row['last']='归属地限流'

    def _request(self, name, timeout, token):
        start=time.monotonic()
        with self.lock:
            row=self.rows[name];row['requests']+=1;row['times'].append(start)
        ip=None;retry=None;reason='';code=None
        try:
            code,_,packet=monitor.request_via(17532,PROVIDERS[name],'GET',timeout=timeout,cancel=token)
            ip,retry=response(packet,code)
            reason='通过' if ip else 'HTTP %d'%code
        except (ValueError,UnicodeError,http.client.HTTPException):reason='响应无效'
        except Exception as exc:reason=monitor.detail(exc)
        elapsed=max(0,round((time.monotonic()-start)*1000))
        with self.lock:
            row=self.rows[name]
            if ip:
                row['successes']+=1;row['streak']=0
                row['ms']=elapsed if row['ms'] is None else round(row['ms']*.7+elapsed*.3)
            elif token.event.is_set() and code!=429:
                row['canceled']+=1;reason='竞速取消'
            else:
                row['failures']+=1;row['streak']+=1
                delay=retry if code==429 and retry is not None else min(900, (60 if code==429 else 5)*2**min(row['streak']-1,8))
                row['cooldown']=time.monotonic()+delay
            row['last']=reason
        return dict(provider=name,ip=ip,ms=elapsed,message=reason)

    def lookup(self, main, single=False, valid=lambda:True, budget=ROUND, capacity=None):
        mode,workers,timeout,cap,sources=options(main)
        if single or mode=='serial':workers=1;mode='serial'
        if capacity is not None:workers=max(1,min(workers,capacity))
        if not self.round_lock.acquire(blocking=False):return dict(ok=False,message='上一轮检测正在结束')
        try:
            return self._round(mode,workers,timeout,cap,sources,valid,min(ROUND,budget))
        finally:self.round_lock.release()

    def _round(self, mode, workers, timeout, cap, sources, valid, budget):
        deadline=time.monotonic()+budget
        names=deque(self._available(sources,cap));pending={};results=[];winner=None
        pool=futures.ThreadPoolExecutor(max_workers=workers)
        launch_at=0.
        try:
            while valid() and time.monotonic()<deadline and (names or pending):
                now=time.monotonic()
                if names and len(pending)<workers and (not pending or mode=='parallel' or now>=launch_at):
                    token=Cancel();name=names.popleft()
                    with self.lock:self.active.append(token)
                    f=pool.submit(self._request,name,min(timeout,deadline-now),token)
                    pending[f]=token;launch_at=now+HEDGE
                    continue
                if not pending:break
                wait=min(.1,max(0,deadline-now))
                done,_=futures.wait(pending,timeout=wait,return_when=futures.FIRST_COMPLETED)
                for f in done:
                    pending.pop(f);results.append(f.result())
                if any(x['ip'] for x in results):
                    winner=next(x for x in results if x['ip']);break
            # Cancel only losers; completed observations are retained for conflict detection.
        finally:
            for f,token in pending.items():
                if not f.done():token.cancel()
            pool.shutdown(wait=True,cancel_futures=True)
            for f in pending:
                if not f.cancelled():results.append(f.result())
            with self.lock:self.active.clear()
        if not valid():return dict(ok=False,message='线路已变化，检测已取消')
        ips={x['ip'] for x in results if x['ip']}
        attempts=[{k:v for k,v in x.items() if k!='ip'} for x in results]
        if len(ips)>1:return dict(ok=False,conflict=True,message='多个检测服务返回不同出口，保持保护',attempts=attempts)
        if winner and ips:return dict(ok=True,geo={'ip':winner['ip']},source=winner['provider'],stamp=int(time.time()),ms=winner['ms'],attempts=attempts)
        return dict(ok=False,message='出口检测未通过，未回退直连' if results else '检测服务处于冷却或额度限制',attempts=attempts)
