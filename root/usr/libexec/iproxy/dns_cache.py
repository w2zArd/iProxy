"""Explicit administrative DNS cache maintenance. No route, guard or process restart."""
import json
import re
import subprocess
import time
from pathlib import PurePosixPath

SCOPES=('core','router','all')


def core(before,cfg,api,after):
    token=cfg.get('secret')
    if not before.get('running') or not before.get('diagnostic_run') or not before.get('core_started_at'):
        return dict(ok=False,message='正式核心未运行，未提交清理')
    if cfg.get('external-controller')!='127.0.0.1:17534' or not isinstance(token,str) or not re.fullmatch('[0-9a-f]{64}',token):
        return dict(ok=False,message='正式核心控制器未就绪')
    try:
        # Mihomo v1.19.34 schedules cache clearing asynchronously. A 204 is
        # acknowledgement, not proof that every entry has been removed.
        api(token,'/cache/dns/flush','POST',timeout=2)
        current=after()
        if not current.get('running') or any(current.get(k)!=before.get(k) for k in ('diagnostic_run','core_started_at')):
            return dict(ok=False,message='核心已变化，无法确认本次清理提交归属')
        return dict(ok=True,message='核心已接受 DNS 缓存清理请求（异步）')
    except Exception:
        return dict(ok=False,message='核心未确认 DNS 缓存清理请求')


def router(run=subprocess.run):
    # Use the system's procd service identity, not client-controlled PIDs or a
    # shell command. Per-instance results preserve partial failure information.
    deadline=time.monotonic()+4
    def call(method,args):
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError()
        return run(['ubus','call','service',method,json.dumps(args)],capture_output=True,text=True,timeout=min(left,2),check=True).stdout
    try:
        info=json.loads(call('list',{'name':'dnsmasq'}))
        instances=info.get('dnsmasq',{}).get('instances',{})
        if not isinstance(instances,dict) or len(instances)>16:raise ValueError()
    except Exception:
        return dict(ok=False,message='无法核对本机 dnsmasq 实例，未发送信号')
    good=bad=0
    for name,inst in instances.items():
        if not isinstance(inst,dict) or inst.get('running') is not True:continue
        command=inst.get('command')
        if not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_.-]{1,128}',name) or not isinstance(command,list) or not command or not isinstance(command[0],str) or PurePosixPath(command[0]).name!='dnsmasq':
            bad+=1;continue
        try:call('signal',{'name':'dnsmasq','instance':name,'signal':1});good+=1
        except Exception:bad+=1
    return dict(ok=good>0 and not bad,accepted=good,failed=bad,
                message=f'dnsmasq SIGHUP 已提交 {good} 个，失败或无法核对 {bad} 个' if good or bad else '本机没有运行中的 dnsmasq 实例')


def clear(scope,core_fn,router_fn):
    if not isinstance(scope,str) or scope not in SCOPES:return dict(ok=False,message='清理范围无效')
    results={}
    if scope in ('core','all'):results['core']=core_fn()
    if scope in ('router','all'):results['router']=router_fn()
    return dict(ok=all(r['ok'] for r in results.values()),results=results,message='；'.join(r['message'] for r in results.values()))
