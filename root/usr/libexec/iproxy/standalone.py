"""Bounded, local-only independent node checks. Does not modify routing or DNS interception."""
import fcntl,json,os,secrets,signal,socket,subprocess,sys,tempfile,time
from pathlib import Path
import monitor,policy,subscriptions,bootstrap

def config(main,pools,token,port):
    nodes=[];ids={}
    for node in pools.get('main',[]):
        if node.get('_kind','node')!='node':continue
        ident=node.get('_id')
        if not ident:continue
        p={k:v for k,v in node.items() if not k.startswith('_') and k not in ('dialer-proxy','interface-name','routing-mark')}
        p['name']='CHECK_'+ident
        if p['name'] in ids:continue
        ids[p['name']]=ident;nodes.append(p)
    if not nodes:raise policy.ConfigError('请先同步订阅节点')
    if len(nodes)>1500:raise policy.ConfigError('独立测速最多 1500 个节点，请先筛选订阅')
    test=policy.url(main.get('test_url') or policy.DEFAULT_TEST)
    try:boot_dns,node_dns,_=bootstrap.resolve(main)
    except ValueError as exc:raise policy.ConfigError(str(exc)) from None
    cfg={'mode':'rule','log-level':'warning','ipv6':False,'allow-lan':False,'external-controller':'127.0.0.1:'+str(port),'secret':token,'find-process-mode':'off','tcp-concurrent':False,'unified-delay':policy.flag(main,'unified_delay',True),'profile':{'store-selected':False,'store-fake-ip':False},'dns':{'enable':True,'ipv6':False,'enhanced-mode':'redir-host','nameserver':boot_dns,'default-nameserver':boot_dns,'proxy-server-nameserver':node_dns},'proxies':nodes,'proxy-groups':[],'listeners':[],'rules':['MATCH,REJECT']}
    # API delay check uses this address; not part of core configuration.
    return cfg,ids,test

def state(svc):
    s=json.loads(svc.read(svc.RUN/'standalone.json','{}'))
    s['running']=svc.busy(svc.RUN/'standalone.lock')
    return s

def start(svc):
    if svc.busy():return dict(ok=False,message='独立测速请先停止正式核心；运行中可使用链路检测')
    with (svc.RUN/'standalone.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return dict(ok=False,message='已有独立测速任务')
        svc.atomic(svc.RUN/'standalone.json',json.dumps(dict(running=True,done=0,total=0,message='正在准备独立测速')))
        svc.atomic(svc.RUN/'standalone-results.json','{}')
        subprocess.Popen([sys.executable,'-B',svc.__file__,'standalone'],pass_fds=(lock.fileno(),),start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return dict(ok=True,message='已提交独立测速，不启动透明接管')

def run(svc):
    status={'running':True,'done':0,'total':0,'ok':0,'failed':0}
    result={};child=None;stop=False
    def cancel(*args):
        nonlocal stop
        stop=True
    signal.signal(signal.SIGTERM,cancel);signal.signal(signal.SIGINT,cancel)
    deadline=time.monotonic()+300
    def cancelled():return stop or time.monotonic()>deadline or svc.busy()
    def save(values):
        status.update(values);svc.atomic(svc.RUN/'standalone.json',json.dumps(status,ensure_ascii=False))
    try:
        if not svc.verify():raise policy.ConfigError('内核校验失败')
        settings=svc.settings(False);main=settings['main']
        # Use existing cache only. The ordinary synchronization button refreshes it.
        pools,report,_,_=subscriptions.collect(settings,svc.CACHE,catalog=True)
        if any('旧缓存需重新同步' in x.get('state','') for x in report):raise policy.ConfigError('请同步订阅以更新本地缓存')
        workers=policy.number(main.get('probe_workers') or 8,1,16,'并发数')
        timeout=policy.number(main.get('probe_timeout') or 15,5,30,'测速超时')*1000
        if any(x.get('.type')=='limit' and policy.flag(x,'enabled',True) and int(x.get('sessions') or 0)>0 for x in settings.values()):workers=1
        with tempfile.TemporaryDirectory(prefix='standalone-',dir=svc.RUN) as temp:
            temp=Path(temp);token=secrets.token_hex(32)
            with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
            cfg,ids,test=config(main,pools,token,port)
            save(dict(total=len(ids),workers=workers,message='准备临时核心'))
            f=temp/'config.yaml';svc.atomic(f,json.dumps(cfg,ensure_ascii=False))
            check=subprocess.run([svc.CORE,'-d',temp,'-f',f,'-t'],capture_output=True,timeout=30)
            if check.returncode:raise policy.ConfigError('独立核心配置校验失败，请检查节点协议')
            if cancelled():raise policy.ConfigError('测速已取消')
            # Child has no client-facing listener and is killed in finally.
            child=subprocess.Popen([svc.CORE,'-d',temp,'-f',f],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(50):
                if cancelled() or child.poll() is not None:raise policy.ConfigError('临时核心启动已取消或失败')
                try:monitor.api(token,'/version',timeout=.2,port=port);break
                except Exception:time.sleep(.1)
            else:raise policy.ConfigError('临时核心未就绪')
            save(dict(message='独立节点检测中'))
            probe_cfg=dict(cfg,**{'proxy-groups':[{'url':test}]})
            done=monitor.retest(token,probe_cfg,workers,save,cancelled,timeout,port)
            result={ids[k]:dict(v,stamp=int(time.time())) for k,v in done.pop('results',{}).items() if k in ids}
            done.pop('errors',None)
            svc.atomic(svc.RUN/'standalone-results.json',json.dumps(result,ensure_ascii=False))
            save(dict(done,message='独立测速完成' if done['done']==done['total'] else '独立测速已停止，显示已完成结果'))
    except policy.ConfigError as e:save(dict(message=str(e),error=True))
    except Exception:save(dict(message='独立测速失败，请检查节点和日志',error=True))
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:child.wait(timeout=3)
            except subprocess.TimeoutExpired:child.kill();child.wait()
        save(dict(running=False))
