"""Bounded manual delay checks of running paths and independent catalog leaves."""
import fcntl,json,secrets,signal,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
import monitor,policy,subscriptions,bootstrap
from app_meta import runtime_name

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
    # The same lock also excludes overlapping online and offline checks.
    if s.get('running') and not svc.busy(svc.RUN/'standalone.lock'):
        s.update(running=False,error=True,message='独立检测已中断')
    s.setdefault('running',False)
    return s

def start(svc):
    if svc.busy():return dict(ok=False,message='服务运行中，请使用线路检测')
    with (svc.RUN/'standalone.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            current=state(svc)
            if current.get('running') and current.get('check_id'):
                return dict(ok=True,pending=True,check_id=current['check_id'],message='正在独立检测')
            return dict(ok=False,message='已有检测任务，请稍后再试')
        check_id=secrets.token_hex(8)
        svc.atomic(svc.RUN/'standalone.json',json.dumps(dict(check_id=check_id,running=True,done=0,total=0,message='正在准备独立检测')))
        subprocess.Popen([sys.executable,'-B',svc.__file__,'standalone'],pass_fds=(lock.fileno(),),start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return dict(ok=True,pending=True,check_id=check_id,message='已提交独立检测，不启动透明接管')

def isolated(svc,main,nodes,cancelled,measure):
    """Own one private, listener-free measurement core for unloaded leaves only."""
    if cancelled():return
    if not svc.verify():raise policy.ConfigError('临时核心校验失败')
    with tempfile.TemporaryDirectory(prefix='standalone-',dir=svc.RUN) as temp:
        temp=Path(temp);token=secrets.token_hex(32)
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        cfg,ids,test=config(main,{'main':nodes},token,port)
        f=temp/'config.yaml';svc.atomic(f,json.dumps(cfg,ensure_ascii=False))
        if cancelled():return
        args=[svc.CORE,'-d',temp,'-f',f]
        check=subprocess.run(args+['-t'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        if check.returncode:raise policy.ConfigError('独立检测配置校验失败，请检查节点协议')
        if cancelled():return
        child=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        finished=threading.Event()
        def supervise():
            # The supervisor normally runs jobs on daemon threads. Don't leave
            # this temporary process alive if service shutdown interrupts a test.
            try:
                while not finished.wait(.2) and not cancelled() and child.poll() is None:pass
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=3)
                    except subprocess.TimeoutExpired:child.kill();child.wait()
        guard=threading.Thread(target=supervise,daemon=False)
        try:
            guard.start()
            for _ in range(50):
                if cancelled():return
                if child.poll() is not None:raise policy.ConfigError('临时核心启动失败')
                # The controller may answer /version before proxy definitions
                # are installed. Confirm a real leaf before measuring any.
                try:monitor.api(token,'/proxies/'+cfg['proxies'][-1]['name'],timeout=.2,port=port);break
                except Exception:time.sleep(.1)
            else:raise policy.ConfigError('临时核心未就绪')
            measure(token,dict(cfg,**{'proxy-groups':[{'url':test}]}),port,ids)
        finally:
            finished.set()
            if guard.ident is not None:guard.join()
            else:supervise()

def batch(svc,check_id,settings,workers,progress,cancel,active=None,run_id=None,priority=None):
    """Manual checks only. Never start the two stages concurrently or use a
    missing node as a reason to retry a failed chain through a different path.
    """
    deadline=time.monotonic()+300
    status=dict(check_id=check_id,running=True,done=0,total=0,ok=0,failed=0,workers=workers,error=False)
    cache=dict(diagnostic_run=run_id,paths={},independent={})
    changed={}
    last_write=0
    def cancelled():
        return status['error'] or cancel() or time.monotonic()>=deadline
    def publish(force=False):
        nonlocal last_write
        now=time.monotonic()
        if not force and now-last_write<.5:return
        last_write=now
        try:
            svc.atomic(svc.RUN/'standalone-results.json',json.dumps(cache,ensure_ascii=False,separators=(',',':')))
            progress(dict(status,samples=dict(changed)) if changed else dict(status))
            changed.clear()
        except OSError:
            status.update(error=True,message='检测结果写入失败，请检查临时存储空间')
    try:
        main=settings['main']
        timeout=policy.number(main.get('probe_timeout') or 15,5,30,'测速超时')*1000
        loaded={p['name'] for p in active['proxies']} if active else set()
        # Read the local catalog including newly synchronized but unapplied
        # sources. Do not refresh subscriptions or mutate an active selector.
        extra={}
        failure=''
        try:
            pools,report,_,_=subscriptions.collect(settings,svc.CACHE,catalog=True)
            if any('旧缓存需重新同步' in x.get('state','') for x in report):
                failure='请同步订阅以更新本地缓存'
            else:
                for node in pools.get('main',[]):
                    if node.get('_kind','node')!='node':continue
                    ident=node['_id']
                    if any(runtime_name(role,ident) in loaded for role in policy.ROLES):continue
                    extra.setdefault(ident,node)
            if len(extra)>1500:failure='独立检测最多 1500 个节点，请缩小筛选范围'
        except policy.ConfigError as exc:failure=str(exc)
        status.update(total=len(loaded)+len(extra),chain=len(loaded),independent=len(extra))
        def measure(token,cfg,port=17534,ids=None):
            status['message']='独立检测中' if ids is not None else '正在检测已加载的链路'
            def record(values):
                status['workers']=values['workers']
                if 'sample' in values:
                    name,sample=values['sample']
                    # Stopping the local helper may interrupt an in-flight
                    # request. That failure says nothing about the remote node.
                    if not sample['alive'] and cancelled():return
                    if ids is None:cache['paths'][name]=changed[name]=sample
                    else:cache['independent'][ids[name]]=dict(sample,history=[sample['delay']])
                    status['done']+=1
                    status['ok' if sample['alive'] else 'failed']+=1
                publish(status['done']<=1)
            monitor.retest(token,cfg,workers,record,cancelled,timeout,port,priority)
            publish(True)
        if loaded:measure(active['secret'],active)
        if failure:raise policy.ConfigError(failure)
        if not status['total']:raise policy.ConfigError('请先保存节点或同步订阅')
        if extra and not cancelled():
            status['message']='正在准备独立检测'
            publish(True)
            isolated(svc,main,list(extra.values()),cancelled,measure)
        if not status['error']:
            if status['done']<status['total']:
                reason='达到 5 分钟时限' if time.monotonic()>=deadline else '线路繁忙或运行状态已变化'
                status.update(message=reason+'，已保留完成的结果',error=True)
            else:
                status.update(message='检测完成，%d / %d 可用'%(status['ok'],status['total']),error=not status['ok'])
    except policy.ConfigError as exc:status.update(message=str(exc),error=True)
    except Exception:status.update(message='线路检测未完成，请检查节点和核心状态',error=True)
    status['running']=False
    return status

def online(svc,*args):
    with (svc.RUN/'standalone.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise policy.ConfigError('上一次检测尚未结束，请稍后重试') from None
        return batch(svc,*args)

def run(svc):
    path=svc.RUN/'standalone.json'
    status=json.loads(svc.read(path,'{}'))
    def save(values):
        status.update(values);svc.atomic(path,json.dumps(status,ensure_ascii=False))
    stop=threading.Event()
    def cancel(*args):stop.set()
    signal.signal(signal.SIGTERM,cancel);signal.signal(signal.SIGINT,cancel)
    try:
        settings=svc.settings(False)
        workers=policy.number(settings['main'].get('probe_workers') or 8,1,16,'并发数')
        if any(x.get('.type')=='limit' and policy.flag(x,'enabled',True) and int(x.get('sessions') or 0)>0 for x in settings.values()):workers=1
        save(batch(svc,status['check_id'],settings,workers,save,lambda:stop.is_set() or svc.busy()))
    except policy.ConfigError as exc:save(dict(message=str(exc),error=True,running=False))
    except Exception:save(dict(message='独立检测失败，请检查节点和核心状态',error=True,running=False))
