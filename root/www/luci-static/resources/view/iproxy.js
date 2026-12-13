'use strict';
'require view';
'require rpc';
'require poll';
'require iproxy.configuration as config';
'require iproxy.settings as settings';
'require iproxy.theme as theme';
'require iproxy.privacy as privacy';

/* iProxy. Independent monitors use the ordinary authenticated LuCI view and RPC session. */
var api={};
['status','interfaces','sync','refresh','install','probe','reload','restart','stop','exitip','exitconfirm','selfreport','stack','timing','dnscheck','dnsclear','catalog','logs','standalone_probe','connections'].forEach(function(k){
    api[k]=rpc.declare({object:'iproxy',method:k,params:k==='catalog'?['offset','limit']:k==='exitconfirm'?['challenge']:k==='connections'?['path','query']:k==='dnsclear'?['scope']:[],reject:true});
});
var roles={pre:'前置',main:'主线路',post:'后置落地'};
var paths={
    logo:'M12 2 2 7.4 12 13l10-5.6L12 2z M2 12.4 12 18l10-5.6 M2 17.4 12 23l10-5.6',
    node:'M3 5h18v6H3zM3 15h18v6H3zM6 8h.5M10 8h.5M6 18h.5M10 18h.5',
    chain:'M9 15l6-6M10 6l2-2a5.6 5.6 0 0 1 8 8l-2 2M14 18l-2 2a5.6 5.6 0 1 1-8-8l2-2',
    route:'M9 2h6v5H9zM2 17h6v5H2zM16 17h6v5h-6zM12 7v5M5 17v-5h14v5',
    settings:'M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M7 4h4v4H7zM13 10h4v4h-4zM7 16h4v4H7z',
    shield:'M12 2 3.5 5v6q0 7 8.5 11 8.5-4 8.5-11V5L12 2zM8 12l3 3 5-6',
    clock:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 6v6l4 2',
    globe:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
    device:'M2 3h20v14H2zM7 21h10M12 17v4',
    down:'M12 3v17M5 13l7 7 7-7',up:'M12 21V4M5 11l7-7 7 7',
    refresh:'M20 5v6h-6M4 19v-6h6M4 9a8.4 8.4 0 0 1 16 2M20 15a8.4 8.4 0 0 1-16-2',
    plus:'M12 4v16M4 12h16',close:'M5 5l14 14M5 19 19 5',check:'M4 12l5 5L20 6',
    edit:'M14 5l5 5M4 20l5-1L21 7l-4-4L5 15zM13 21h8',
    pulse:'M2 12h5l3-9 4 18 3-9h5',arrow:'M3 12h17M14 6l6 6-6 6',
    traffic:'M3 19h18M6 15v-5M12 15V4M18 15V7',
    cpu:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3',
    book:'M3 4h18v16H3zM3 9h18M8 9v11M12 13h5M12 16h3',
    auto:'M3 18h3c5 0 7-12 12-12h3m-4-4 4 4-4 4M3 6h3q2 0 4 3m4 6q2 3 4 3h3m-4-4 4 4-4 4',
    play:'M5 3l15 9-15 9z',pause:'M6 4h4v16H6zM14 4h4v16h-4z',
    eye:'M1 12q11-16 22 0-11 16-22 0M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0',hide:'M3 3l18 18M6 6q-4 3-5 6 6 8 14 7M10 5q7-1 13 7l-3 4',
    go:'M14 4h6v6M20 4l-10 10M10 5H4v15h15v-6',
    dns:'M3 6q9-7 18 0v12q-9 7-18 0zM3 6q9 7 18 0M3 12q9 7 18 0',
    pin:'M12 22s-8-8-8-12a8 8 0 1 1 16 0c0 4-8 12-8 12M15 10a3 3 0 1 1-6 0 3 3 0 0 1 6 0'
};
function append(n,parts){
    parts.flat(Infinity).forEach(function(v){if(v!=null && v!==false)n.append(v instanceof Node?v:document.createTextNode(String(v)));});
    return n;
}
function el(tag,cls,...parts){var n=document.createElement(tag);if(cls)n.className=cls;return append(n,parts);}
function box(cls,...parts){return el('div',cls,...parts);}
function span(cls,...parts){return el('span',cls,...parts);}
function svg(tag,attrs,...parts){
    var n=document.createElementNS('http://www.w3.org/2000/svg',tag);
    for(var k in attrs)n.setAttribute(k,attrs[k]);
    return append(n,parts);
}
function icon(k){return svg('svg',{viewBox:'0 0 24 24','class':'ip-icon','aria-hidden':'true'},svg('path',{d:paths[k]}));}
function button(label,sym,fn,cls,mini){
    var b=el('button','ip-btn '+(cls||'')+(mini?' ip-square':''),sym?icon(sym):null,mini?null:label);
    b.type='button';b.title=label;b.setAttribute('aria-label',label);
    b.onclick=fn;return b;
}
function set(n,...parts){n.replaceChildren();return append(n,parts);}
// Reconcile display-only subtrees; keep unchanged nodes, event focus and scroll.
function reconcile(old,next){
    if(old.nodeType!==next.nodeType || old.nodeName!==next.nodeName || old.namespaceURI!==next.namespaceURI){old.replaceWith(next);return next;}
    if(old.nodeType===3){if(old.data!==next.data)old.data=next.data;return old;}
    if(old.nodeType!==1)return old;
    Array.from(old.attributes).forEach(function(a){if(!next.hasAttribute(a.name))old.removeAttribute(a.name);});
    Array.from(next.attributes).forEach(function(a){if(old.getAttribute(a.name)!==a.value)old.setAttribute(a.name,a.value);});
    if(old.onclick||next.onclick)old.onclick=next.onclick;
    reconcileChildren(old,Array.from(next.childNodes));
    return old;
}
function reconcileChildren(parent,children){
    var existing=Array.from(parent.childNodes);
    for(var i=0;i<children.length;i++){
        if(i<existing.length)reconcile(existing[i],children[i]);else parent.appendChild(children[i]);
    }
    for(var j=children.length;j<existing.length;j++)existing[j].remove();
}
function patchDisplay(n,...parts){
    var fragment=document.createDocumentFragment();append(fragment,parts);reconcileChildren(n,Array.from(fragment.childNodes));
}
function textValue(node,value){value=String(value);if(node.textContent!==value)node.textContent=value;}
function attrValue(node,key,value){value=String(value);if(node.getAttribute(key)!==value)node.setAttribute(key,value);}
function number(v){return Number.isFinite(v)?String(v):'—';}
function amount(v,rate){
    if(v==null||!Number.isFinite(+v))return ['—',''];
    var i=0;while(v>=1024&&i<4){v/=1024;i++;}
    return [v.toFixed(i>0?(v<10?2:1):0),['B','KiB','MiB','GiB','TiB'][i]+(rate?'/s':'')];
}
function bytes(v){return amount(v,false).join(' ').trim();}
function value(v,u){return box('ip-value',v,span('ip-unit',u||''));}
function dateTime(ts,short){
    if(!ts)return '—';
    var d=new Date(ts*1000);
    var p=function(i){return String(i).padStart(2,'0');};
    return (short?'':d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' ')+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
}
function flag(o,k,d){return (o[k]==null?d:String(o[k])==='1')||false;}
function stateTag(label,cls){return span('ip-chip '+(cls||''),span('ip-dot'),label);}
function runBadge(app,st){
    var label=app.statusUnknown?'状态未知':st.strict_exit?.blocked?'出口锁定':st.healthy?'运行正常':st.running?(st.checks?.https?.ok===false||st.checks?.dns?.ok===false?'检测异常':'检测中'):st.supervising?'等待核心':'已停止';
    var tone=app.statusUnknown||st.strict_exit?.blocked?'ip-bad':st.healthy?'ip-green':st.supervising?'ip-warn':'';
    var b=el('button','ip-chip ip-state-button '+tone,span('ip-dot'),label);
    b.type='button';b.title='打开 iProxy 总开关设置';b.setAttribute('aria-label',label+' · '+b.title);
    b.onclick=function(){if(app.standaloneKind)openSettingsPage();else edit(app,'basic');};return b;
}
function monitorParam(key){try{return new URL(window.location.href).searchParams.get(key);}catch(_){return null;}}
function monitorURL(kind,settingsPage,inline){
    var u=new URL(window.location.href);
    // The view URL never contains a copied LuCI token or a custom secret.
    u.search='';u.hash='';
    if(kind)u.searchParams.set('iproxy-mini',kind);
    if(settingsPage)u.searchParams.set('iproxy-settings','basic');
    if(inline)u.searchParams.set('iproxy-inline',inline);
    return u.href;
}
function openSettingsPage(){window.open(monitorURL(null,true),'_blank','noopener');}
function cleanMonitorIntent(){
    try{
        var u=new URL(window.location.href);
        u.searchParams.delete('iproxy-settings');u.searchParams.delete('iproxy-inline');
        if(u.href!==window.location.href)window.history.replaceState(window.history.state,'',u.href);
    }catch(_){} // Browser may restrict history in an offline preview.
}
function openDashboard(app){
    if(!app.standaloneKind){try{window.focus();app.root.scrollIntoView?.({block:'start'});}catch(_){}return;}
    try{
        var parent=window.opener;
        if(parent&&!parent.closed){var u=new URL(parent.location.href),target=new URL(monitorURL(null));
            if(u.origin===target.origin&&u.pathname===target.pathname&&!u.searchParams.has('iproxy-mini')){parent.focus();return;}}
    }catch(_){}
    window.open(monitorURL(null),'_blank','noopener');
}

function title(sym,label){return box('ip-label ip-title',icon(sym),label);}
function roleMode(m,r){return m[r+'_mode']||(r==='post'?'fixed':'auto');}
function delayColor(t){return t>0?t<300?'ip-green':t<800?'ip-warn':'ip-bad':'ip-bad';}
function delayTag(t,failed,prefix){return span('ip-pill '+(t>0?delayColor(t):failed?'ip-bad':''),(prefix?prefix+' ':'')+(t>0?t+' ms':failed?'检测失败':'未测'));}
function say(where,msg,kind){set(where,msg?box('ip-alert '+(kind||''),msg):null);}
function wait(ms){return new Promise(function(resolve){window.setTimeout(resolve,ms);});}
function modal(label,sym,cls){
    var body=box('ip-modalbody'),msg=box('ip-msg'),foot=box('ip-modalfoot');
    var close=button('关闭','close',function(){d.close();},'ip-plain',true);
    var d=el('dialog','ip-shell '+(cls||''),box('ip-modalhead',title(sym,label),close),body,msg,foot);
    d.setAttribute('aria-label',label);msg.setAttribute('role','status');
    d.oncancel=function(e){if(d.busy)e.preventDefault();};
    d.onclose=function(){d.remove();};
    document.body.appendChild(d);d.showModal();
    return {d:d,body:body,msg:msg,foot:foot,busy:function(v){
        d.busy=v;body.inert=v;foot.inert=v;close.disabled=v;
    }};
}
async function readCatalog(){
    for(var j=0;j<2;j++){
        var out=[],stamp=null;
        while(true){
            var page=await api.catalog(out.length,100);
            if(!Array.isArray(page.nodes)||page.offset!==out.length)throw new Error('无法读取节点目录');
            if(stamp!==null&&stamp!==page.version)break;
            stamp=page.version;out.push(...page.nodes);
            if(out.length>=page.total)return out;
            if(!page.nodes.length)throw new Error('读取节点目录中断');
        }
    }
    throw new Error('订阅更新中，请重新读取节点。');
}

var trafficSeries=[{key:'proxyDown',label:'中转下载',color:'#4de3b6'},{key:'proxyUp',label:'中转上传',color:'#26a8db'},{key:'directDown',label:'直连下载',color:'#f6ae62'},{key:'directUp',label:'直连上传',color:'#bf94ee'}];
var connectionSeries=[{key:'proxyConnections',label:'中转连接',color:'#4de3b6'},{key:'directConnections',label:'核心直连',color:'#f6ae62'},{key:'forwardFlows',label:'旁路近期流',color:'#bf94ee'}];
// Use CSS-pixel geometry rather than stretching a fixed SVG coordinate system.
function plotSize(node,w,h){
    var r=node?.getBoundingClientRect?.();
    return {w:r&&r.width>0?Math.max(1,Math.round(r.width)):w,h:r&&r.height>0?Math.max(1,Math.round(r.height)):h};
}
function watchWidth(node,fn){
    var Observer=node?.ownerDocument?.defaultView?.ResizeObserver||(typeof ResizeObserver==='function'?ResizeObserver:null);
    if(!Observer||!node)return null;
    var last=-1,ro=new Observer(function(entries){
        var width=Math.round(entries[0]?.contentRect?.width||0);
        if(width>0&&width!==last){last=width;fn();}
    });ro.observe(node);return ro;
}
function niceAxis(max){
    // At least two distinct, human-readable steps, including sub-millisecond values.
    var raw=Math.max(0.001,max||0)/2,exp=Math.floor(Math.log10(raw)),base=Math.pow(10,exp),ratio=raw/base;
    var step=([1,2,2.5,5,10].find(function(n){return n>=ratio;})||10)*base;
    var digits=Math.max(0,-exp+(step/base===2.5?1:0));
    return {max:step*2,labels:[0,step,step*2].map(function(n){return n.toFixed(Math.min(12,digits)).replace(/(\.\d*?[1-9])0+$/,'$1').replace(/\.0+$/,'');})};
}
function createPlot(series,kind){
    var w=720,h=120,samples=[],scale=1,hidden=new Set(),cursor=null,queued=false,pointerX=null;
    var scaleLabel=span('ip-muted ip-plot-scale'),lines=svg('svg',{viewBox:'0 0 '+w+' '+h,preserveAspectRatio:'none',role:'img','aria-label':kind==='flow'?'实时流量趋势':'连接数量趋势'});
    var paths={},dots={},grid=[];
    [0,0.25,0.5,0.75,1].forEach(function(y){var line=svg('line',{x1:0,y1:y*h,x2:w,y2:y*h,stroke:'#354856','stroke-dasharray':y===1?'0':'3 5','vector-effect':'non-scaling-stroke'});grid.push(line);lines.append(line);});
    series.forEach(function(s){var p=svg('path',{d:'',fill:'none',stroke:s.color,'stroke-linejoin':'round','stroke-width':'2.2','vector-effect':'non-scaling-stroke'});paths[s.key]=p;lines.append(p);});
    series.forEach(function(s){dots[s.key]=svg('circle',{r:2.8,fill:s.color,visibility:'hidden'});lines.append(dots[s.key]);});
    var mark=svg('line',{x1:0,x2:0,y1:0,y2:h,stroke:'#cbd5e1','stroke-dasharray':'3 3',visibility:'hidden','pointer-events':'none','vector-effect':'non-scaling-stroke'});lines.append(mark);
    var tip=box('ip-plot-tip');tip.hidden=true;
    var empty=box('ip-plot-empty ip-muted','等待有效采样');
    var root=box('ip-plot',scaleLabel,lines,empty,box('ip-axis',['2 分钟前','90 秒','60 秒','30 秒','现在'].map(function(t){return span('',t);})),tip);
    function x(p){return Math.max(0,Math.min(w,w*(1-(samples[samples.length-1].time-p.time)/120000)));}
    function hover(){
        if(cursor===null||!samples.length){if(!tip.hidden)tip.hidden=true;return attrValue(mark,'visibility','hidden');}
        var nearest=samples.reduce(function(a,b){return Math.abs(x(a)-cursor*w)<=Math.abs(x(b)-cursor*w)?a:b;});
        mark.setAttribute('x1',x(nearest));mark.setAttribute('x2',x(nearest));mark.setAttribute('visibility','visible');
        patchDisplay(tip,box('ip-label',dateTime(nearest.time/1000,true)),series.filter(function(s){return !hidden.has(s.key);}).map(function(s){return box('ip-tip-row',span('',s.label),span('',Number.isFinite(nearest[s.key])?(kind==='flow'?amount(nearest[s.key],true).join(' '):String(nearest[s.key])+' 个'):'—'));}));
        tip.hidden=false;tip.style.left=Math.max(0,Math.min(root.clientWidth-tip.offsetWidth,lines.clientWidth*cursor+8))+'px';
    }
    lines.addEventListener('pointermove',function(e){
        pointerX=e.clientX;
        if(queued)return;
        queued=true;
        requestAnimationFrame(function(){
            queued=false;if(pointerX===null)return;
            var r=lines.getBoundingClientRect();
            cursor=Math.max(0,Math.min(1,(pointerX-r.left)/Math.max(1,r.width)));hover();
        });
    });
    lines.addEventListener('pointerleave',function(){pointerX=cursor=null;hover();});
    function update(next,off,size){
        samples=next;hidden=off;
        // ResizeObserver already has layout geometry. Reading the box again
        // after writing traffic counters forces layout on each sample.
        if(!observer)size=plotSize(lines,w,h);
        if(size&&size.w>0&&size.h>0&&(size.w!==w||size.h!==h)){
            w=size.w;h=size.h;
            lines.setAttribute('viewBox','0 0 '+w+' '+h);
            grid.forEach(function(line,i){line.setAttribute('x2',w);line.setAttribute('y1',i*h/4);line.setAttribute('y2',i*h/4);});mark.setAttribute('y2',h);
        }
        var active=series.filter(function(s){return !hidden.has(s.key);});
        scale=Math.max(1,...samples.flatMap(function(p){return active.map(function(s){return Number.isFinite(p[s.key])?p[s.key]:0;});}));
        textValue(scaleLabel,kind==='flow'?amount(scale,true).join(' '):Math.ceil(scale)+' 个');
        var hasData=false;
        series.forEach(function(s){
            var path='',pen=false,last=null;
            if(!hidden.has(s.key))samples.forEach(function(p){
                if(!Number.isFinite(p[s.key])){pen=false;return;}
                var y=h-3-(h-10)*p[s.key]/scale;
                var xx=Math.max(3,Math.min(w-3,x(p)));
                path+=(pen?' L':' M')+xx.toFixed(2)+' '+y.toFixed(2);pen=true;last=[xx,y];hasData=true;
            });
            if(paths[s.key].getAttribute('d')!==path)paths[s.key].setAttribute('d',path);
            attrValue(dots[s.key],'visibility',last?'visible':'hidden');
            if(last){attrValue(dots[s.key],'cx',last[0]);attrValue(dots[s.key],'cy',last[1]);}
        });if(empty.hidden!==hasData)empty.hidden=hasData;textValue(empty,active.length?'等待有效采样':'所有曲线已隐藏');hover();
    }
    var observer=typeof ResizeObserver==='function'?new ResizeObserver(function(entries){
        var r=entries[0].contentRect;update(samples,hidden,{w:Math.round(r.width),h:Math.round(r.height)});
    }):null;
    if(observer)observer.observe(lines);
    return {root:root,update:update,destroy:function(){observer?.disconnect();}};
}
function counter(k,v,unit,sym){
    return box('ip-counter',box('ip-key',sym&&icon(sym),k),value(typeof v==='string'?v:number(v),unit));
}
var intervals=[1,2,5,10,30];
function intervalChoice(){
    try{
        var saved=Number(window.localStorage.getItem('iproxy.sample.seconds'));
        if(intervals.includes(saved))return saved;
    }catch(_){}
    return 2;
}
function stopSamples(app){
    if(app.sampleFn)poll.remove(app.sampleFn);
    if(app.sampleTimer!=null){window.clearInterval(app.sampleTimer);app.sampleTimer=null;}
    if(app.externalTimer!=null){try{app.timerWindow.clearInterval(app.externalTimer);}catch(_){}app.externalTimer=null;app.timerWindow=null;}
}
function externalWindows(app){return Object.values(app.minis||{}).filter(function(m){return m.external&&!m.external.closed;});}
function visibleMonitor(m){try{return !m.external.document.hidden;}catch(_){return false;}}
function visible(app){return !document.hidden||externalWindows(app).some(visibleMonitor);}
function startSamples(app){
    stopSamples(app);
    var external=externalWindows(app),owner=external.find(visibleMonitor)||external[0];
    var seconds=app.watchTask?Math.min(2,app.interval):app.interval;
    app.sampleFn=function(){
        if(!app.root.isConnected){if(app.attached){app.connectionDialog?.d.close();app.dnsCacheDialog?.d.close();clearDetails(app);stopSamples(app);disposeMinis(app);app.dnsResize?.disconnect();Object.values(app.live?.plots||{}).forEach(function(p){p.destroy();});}return;}
        app.attached=true;
        sweepPopups(app);
        var closed=Object.values(app.minis||{}).filter(function(m){return m.external?.closed;});
        if(closed.length){closed.forEach(function(m){returnMini(app,m,false);});return;}
        if(visible(app))return refresh(app);
    };
    if(owner){
        try{app.timerWindow=owner.external;app.externalTimer=owner.external.setInterval(app.sampleFn,seconds*1000);return;}
        catch(_){app.externalTimer=null;app.timerWindow=null;}
    }
    poll.add(app.sampleFn,seconds);
}
function boundedStatus(){
    // LuCI RPC already has a transport deadline; also recover a wedged UI promise.
    // A late response is ignored and cannot overwrite a newer sample.
    var timer;
    return Promise.race([Promise.resolve().then(function(){return api.status();}),new Promise(function(_,reject){timer=window.setTimeout(function(){reject(new Error('status deadline'));},20000);})]).finally(function(){window.clearTimeout(timer);});
}
function hiddenChoice(){try{return window.localStorage.getItem('iproxy.hide.ip')==='1';}catch(_){return false;}}
function toggleHidden(app){app.hidden=!app.hidden;try{window.localStorage.setItem('iproxy.hide.ip',app.hidden?'1':'0');}catch(_){}if(app.standaloneKind)paintMinis(app);else paintIPs(app);}
function listenInterval(app,apply){
    if(app.intervalListener)return;
    app.intervalListener=function(e){
        if(e.key==='iproxy.hide.ip'){app.hidden=e.newValue==='1';if(app.standaloneKind)paintMinis(app);else paintIPs(app);return;}
        if(e.key!=='iproxy.sample.seconds')return;
        var v=Number(e.newValue);if(!intervals.includes(v)||v===app.interval)return;
        app.interval=v;app.root?.querySelectorAll('.ip-sample-select').forEach(function(s){s.value=String(v);});apply();
    };
    window.addEventListener?.('storage',app.intervalListener);
}
function sampleChoice(app){
    var sel=el('select','ip-sample-select');
    sel.setAttribute('aria-label','采样间隔');
    intervals.forEach(function(i){sel.append(new Option(i+' 秒',String(i)));});
    sel.value=String(app.interval);
    sel.title='主界面与所有小窗共用。间隔越长，越容易错过瞬时峰值。';
    sel.onchange=function(){
        var v=Number(sel.value);
        if(!intervals.includes(v)||v===app.interval){sel.value=String(app.interval);return;}
        app.interval=v;
        try{window.localStorage.setItem('iproxy.sample.seconds',String(v));}catch(_){}
        if(app.standaloneKind){startStandaloneSamples(app);refreshStandalone(app);}else {startSamples(app);refresh(app);}
    };
    return el('label','ip-key ip-sample-field','采样间隔',sel);
}

/* In-page monitors share the dashboard's samples, privacy switch and refresh loop. */
paths.mini='M3 4h18v16H3zM11 11h7v6h-7z';
paths.miniFold='M5 9l7 7 7-7';
paths.detach='M3 5h13v14H3zM12 3h9v9h-9zM15 8l6-5';
paths.pip='M2 4h20v16H2zM12 12h8v6h-8z';
paths.attach='M4 4h16v16H4zM16 8l-8 8m0-6v6h6';
var miniKinds={flow:['实时流量','pulse',204],conn:['实时连接','chain',204],exit:['出口状态','globe',226],dns:['DNS 质量','dns',218],all:['综合监控','traffic',500]};
function canPiP(){return window.isSecureContext===true&&typeof window.documentPictureInPicture?.requestWindow==='function';}
function disposeMinis(app){
    Object.values(app.minis||{}).forEach(function(m){m.close(true);});
}
function noticeMini(m,text){textValue(m.notice,text);m.notice.hidden=!text;}
function returnMini(app,m,focus){
    var child=m.external;m.external=null;m.mode='inline';
    if(m.closed)return;
    app.root.append(m.win);m.win.classList.remove('ip-mini-detached');
    m.detach.title='弹出独立浏览器窗口';m.detach.setAttribute('aria-label',m.detach.title);m.detach.querySelector('path')?.setAttribute('d',paths.detach);noticeMini(m,'');
    m.pip.hidden=!canPiP();m.pip.disabled=false;m.fold.hidden=false;
    m.resize?.disconnect();m.resize=watchWidth(m.body,function(){paintMinis(app);});
    arrangeMinis(app);paintMinis(app);startSamples(app);
    if(child&&!child.closed){try{child.close();}catch(_){}}
    if(focus)m.detach.focus({preventScroll:true});
}
function mountMiniWindow(app,m,child,mode){
    if(m.closed||!app.root.isConnected){child.close();return;}
    var doc=child.document;
    doc.title='iProxy · '+miniKinds[m.kind][0];
    if(doc.documentElement)doc.documentElement.lang='zh-CN';
    var style=doc.createElement('style');style.textContent=theme.css+'\nhtml,body{margin:0;padding:0;background:#142321;min-width:0}';
    doc.head.appendChild(style);
    var host=doc.createElement('main');host.className='ip-shell ip-mini-window';doc.body.replaceChildren(host);
    m.external=child;m.mode=mode;m.setFold(false);m.resize?.disconnect();
    host.appendChild(m.win);m.win.classList.add('ip-mini-detached');
    m.detach.title='返回网页内悬浮';m.detach.setAttribute('aria-label',m.detach.title);m.detach.querySelector('path')?.setAttribute('d',paths.attach);
    m.pip.hidden=true;m.fold.hidden=true;noticeMini(m,'');
    m.resize=watchWidth(m.body,function(){paintMinis(app);});
    child.addEventListener('pagehide',function(){if(m.external===child&&!m.closed)returnMini(app,m,false);},{once:true});
    child.document.addEventListener('visibilitychange',function(){if(m.external===child)startSamples(app);});
    arrangeMinis(app);paintMinis(app);startSamples(app);
    try{child.focus();}catch(_){}
}
function popupFor(app,kind){var child=app.popups?.[kind];return child&&!child.closed?child:null;}
function sweepPopups(app){
    Object.keys(app.popups||{}).forEach(function(kind){
        if(popupFor(app,kind))return;
        delete app.popups[kind];
        if(app.root.isConnected&&!app.minis?.[kind])openMini(app,kind);
    });
}
function detachMini(app,m){
    if(m.external){returnMini(app,m,true);return;}
    if(m.opening)return;
    var child;
    try{
        child=window.open(monitorURL(m.kind),'_blank','popup,width=410,height='+Math.max(285,miniKinds[m.kind][2]+92)+',resizable=yes');
        if(!child||child.closed)throw new Error('blocked');
        if(!app.popups)app.popups={};app.popups[m.kind]=child;
        m.close(true);app.root.querySelector('.ip-mini-launch-'+m.kind)?.setAttribute('aria-pressed','true');
        try{child.focus();}catch(_){}
    }catch(_){if(child&&!child.closed)try{child.close();}catch(_){}noticeMini(m,'浏览器阻止弹窗，请允许此管理站点弹出窗口。');}
}
function returnStandalone(kind){
    // Return only a non-sensitive navigation intent; verify origin and window identity.
    var parent=window.opener;
    if(!parent||parent.closed){window.location.assign(monitorURL(null,false,kind));return;}
    var done=false,timer;
    function ack(e){
        if(e.source!==parent||e.origin!==window.location.origin||e.data?.type!=='iproxy-return-ack'||e.data.kind!==kind)return;
        done=true;window.clearTimeout(timer);window.removeEventListener('message',ack);window.close();
    }
    window.addEventListener('message',ack);
    timer=window.setTimeout(function(){window.removeEventListener('message',ack);if(!done)window.location.assign(monitorURL(null,false,kind));},700);
    try{parent.postMessage({type:'iproxy-return',kind:kind},window.location.origin);}catch(_){window.clearTimeout(timer);window.removeEventListener('message',ack);window.location.assign(monitorURL(null,false,kind));}
}
async function pipMini(app,m){
    if(!canPiP()||m.opening||m.external)return;
    if(externalWindows(app).some(function(x){return x.mode==='pip';})){noticeMini(m,'画中画每页仅支持一个，请先关闭已有画中画。');return;}
    m.opening=true;m.pip.disabled=true;
    var child;
    try{child=await window.documentPictureInPicture.requestWindow({width:400,height:Math.max(210,miniKinds[m.kind][2]+16)});
        mountMiniWindow(app,m,child,'pip');
    }catch(_){if(child&&!child.closed)try{child.close();}catch(_){}if(!m.closed)noticeMini(m,'画中画不可用，请使用普通独立窗口。');}
    finally{m.opening=false;m.pip.disabled=false;}
}

function miniLaunch(app,kind){
    var label=miniKinds[kind][0]+'小窗';
    var b=button(kind==='all'?'综合小窗':'小窗','mini',function(){
        if(popupFor(app,kind)){try{popupFor(app,kind).focus();}catch(_){}return;}
        if(app.minis?.[kind]?.external){var m=app.minis[kind];if(m.external.closed)returnMini(app,m,false);else try{m.external.focus();}catch(_){}}
        else if(app.minis?.[kind])app.minis[kind].close();
        else openMini(app,kind);
    },'ip-mini-launch ip-mini-launch-'+kind);
    b.title=label;b.setAttribute('aria-label',label);
    b.setAttribute('aria-pressed',String(!!app.minis?.[kind]||!!popupFor(app,kind)));
    return b;
}
function arrangeMinis(app){
    var y=14;
    var stack=Object.values(app.minis).filter(function(m){return !m.moved&&!m.external;}).reverse();
    stack.forEach(function(m,i){
        var lowest=8+46*(stack.length-1-i);
        m.win.style.setProperty('--mini-y','max('+lowest+'px, var(--mini-vh) - '+y+'px - var(--mini-h))');
        y+=m.folded?54:miniKinds[m.kind][2]+10;
    });
}
function openMini(app,kind){
    if(!app.root)return;
    var name=miniKinds[kind][0],short=span('ip-mini-brief'),stamp=span('ip-mini-stamp');
    var handle=box('ip-mini-drag',icon(miniKinds[kind][1]),span('ip-mini-name',name),stamp,short);
    handle.tabIndex=0;handle.setAttribute('role','group');
    handle.title='拖动或用方向键移动，Home 归位，Esc 关闭';
    handle.setAttribute('aria-label',name+'，'+handle.title);
    var fold=button('收起'+name,'miniFold',function(){setFold(!m.folded);},'ip-plain',true);
    var close=button('关闭'+name,'close',dismiss,'ip-plain',true);
    var detach=button('弹出独立浏览器窗口','detach',function(){detachMini(app,m);},'ip-plain',true);
    var pip=button('浏览器画中画','pip',function(){pipMini(app,m);},'ip-plain',true);pip.hidden=!canPiP();
    var notice=box('ip-mini-notice');notice.hidden=true;notice.setAttribute('role','status');
    var dashboard=button('打开主面板','go',function(){openDashboard(app);},'ip-plain',true);
    var body=box('ip-mini-body'),win=box('ip-mini ip-mini-'+kind,box('ip-mini-head',handle,dashboard,fold,detach,pip,close),body,notice);
    win.setAttribute('role','region');win.setAttribute('aria-label',name);
    var m={kind:kind,win:win,body:body,short:short,stamp:stamp,close:dismiss,setFold:setFold,detach:detach,pip:pip,fold:fold,notice:notice,mode:'inline'},drag=null;
    if(!app.minis)app.minis={};
    app.minis[kind]=m;
    function launcher(){return app.root.querySelector('.ip-mini-launch-'+kind);}
    function dismiss(dispose){
        if(m.closed)return;m.closed=true;m.resize?.disconnect();
        var child=m.external;m.external=null;
        win.remove();delete app.minis[kind];arrangeMinis(app);
        if(child&&!child.closed){try{child.close();}catch(_){}}
        if(child&&dispose!==true)startSamples(app);
        var b=launcher();if(b){b.setAttribute('aria-pressed','false');if(dispose!==true)b.focus({preventScroll:true});}
    }
    function setFold(v){
        m.folded=v;win.classList.toggle('ip-folded',v);body.hidden=v;
        fold.title=(v?'展开':'收起')+name;
        fold.setAttribute('aria-label',fold.title);fold.setAttribute('aria-expanded',String(!v));
        arrangeMinis(app);if(!v)paintMinis(app);
    }
    function front(){Object.values(app.minis).forEach(function(n){n.win.classList.toggle('ip-mini-front',n===m);});}
    function move(x,y){
        if(!m.moved){m.moved=true;arrangeMinis(app);}
        win.style.setProperty('--mini-x',Math.round(x)+'px');
        win.style.setProperty('--mini-y',Math.round(y)+'px');
    }
    win.addEventListener('pointerdown',front);win.addEventListener('focusin',front);
    win.addEventListener('keydown',function(e){
        if(e.key==='Escape'){e.preventDefault();e.stopPropagation();dismiss();return;}
        if(e.target!==handle||m.external)return;
        if(e.key==='Home'){e.preventDefault();m.moved=false;win.style.setProperty('--mini-x','');arrangeMinis(app);return;}
        var delta={ArrowUp:[0,-1],ArrowDown:[0,1],ArrowLeft:[-1,0],ArrowRight:[1,0]}[e.key];
        if(!delta)return;
        e.preventDefault();var r=win.getBoundingClientRect(),step=e.shiftKey?40:10;
        move(r.left+delta[0]*step,r.top+delta[1]*step);
    });
    handle.addEventListener('pointerdown',function(e){
        if(m.external||e.button!==0||e.isPrimary===false||!handle.setPointerCapture)return;
        var r=win.getBoundingClientRect();handle.setPointerCapture(e.pointerId);
        drag={id:e.pointerId,x:e.clientX-r.left,y:e.clientY-r.top};
    });
    handle.addEventListener('pointermove',function(e){
        if(drag&&drag.id===e.pointerId)move(e.clientX-drag.x,e.clientY-drag.y);
    });
    ['lostpointercapture','pointercancel','pointerup'].forEach(function(type){
        handle.addEventListener(type,function(){drag=null;});
    });
    app.root.append(win);launcher()?.setAttribute('aria-pressed','true');
    setFold(false);front();m.resize=watchWidth(body,function(){paintMinis(app);});handle.focus({preventScroll:true});
}
function miniTrend(samples,series,previous,cls){
    var size=plotSize(previous,300,35),w=size.w,h=size.h;
    var svgPlot=svg('svg',{viewBox:'0 0 '+w+' '+h,'class':cls||'ip-mini-trend','aria-hidden':'true'});
    var last=samples[samples.length-1]?.time;
    var max=1;
    samples.forEach(function(p){series.forEach(function(s){if(Number.isFinite(p[s.key]))max=Math.max(max,p[s.key]);});});
    svgPlot.append(svg('line',{x1:0,y1:h-3,x2:w,y2:h-3,stroke:'var(--line)','vector-effect':'non-scaling-stroke'}));
    series.forEach(function(s){
        var d='',pen=false;
        samples.forEach(function(p){
            var v=p[s.key];
            if(!Number.isFinite(p.time)||!Number.isFinite(v)||v<0){pen=false;return;}
            var x=Math.max(0,w*(1-(last-p.time)/120000)),y=h-3-(h-6)*v/max;
            d+=(pen?'L':'M')+x.toFixed(1)+' '+y.toFixed(1)+(pen?'':'h.1');pen=true;
        });
        svgPlot.append(svg('path',{d:d,stroke:s.color,'stroke-width':1.7,'vector-effect':'non-scaling-stroke','stroke-linecap':'round','stroke-linejoin':'round',fill:'none'}));
    });
    return svgPlot;
}
// Total is the sum of the same non-overlapping sampled classes shown below.
// Never substitute zero for an unavailable component or call recent flows threads.
function knownSum(a,b){return Number.isFinite(a)&&Number.isFinite(b)?a+b:null;}
function sampledTotals(st,p){
    var t=st.traffic||{};
    return {down:knownSum(p.proxyDown,p.directDown),up:knownSum(p.proxyUp,p.directUp),
        connections:knownSum(t.connections,p.forwardFlows),threads:t.threads};
}
function miniExitAction(app){
    var pending=!!app.exitWait||!!app.st.exit_ip?.pending;
    var b=button(pending?'检测中':'检测 IP','refresh',function(){return requestMiniExit(app);},'ip-on ip-mini-detect');
    b.disabled=!!app.readonly||!!app.statusUnknown||!app.st.running||pending||(!app.st.healthy&&!app.st.strict_exit?.enabled);
    return b;
}
function miniExitHeading(app,address,blocked){
    return box('ip-mini-exit-head',box('ip-mini-address'+(blocked?' ip-bad':''),address),miniExitAction(app));
}
function miniExitFeedback(app){
    var n=box('ip-mini-exit-feedback ip-muted',app.miniExitMessage||'');
    n.setAttribute('role','status');n.hidden=!app.miniExitMessage;return n;
}
function miniTotals(rows){
    return box('ip-mini-grid ip-mini-total-grid',rows.map(function(r){
        return box('ip-mini-total',span('ip-mini-total-label',r[0]),span('ip-mini-total-value '+(r[2]||''),r[1]));
    }));
}
async function requestMiniExit(app){
    if(app.readonly||app.statusUnknown||app.exitWait||!app.st.running||(!app.st.healthy&&!app.st.strict_exit?.enabled))return;
    var x=app.st.exit_ip,job=app.exitWait={previous:x?.check_id};
    function redraw(){app.autoExitKey=null;applyAutoExit(app,app.st);if(app.standaloneKind)paintMinis(app);else {paintIPs(app);guardNotice(app);}}
    app.miniExitMessage='正在提交检测…';redraw();
    try{
        var result=x?.pending?x:await api.exitip();
        if(app.exitWait!==job)return;
        if(!result?.pending){app.miniExitMessage=result?.message||'未能提交检测';return;}
        if(app.polling)await app.polling;
        if(app.exitWait!==job)return;
        if(result.previous_id!==undefined)job.previous=result.previous_id;
        job.accepted=true;app.miniExitMessage='等待后台结果…';
        // A manual request temporarily obtains fresh status independent of the
        // selected display interval; all reads use the normal serialized sampler.
        for(var i=0;i<20&&app.exitWait===job&&app.root.isConnected;i++){
            if(i)await wait(i<=2?1000:2000);
            if(app.exitWait!==job||!app.root.isConnected||!visible(app))break;
            if(app.standaloneKind)await refreshStandalone(app);else await refresh(app,false);
        }
        app.miniExitMessage=app.exitWait===job?'等待后台检测结果':(app.st.exit_ip?.ok?'检测完成':app.st.exit_ip?.message||'检测已结束');
    }catch(_){app.miniExitMessage='检测请求未确认，请重试。';}
    finally{if(app.exitWait===job)app.exitWait=null;redraw();}
}
function paintMinis(app){
    if(!app.minis)return;
    var st=app.st||{},off=app.statusUnknown||typeof st.running!=='boolean'?'状态未知':!st.running?'核心已停止':'';
    Object.keys(app.minis).forEach(function(kind){
        var m=app.minis[kind],series=kind==='flow'?trafficSeries:connectionSeries;
        if(off){
            textValue(m.short,off);textValue(m.stamp,off);
            patchDisplay(m.body,box('ip-mini-idle',icon('pause'),off));return;
        }
        if(kind==='dns'||kind==='all'){
            var q=st.dns_quality||{},a=app.samples||[],p=a[a.length-1]||{},t=st.traffic||{};
            textValue(m.stamp,(app.interval||2)+' 秒采样');
            textValue(m.short,'DNS P50 '+dnsMs(q.p50_ms)+' · 失败 '+dnsPct(q.failure_pct));
            var dnsCells=[['平均解析',dnsMs(q.mean_ms)],['P50',dnsMs(q.p50_ms)],['P95',dnsMs(q.p95_ms)],['抖动',dnsMs(q.jitter_ms)],['失败率',dnsPct(q.failure_pct)],['超时率',dnsPct(q.timeout_pct)]];
            function cells(rows){return box('ip-mini-grid',rows.map(function(r){return box('ip-mini-cell',span('',r[0]),span('',r[1]));}));}
            var summary=box('ip-mini-dns-summary',cells(dnsCells),dnsTrend(q.samples,m.body.querySelector('.ip-dns-trend'),true));
            if(kind==='dns'){patchDisplay(m.body,summary,box('ip-mini-caption','健康探测 · '+(q.count||0)+' 次'));return;}
            var geo=app.ips?.[1]?.geo,lat=st.request_latency||{},tot=sampledTotals(st,p);
            patchDisplay(m.body,miniExitHeading(app,geo?.ip?(app.hidden?'IP 已隐藏':geo.ip):app.ips?.[1]?.message||'出口 IP 未检测',st.strict_exit?.blocked),box('ip-mini-place',st.strict_exit?.blocked?'严格出口锁定 · '+strictReason(app):geo?(app.hidden?'位置已隐藏':locationName(geo)):st.healthy?'出口正常':'出口未就绪'),miniExitFeedback(app),
                cells([['线路总延迟（TTFB）',dnsMs(lat.ttfb_ms)],['HTTPS 204',dnsMs(lat.https_ms)]]),
                box('ip-mini-caption',lat.stamp?'最近成功探测 '+dateTime(lat.stamp,true):'等待完整链路探测'),' ',box('ip-mini-caption','已连接 ',clockNode(app,'connected')),
                app.ips?.[1]?.retry_at?box('ip-mini-caption ip-warn',clockNode(app,'retry')):null,
                miniTotals([['总下载（已采集）',amount(tot.down,true).join(' '),'ip-green'],['总上传（已采集）',amount(tot.up,true).join(' '),'ip-blue']]),
                cells(trafficSeries.map(function(s){return [s.label,amount(p[s.key],true).join(' ')];})),miniTrend(a,trafficSeries,m.body.querySelector('.ip-mini-trend')),
                miniTotals([['总连接（估算）',number(tot.connections)],['核心总线程',number(tot.threads)]]),cells(connectionSeries.map(function(s){return [s.label,number(p[s.key])];})),
                miniTrend(a,connectionSeries,m.body.querySelector('.ip-mini-conn-trend'),'ip-mini-trend ip-mini-conn-trend'),box('ip-mini-section','DNS 质量'),summary);return;
        }
        if(kind==='exit'){
            var geo=app.ips?.[1]?.geo,report=app.report||{},checks=st.checks||{};
            var status=st.strict_exit?.blocked?'锁定':st.healthy?'正常':checks.https?.ok===false||checks.dns?.ok===false?'异常':'检测中';
            var score=Number.isFinite(report.score)?report.score+'%':'—';
            var cover=Number.isFinite(report.coverage)?report.coverage+'%':'—';
            function test(k,label){
                var c=checks[k]||{};
                return span(c.ok===true?'ip-green':c.ok===false?'ip-bad':'',label+' '+(c.ok===true?(Number.isFinite(c.ms)?c.ms+' ms':'正常'):c.ok===false?'异常':'—'));
            }
            textValue(m.short,'出口'+status+' · 一致性 '+score);
            textValue(m.stamp,status);
            patchDisplay(m.body,
                miniExitHeading(app,geo?.ip?(app.hidden?'IP 已隐藏':geo.ip):app.ips?.[1]?.pending?'正在检测…':'出口 IP 未检测',st.strict_exit?.blocked),
                box('ip-mini-place',st.strict_exit?.blocked?'严格出口锁定 · '+strictReason(app):geo?(app.hidden?'位置已隐藏':locationName(geo)):app.ips?.[1]?.message||'等待公网出口检测'),miniExitFeedback(app),
                box('ip-mini-pair',test('https','HTTPS'),test('dns','DNS')),
                box('ip-mini-pair',span('','线路总延迟 '+dnsMs(st.request_latency?.ttfb_ms)),span('ip-muted',st.request_latency?.stamp?dateTime(st.request_latency.stamp,true):'等待探测')),box('ip-mini-caption','已连接 ',clockNode(app,'connected')),
                app.ips?.[1]?.retry_at?box('ip-mini-caption ip-warn',clockNode(app,'retry')):null,
                box('ip-mini-pair',span('','一致性 '+score),span('','覆盖 '+cover)),
                box('ip-mini-pair ip-mini-dnsquality',span('','DNS P50 '+dnsMs(st.dns_quality?.p50_ms)),span('','失败率 '+dnsPct(st.dns_quality?.failure_pct))));
            return;
        }
        var a=app.samples||[],p=a[a.length-1]||{},t=st.traffic||{},flow=kind==='flow';
        function rate(v){return amount(v,true).join(' ').trim();}
        textValue(m.stamp,(app.interval||2)+' 秒采样');
        textValue(m.short,flow?'中转 ↓'+rate(p.proxyDown)+' ↑'+rate(p.proxyUp):
            '核心 '+number(t.connections)+' · 中转 '+number(p.proxyConnections)+' · 线程 '+number(t.threads));
        if(m.folded)return;
        var cells=series.map(function(s){
            var value=span('',flow?rate(p[s.key]):number(p[s.key]));
            value.setAttribute('style','color:'+s.color);
            return box('ip-mini-cell',span('',s.label),value);
        });
        var tot=sampledTotals(st,p);
        var totals=flow?miniTotals([['总下载（已采集）',rate(tot.down),'ip-green'],['总上传（已采集）',rate(tot.up),'ip-blue']]):miniTotals([['总连接（估算）',number(tot.connections)],['核心总线程',number(tot.threads)]]);
        patchDisplay(m.body,totals,box('ip-mini-grid',cells),miniTrend(a,series,m.body.querySelector('.ip-mini-trend')),
            box('ip-mini-caption',flow?'近 2 分钟':'近 2 分钟 · 旁路为近 60 秒观测值'));
    });
}

function recordSample(app,sample){
    var a=app.samples||[],now=sample.time;if(a.length&&now<a[a.length-1].time)a=[];
    if(!trafficSeries.concat(connectionSeries).some(function(s){return Number.isFinite(sample[s.key]);}))return;
    if(a.length&&now-a[a.length-1].time<800){var prev=a.pop();sample=Object.assign({},prev,Object.fromEntries(Object.entries(sample).filter(function(kv){return kv[1]!=null;})));}
    a.push(sample);app.samples=a.filter(function(p){return p.time>=now-120000;}).slice(-130);
}
function monitorSample(st){
    var t=st.traffic||{},c=t.categories||{},p=c.proxy||{},d=c.direct||{},f=t.forward||{};
    var sum=function(a,b){return Number.isFinite(a)&&Number.isFinite(b)?a+b:null;};
    return {time:Date.now(),proxyDown:p.down,proxyUp:p.up,directDown:f.available?(c.direct?sum(d.down,f.down):f.down):d.down,directUp:f.available?(c.direct?sum(d.up,f.up):f.up):d.up,
        proxyConnections:p.connections,directConnections:d.connections,forwardFlows:f.flows};
}
// Connection metadata is fetched only while this admin dialog is open. Rates
// are two-snapshot deltas, not guesses from cumulative transfer or recent flows.
function showConnections(app){
    if(app.readonly)return;
    if(app.connectionDialog?.d.open)return;
    var m=modal('实时连接明细','chain','ip-connections-dialog');
    var filter=el('select','ip-entry'),search=el('input','ip-entry'),summary=box('ip-muted ip-conn-summary'),content=box('ip-conn-scroll');
    filter.setAttribute('aria-label','连接路径筛选');
    [['all','全部连接'],['proxy','中转'],['direct','直连'],['other','未分类']].forEach(function(x){filter.append(new Option(x[1],x[0]));});
    search.type='search';search.placeholder='域名、IP、设备、规则…';search.maxLength=128;search.setAttribute('aria-label','搜索连接');search.autocomplete='off';
    var previous=null,loading=false,wanted=false,last=-Infinity,version=0,closed=false;
    var roles={PRE:'前置',MAIN:'中转',POST:'落地',MEDIA:'流媒体'};
    var labels={direct:'直连',proxy:'中转',other:'未分类'};
    var formatRate=function(v){return amount(v,true).join(' ').trim();};
    function endpoint(ip,port){return (ip?(ip.includes(':')?'['+ip+']':ip):'—')+(port?':'+port:'');}
    function invalidate(){version++;previous=null;set(content,box('ip-muted ip-conn-empty','等待新采样…'));textValue(summary,'等待采集');}
    function draw(data){
        var history=previous&&previous.run===data.run&&data.sample>previous.sample&&data.sample-previous.sample<=15?previous:null;
        var old=history?history.rows:new Map(),dt=history?data.sample-history.sample:0,next=new Map();
        var rows=data.rows.map(function(r){
            var u=null,d=null;
            if(r.scope==='core'&&r.id&&Number.isFinite(r.up)&&Number.isFinite(r.down)){
                var prior=old.get(r.id);next.set(r.id,r);
                if(prior&&prior.kind===r.kind&&prior.start===r.start&&r.up>=prior.up&&r.down>=prior.down&&dt>0){u=(r.up-prior.up)/dt;d=(r.down-prior.down)/dt;}
            }
            return {r:r,u:u,d:d};
        });
        previous={run:data.run,sample:data.sample,rows:next};
        rows.sort(function(a,b){return ((b.u||0)+(b.d||0))-((a.u||0)+(a.d||0))||((b.r.up||0)+(b.r.down||0))-((a.r.up||0)+(a.r.down||0));});
        var t=el('table','ip-conn-table'),head=el('thead','',el('tr','',['目标 / 来源','协议 / 规则','路径','下载 / 上传','累计下载 / 上传'].map(function(x){return el('th','',x);}))),body=el('tbody','');
        rows.forEach(function(row){
            var r=row.r,bypass=r.scope==='bypass',route=(r.route||[]).map(function(v){return roles[v]||'';}).filter(Boolean).join(' / '),dialer=(r.configured_dialer||[]).map(function(v){return roles[v]||'';}).filter(Boolean).join(' / ');
            body.append(el('tr','',el('td','',box('ip-conn-target',r.host||endpoint(r.target,r.target_port)),r.host?box('ip-muted',endpoint(r.target,r.target_port)):null,box('ip-muted','来源 '+endpoint(r.source,r.source_port))),
                el('td','',span('ip-pill',(r.network||'—').toUpperCase()),box('ip-conn-wrap',bypass?'旁路观测':r.rule||'未返回规则'),r.payload?box('ip-muted ip-conn-wrap',r.payload):null),
                el('td','',span('ip-pill '+(r.kind==='direct'?'ip-green':r.kind==='proxy'?'ip-blue':'ip-warn'),labels[r.kind]||'未分类'),box('ip-muted',bypass?'系统旁路（近期）':'核心连接'),route?box('ip-conn-wrap',route):null,dialer?box('ip-muted ip-conn-wrap','配置拨号：'+dialer):null),
                el('td','ip-conn-numeric',box('ip-green',formatRate(row.d)),box('ip-blue',formatRate(row.u))),el('td','ip-conn-numeric',box('',bytes(r.down)),box('ip-muted',bytes(r.up)))));
        });
        t.append(head,body);patchDisplay(content,rows.length?t:box('ip-muted ip-conn-empty','当前筛选没有可显示的连接。'));
        var counts=data.counts||{},f=data.bypass_status==='not_requested'?'未采集（当前筛选）':data.bypass_status==='observed'?number(data.bypass_count)+' 条近期流':data.bypass_status==='partial'?'部分可见':'不可用';
        textValue(summary,'核心：中转 '+number(counts.proxy)+' / 直连 '+number(counts.direct)+' / 未分类 '+number(counts.other)+' · 旁路 '+f+' · 匹配 '+data.matching+' / 显示 '+data.shown+(data.truncated?'（限量展示，请缩小筛选范围）':'')+' · '+dateTime(data.stamp,true));
    }
    function tick(force){
        if(closed||!m.d.open||!app.root.isConnected||document.hidden)return;
        if(loading){if(force)wanted=true;return;}
        if(!force&&Date.now()-last<3000)return;
        if(app.statusUnknown||!app.st.running){previous=null;set(content,box('ip-muted ip-conn-empty','核心未运行或状态未知。'));textValue(summary,'暂无实时数据');return;}
        var request=version,run=app.st.diagnostic_run,timer;last=Date.now();loading=true;wanted=false;
        Promise.race([Promise.resolve().then(function(){return api.connections(filter.value,search.value.trim());}),new Promise(function(_,reject){timer=window.setTimeout(function(){reject(new Error('deadline'));},8000);})]).then(function(data){
            if(closed||!m.d.open||request!==version||run!==app.st.diagnostic_run)return;
            if(!data?.ok||!Array.isArray(data.rows)||data.run!==run||!Number.isFinite(data.sample)){
                previous=null;set(content,box('ip-muted ip-conn-empty',data?.message||'采样已过期，请重试。'));textValue(summary,'暂无有效样本');return;
            }
            draw(data);
        }).catch(function(){if(!closed&&request===version){previous=null;set(content,box('ip-muted ip-conn-empty','连接明细读取失败，请重试。'));textValue(summary,'暂无有效样本');}}).finally(function(){window.clearTimeout(timer);loading=false;if(wanted&&!closed)tick(true);});
    }
    var debounce;
    function changed(){invalidate();window.clearTimeout(debounce);debounce=window.setTimeout(function(){tick(true);},250);}
    filter.addEventListener('change',changed);search.addEventListener('input',changed);
    set(m.body,box('ip-row ip-filters',box('ip-tools',filter,search,button('刷新','refresh',function(){tick(true);}))),summary,content);
    set(m.foot,box('ip-muted','仅在窗口打开时采样，最快每 3 秒一次。核心明细按连接累计流量限量返回，速率需两次有效采样。旁路是近 60 秒内观察到的流，不代表活跃连接；无可靠域名或独立字节数。'),button('完成',null,function(){m.d.close();},'ip-plain'));
    m.d.onclose=function(){closed=true;version++;previous=null;window.clearTimeout(debounce);if(app.connectionDialog?.d===m.d)app.connectionDialog=null;m.d.remove();};
    app.connectionDialog={d:m.d,tick:tick,invalidate:invalidate};tick(true);
}

function paintTraffic(app,record){
    var t=app.st.traffic||{},now=Date.now(),cats=t.categories||{},p=cats.proxy||{},d=cats.direct||{},f=t.forward||{};
    var sum=function(a,b){return Number.isFinite(a)&&Number.isFinite(b)?a+b:null;};
    var directScope=f.available?(cats.direct?'核心 + 系统转发':'仅系统转发'):(cats.direct?'仅核心可见':'未采集');
    var dd=f.available?(cats.direct?sum(d.down,f.down):f.down):d.down,du=f.available?(cats.direct?sum(d.up,f.up):f.up):d.up;
    var ddt=f.available?(cats.direct?sum(d.downloadTotal,f.downloadTotal):f.downloadTotal):d.downloadTotal,dut=f.available?(cats.direct?sum(d.uploadTotal,f.uploadTotal):f.uploadTotal):d.uploadTotal;
    var sample=monitorSample(app.st);
    if(!app.seriesHidden)app.seriesHidden={flow:new Set(),conn:new Set()};
    if(record!==false)recordSample(app,sample);
    // The chart, legend, controls, cards and number labels are constructed once.
    // Polling updates only values and SVG path data, never removes these nodes.
    if(!app.live){
        var refs={rates:{},counts:{},stats:{},legends:{},plots:{}};
        function metric(label,color,key,kind,sym){
            var v=span(''),u=span('ip-unit'),extra=span('ip-muted');
            var total=kind==='rates'&&['td','tu'].includes(key)||kind==='counts'&&['total','threads'].includes(key);
            var r=box((kind==='rates'?'ip-rate':'ip-counter')+(total?' ip-total-metric':''),box('ip-key',sym&&icon(sym),span(color||'',label),kind==='rates'?extra:null),box('ip-value '+(color||''),v,u));
            refs[kind][key]={v:v,u:u,extra:extra};return r;
        }
        function legend(series,kind){
            refs.legends[kind]={};var h=app.seriesHidden[kind];
            return box('ip-series',series.map(function(s){
                var b=button(s.label,null,function(){if(h.has(s.key))h.delete(s.key);else h.add(s.key);paintTraffic(app,false);},'ip-legend');
                var dot=span('ip-series-dot');dot.style.background=s.color;b.prepend(dot);refs.legends[kind][s.key]=b;return b;
            }),button('全部',null,function(){h.clear();paintTraffic(app,false);},'ip-legend'));
        }
        refs.plots.flow=createPlot(trafficSeries,'flow');refs.plots.conn=createPlot(connectionSeries,'conn');refs.note=box('ip-muted ip-sample-note');
        set(app.traffic,box('ip-blocktitle',title('pulse','实时流量'),box('ip-tools',span('ip-muted','最近 2 分钟'),sampleChoice(app),miniLaunch(app,'flow'))),
            box('ip-chart',box('ip-rates ip-split-rates',metric('总下载（已采集）','ip-green','td','rates'),metric('总上传（已采集）','ip-blue','tu','rates'),metric('中转下载','ip-green','pd','rates'),metric('中转上传','ip-blue','pu','rates'),metric('直连下载','ip-warn','dd','rates'),metric('直连上传','ip-purple','du','rates')),
                box('ip-chart-body',legend(trafficSeries,'flow'),refs.plots.flow.root)),refs.note,
            box('ip-connection-head',title('chain','实时连接'),box('ip-tools',span('ip-muted','当前值 / 近两分钟峰值'),app.readonly?null:button('连接明细','chain',function(){showConnections(app);}),miniLaunch(app,'conn'))),
            box('ip-chart',box('ip-rates ip-split-rates',metric('总连接（估算）','','total','counts','chain'),metric('核心总线程','','threads','counts','cpu'),metric('中转连接','','p','counts','node'),metric('核心直连','','d','counts','pulse'),metric('旁路近期流','','f','counts','route')),
                box('ip-chart-body',legend(connectionSeries,'conn'),refs.plots.conn.root)),
            box('ip-muted ip-sample-note','总连接含最近 60 秒旁路流估算；核心线程是系统线程，不等于连接。缺少任一采集项时总值显示 —。'),
            box('ip-stats',metric('核心活跃连接','','connections','stats','pulse'),metric('代理连接','','proxied','stats','node'),metric('多跳连接','','relayed','stats','chain'),metric('核心线程','','threads','stats','cpu'),metric('常驻内存','','memory','stats','traffic'),metric('线路总延迟','','latency','stats','clock')));
        app.live=refs;
    }
    var r=app.live;
    function rate(k,v,total){var q=amount(v,true);textValue(r.rates[k].v,q[0]);textValue(r.rates[k].u,q[1]);textValue(r.rates[k].extra,'· '+bytes(total));}
    var totals=sampledTotals(app.st,sample);
    rate('td',totals.down,sum(p.downloadTotal,ddt));rate('tu',totals.up,sum(p.uploadTotal,dut));
    rate('pd',p.down,p.downloadTotal);rate('pu',p.up,p.uploadTotal);rate('dd',dd,ddt);rate('du',du,dut);
    function peak(k){var a=app.samples.map(function(s){return s[k];}).filter(Number.isFinite);return a.length?Math.max(...a):null;}
    function count(k,v,key){var m=peak(key);textValue(r.counts[k].v,number(v));textValue(r.counts[k].u,m==null?'':'峰值 '+m);}
    count('p',p.connections,'proxyConnections');count('d',d.connections,'directConnections');count('f',f.flows,'forwardFlows');
    textValue(r.counts.total.v,number(totals.connections));textValue(r.counts.total.u,'');
    textValue(r.counts.threads.v,number(totals.threads));textValue(r.counts.threads.u,'');
    ['connections','proxied','relayed','threads'].forEach(function(k){textValue(r.stats[k].v,number(t[k]));});var mem=amount(t.memory);textValue(r.stats.memory.v,mem[0]);textValue(r.stats.memory.u,mem[1]);
    var lat=app.st.request_latency||{};textValue(r.stats.latency.v,number(lat.ttfb_ms));textValue(r.stats.latency.u,Number.isFinite(lat.ttfb_ms)?'ms':'');
    if(!r.stats.latency.v.title)r.stats.latency.v.title='最近一次完整链路 HTTPS 探测首字节耗时（非所有应用请求）';
    textValue(r.note,(app.statusUnknown?'状态读取失败，保留上次采样 · ':'')+'中转/核心直连按客户端连接采样（短连接可能漏计） · 直连范围：'+directScope+(f.available?' · 系统计数自观察器启动':' · 旁路流量未采集'));
    [['flow',trafficSeries],['conn',connectionSeries]].forEach(function(pair){var kind=pair[0],h=app.seriesHidden[kind];pair[1].forEach(function(s){var b=r.legends[kind][s.key];b.classList.toggle('ip-series-off',h.has(s.key));if(b.getAttribute('aria-pressed')!==String(!h.has(s.key)))b.setAttribute('aria-pressed',String(!h.has(s.key)));});r.plots[kind].update(app.samples,h);});
}
function showLogs(app){
    var m=modal('核心日志','book','ip-picker'),text=el('pre','ip-core-log','读取日志…'),pending=false,timer;
    async function load(){
        if(pending||!m.d.open||document.hidden)return;pending=true;
        try{var r=await api.logs();if(!m.d.open)return;var atEnd=text.scrollHeight-text.scrollTop-text.clientHeight<24,old=text.scrollTop,next=r.text||'暂无核心日志';
            if(next!==text.textContent){if(next.startsWith(text.textContent))text.append(document.createTextNode(next.slice(text.textContent.length)));else textValue(text,next);text.scrollTop=atEnd?text.scrollHeight:old;}
        }catch(_){if(m.d.open&&!text.textContent)textValue(text,'无法读取核心日志');}finally{pending=false;}
    }
    set(m.body,text);set(m.foot,button('刷新','refresh',load),closeBtn(m));load();timer=window.setInterval(load,2000);
    m.d.addEventListener('close',function(){window.clearInterval(timer);},{once:true});
}

var regionNames;
function locationName(geo){
    var country=geo.country;
    try{if(geo.country_code){if(!regionNames)regionNames=new Intl.DisplayNames(['zh-CN'],{type:'region'});country=regionNames.of(geo.country_code.toUpperCase());}}catch(_){}
    return Array.from(new Set([country,geo.region,geo.city].filter(Boolean))).join(' · ')||'地区未知';
}
function canReview(app){
    return !app.readonly&&!app.statusUnknown&&app.st.running===true&&app.st.healthy===true&&!app.st.strict_exit?.blocked;
}
function reviewStatus(app){
    if(app.readonly)return '需要管理权限才能发起检测';
    if(app.statusUnknown)return '状态未知，已清除旧结果';
    if(app.st.strict_exit?.blocked)return '等待严格出口放行';
    if(!canReview(app))return '等待核心及链路就绪';
    if(app.privacyTask)return '正在核对本次出口…';
    return app.privacyNote||'检查出口、网络栈与握手时延';
}
function reviewAction(app){
    var b=button('开始伪装检测','refresh',function(){return review(app);},'ip-pcheck');
    set(b,icon('refresh'),app.privacyTask?'检测中…':app.report?'重新检测':'开始伪装检测');
    b.disabled=!canReview(app)||!!app.privacyTask;
    return b;
}
function reviewMeter(r){
    var meter=box('ip-pmeter');
    meter.setAttribute('aria-hidden','true');
    if(r){
        var green=span(''),orange=span('');
        green.style.width=(r.score||0)+'%';orange.style.width=r.risk+'%';
        meter.append(green,orange);
    }
    return meter;
}
function reviewScore(r){
    return span('ip-pscore '+(!r?.coverage?'ip-muted':r.risk?'ip-warn':r.unknown?'ip-blue':'ip-green'),
        r?.score!=null?r.score+'%':'—');
}
function reviewTip(b,key,content){
    var tip=span('ip-ptool',content),id='iproxy-tip-'+key;
    b.removeAttribute('title');b.setAttribute('aria-describedby',id);b.setAttribute('aria-haspopup','dialog');
    tip.setAttribute('id',id);tip.setAttribute('role','tooltip');
    b.append(tip);return b;
}
var reviewNotice='手动检测会访问 IPQuery、incolumitas 和 tls.peet.ws。浏览器按本机分流访问 IPQuery，查询站可见请求来源。';
function privacyCard(app){
    var r=app.report,open=function(){showReview(app);};
    var focus=(r?.rows||[]).filter(function(row){return row.state==='warn';});
    var head=button('伪装检测','shield',open,'ip-ptip');
    set(head,icon('shield'),'伪装检测',reviewScore(r),icon('arrow'));
    var hint=focus.length?focus.slice(0,2).map(function(row){return span('ip-ptipline',el('strong','',row.title+'　'),row.help);}):
        span('ip-ptipline',!r?'点击查看六项检查与评分方法。':r.unknown?'部分证据不足。点开明细查看原因，稍后可重测。':'本次六项均未见异常。只代表当前样本。');
    reviewTip(head,'all',[hint,span('ip-ptipfoot','分数为已通过的权重，不能预测网站的识别概率。点击查看详情。')]);
    var pills=focus.map(function(row){
        var b=button(row.title+'建议',null,open,'ip-psignal');
        set(b,span('ip-dot'),row.title);
        return reviewTip(b,row.id,[el('strong','',row.title+' · 可能被识别'),span('ip-ptipline',row.detail),span('ip-ptipline',row.help)]);
    });
    var note=!r?reviewStatus(app):!r.coverage?'未获得有效结果':!focus.length&&!r.unknown?'六项均未见异常':focus.length?'可能被识别':'部分结果待核实';
    var state=box('ip-psignals',span('ip-muted',note),pills,r?.unknown?span('ip-muted','待核实 '+r.unknown+'%'):null);
    state.setAttribute('aria-live','polite');
    return box('ip-privacy',box('ip-pmain',
        box('ip-pheadline',head,reviewMeter(r)),state,
        box('ip-tools',r?span('ip-muted','覆盖 '+r.coverage+'% · '+dateTime(r.stamp,true)):null,reviewAction(app))),
        !r?box('ip-muted ip-pdisclose',reviewNotice):r.mismatch?box('ip-muted ip-pdisclose','检测站看到的公网地址不同，已排除其他出口的样本。'):null);
}
function referenceLinks(){
    var sites=[['IPinfo','https://ipinfo.io/','地址分类'],['Whoer','https://whoer.net/','浏览器与网络'],
        ['Ping0','https://ping0.cc/','网段与历史'],['Net.Coffee','https://ip.net.coffee/claude/','Claude 专项']];
    return box('ip-preflinks',sites.map(function(s){
        var link=el('a','ip-link',s[0]+' · '+s[2],icon('go'));
        link.href=s[1];link.target='_blank';link.rel='noopener noreferrer';link.referrerPolicy='no-referrer';
        return link;
    }));
}
function drawReview(app){
    var m=app.privacyDialog;if(!m?.d.open)return;
    var r=app.report,source=r||privacy.evaluate({}),state={warn:['可能被识别','ip-warn'],unknown:['待核实',''],pass:['未见异常','ip-green']};
    var top=box('ip-psummary',
        box('ip-row',box('ip-label',reviewScore(r),r?'已确认一致':'等待检测'),span('ip-muted',r?'本次观测 · '+dateTime(r.stamp,true):reviewStatus(app))),
        reviewMeter(r),r?box('ip-row',span('ip-green','一致 '+(r.score||0)+' 分'),span('ip-warn','存在信号 '+r.risk+' 分'),span('ip-muted','待核实 '+r.unknown+' 分'),span('ip-muted','覆盖 '+r.coverage+'%')):null,
        box('ip-muted','六项满分 100。仅通过项得分，覆盖率包含通过项和风险项。100% 也不能保证不会被识别。'),
        r?.mismatch?box('ip-warn','检测站看到的公网地址不同，已排除其他地址的样本。'):null);
    var rows=source.rows.map(function(row){
        var v=state[row.state];
        return box('ip-prow ip-prow-'+row.state,
            box('ip-row',box('ip-label',row.title,span('ip-muted',row.weight+' 分')),stateTag(r?v[0]:'未检测',v[1])),
            r?box('ip-pevidence',row.detail):null,box('ip-muted',row.help),span('ip-psource',row.source));
    });
    var extra=box('ip-pextra',box('ip-key','仅供参考 · 不计分'),
        box('ip-pevidence','TCP MSS　'+(r?r.mss:'尚未检测')),
        box('ip-muted','MSS 是 TCP 连接通告的最大报文段载荷。单个包长或 MSS 值不能确定隧道类型。'),
        box('ip-pevidence','出口 DNS　'+(app.dnsResult?.ok===true?'上次查询成功':app.dnsResult?.ok===false?'上次查询失败':'尚未检测')),
        box('ip-muted','通过「检测 IP / DNS」单独复核。核心 DNS 可用性不代表浏览器的所有查询都走同一路径。'),
        box('ip-pevidence','手动复核'),
        box('ip-muted','WebRTC、地址共享历史和特定站点可用性未纳入评分。以下链接由当前浏览器打开，可能走不同线路。'),
        referenceLinks());
    set(m.body,top,box('ip-prows',rows),extra);
    set(m.foot,box('ip-muted',reviewNotice),reviewAction(app));
}
function showReview(app){
    if(!app.privacyDialog?.d.open)app.privacyDialog=modal('伪装检测','shield','ip-privacy-dialog');
    drawReview(app);
}
function reviewUpdate(app,deferMinis){
    paintIPs(app,deferMinis);drawReview(app);
}
function discardReview(app,note,deferMinis){
    if(app.privacyTask)app.privacyTask.controller.abort();
    app.privacyTask=null;app.report=null;app.privacyNote=note||'';
    if(app.ipPanel)reviewUpdate(app,deferMinis);
}
async function browserObservation(signal){
    try{
        var r=await fetch('https://api.ipquery.io/?format=json',{credentials:'omit',referrerPolicy:'no-referrer',
            cache:'no-store',redirect:'error',signal:signal});
        if(r.ok)return privacy.address((await r.json()).ip);
    }catch(_){}
    return '';
}
async function review(app){
    if(!canReview(app)||app.privacyTask)return;
    var job={controller:new AbortController()},inputs={client:privacy.clientHints()},started=Date.now();
    app.privacyTask=job;app.report=null;app.privacyNote='';reviewUpdate(app);
    var timer;
    try{
        var route=app.signature;
        await refresh(app);
        if(job!==app.privacyTask||!canReview(app)||route!==app.signature)return;
        timer=window.setTimeout(function(){job.controller.abort();},5500);
        var seen=browserObservation(job.controller.signal);
        for(var key of ['selfreport','stack','timing']){
            if(job!==app.privacyTask)return;
            var data=await api[key]().catch(function(){return {ok:false};});
            if(job!==app.privacyTask)return;
            if(data?.changed||(data?.ok&&data.run!==app.st.diagnostic_run)){
                discardReview(app,'线路变化，已取消本次伪装检测');return;
            }
            inputs[key==='selfreport'?'report':key]=data;
        }
        inputs.browser=await seen;
        if(job!==app.privacyTask)return;
        await refresh(app);
        if(job!==app.privacyTask||route!==app.signature||!canReview(app))return;
        if(Date.now()-started>45000){app.privacyNote='检测用时过长，请重试';return;}
        app.report=privacy.evaluate(inputs);
        app.report.stamp=Date.now()/1000;
    }catch(_){app.privacyNote='本次检测未完成，请重试';}
    finally{
        window.clearTimeout(timer);
        if(job===app.privacyTask){app.privacyTask=null;reviewUpdate(app);}
    }
}

function dnsMs(v){return Number.isFinite(v)?String(v)+' ms':'—';}
function dnsPct(v){return Number.isFinite(v)?String(v)+'%':'—';}
function dnsTrend(samples,previous,compact){
    var points=Array.isArray(samples)?samples.filter(function(v){return Number.isFinite(v.stamp)&&Number.isFinite(v.ms)&&v.ms>=0;}):[];
    var start=points[0]?.stamp||0,end=points[points.length-1]?.stamp||start;
    var axis=niceAxis(Math.max(0,...points.filter(function(v){return v.ok;}).map(function(v){return v.ms;})));
    var size=plotSize(previous,compact?300:720,compact?88:140),w=size.w,h=size.h;
    var left=Math.min(w*.35,Math.max(36,axis.labels[2].length*7+12)),right=Math.max(left+1,w-10),top=14,bottom=Math.max(top+1,h-33),max=axis.max;
    var chart=svg('svg',{viewBox:'0 0 '+w+' '+h,'class':'ip-dns-trend','role':'img','aria-label':'DNS 健康探测耗时（毫秒）；失败标为橙点'});
    function x(p,i){return left+(end>start?Math.max(0,Math.min(1,(p.stamp-start)/(end-start))):points.length>1?i/(points.length-1):.5)*(right-left);}
    function y(ms){return bottom-(bottom-top)*ms/max;}
    [0,.5,1].forEach(function(v,i){var yy=y(max*v);chart.append(svg('line',{x1:left,y1:yy,x2:right,y2:yy,stroke:'var(--line)','stroke-dasharray':'3 4','vector-effect':'non-scaling-stroke'}),svg('text',{x:left-6,y:yy+4,'text-anchor':'end',fill:'var(--muted)','font-size':11},axis.labels[i]));});
    var d='',pen=false;
    points.forEach(function(p,i){if(!p.ok){pen=false;return;}d+=(pen?'L':'M')+x(p,i).toFixed(2)+' '+y(p.ms).toFixed(2);pen=true;});
    chart.append(svg('path',{d:d,fill:'none',stroke:'var(--green)','stroke-width':1.8,'stroke-linejoin':'round','vector-effect':'non-scaling-stroke'}));
    points.forEach(function(p,i){chart.append(svg('circle',{cx:x(p,i),cy:p.ok?y(p.ms):bottom+7,r:p.ok?2.8:3.2,fill:p.ok?'var(--green)':'#ffad80'},svg('title',{},dateTime(p.stamp,true)+' · '+(p.ok?dnsMs(p.ms):'查询失败'))));});
    chart.append(svg('text',{x:left,y:h-5,fill:'var(--muted)','font-size':11},points.length?dateTime(start,true):'等待样本'));
    if(points.length>1&&right-left>=125)chart.append(svg('text',{x:right,y:h-5,fill:'var(--muted)','font-size':11,'text-anchor':'end'},dateTime(end,true)));
    return chart;
}
function showDnsCache(app){
    if(app.readonly||app.dnsCacheDialog?.d.open)return;
    var m=modal('DNS 缓存维护','dns');app.dnsCacheDialog=m;
    var items=[['core','清理核心 DNS 缓存','Mihomo 原生接口，不重启核心、不关闭现有连接。'],['router','清理路由器 DNS 缓存','仅本机 dnsmasq，发送 SIGHUP；同时会重新读取 hosts 等文件及触发 DHCP 租约通知。'],['all','清理全部本机 DNS 缓存','依次提交核心与本机 dnsmasq，两项结果分别返回。']];
    async function clean(scope,label){
        if(m.d.busy||app.readonly)return;
        if(!window.confirm(label+'？清理后下一次解析可能变慢；不清理上级路由或客户端缓存。'))return;
        m.busy(true);say(m.msg,'正在提交清理请求…');
        try{
            var result=await api.dnsclear(scope);
            if(m.d.open)say(m.msg,result?.message||'未取得清理结果',result?.ok?'ip-green':'ip-warn');
            if(result?.results?.core?.ok){app.dnsResult=null;app.dnsResolverNote='';if(app.root.isConnected)paintIPs(app);}
        }catch(e){if(m.d.open)say(m.msg,'清理请求未获确认，请检查状态后重试。','ip-warn');}
        finally{m.busy(false);}
    }
    set(m.body,box('ip-muted','保留现有连接、区域规则文件、订阅及出口确认；不改变 DNS 上游或断网保护。原生接口异步清理，可能马上因新查询填充缓存。'),items.map(function(x){return box('ip-address',box('ip-row',box('ip-key',x[1]),button(x[1],'refresh',function(){clean(x[0],x[1]);})),box('ip-muted',x[2]));}),box('ip-muted','Windows 客户端缓存请在本机执行 ipconfig /flushdns；浏览器及应用自带缓存需在对应设备处理。本面板无法清理主路由或远程 DNS。'));
    set(m.foot,button('完成',null,function(){m.d.close();},'ip-plain'));
    m.d.onclose=function(){app.dnsCacheDialog=null;m.d.remove();};
}

function dnsQualityCard(app){
    var q=app.statusUnknown||!app.st.running?{}:app.st.dns_quality||{},b=q.binding||{},repeat=app.dnsResult?.repeat;
    var mode={balanced:'综合平衡',speed:'解析速度优先',stable:'解析稳定性优先'}[q.mode]||'等待运行配置';
    function item(label,v,tip){var n=box('ip-dns-metric',span('ip-muted',label),el('strong','',v));n.title=tip;n.setAttribute('tabindex','0');n.setAttribute('aria-label',label+' '+v+'。'+tip);return n;}
    var summary=box('ip-row',box('ip-key',icon('dns'),'DNS 质量'),box('ip-tools',span('ip-muted',q.count?q.count+' / '+q.limit+' 次 · '+dateTime(q.stamp,true):'等待健康探测样本'),miniLaunch(app,'dns'),app.readonly?null:button('清理 DNS 缓存','refresh',function(){showDnsCache(app);})));
    var metrics=box('ip-dns-metrics',
        item('平均解析',dnsMs(q.mean_ms),'成功的本机健康探测平均耗时，可能命中缓存。'),
        item('P50',dnsMs(q.p50_ms),'成功样本中位数。'),
        item('P95',dnsMs(q.p95_ms),'成功样本 95 分位，小样本仅供参考。'),
        item('DNS 抖动',dnsMs(q.jitter_ms),'相邻成功探测的绝对差均值；排除失败间隔。'),
        item('失败率',dnsPct(q.failure_pct),'包括超时、SERVFAIL 等；分母为本窗口有效探测。'),
        item('超时率',dnsPct(q.timeout_pct),'仅明确分类为超时的失败计入。未知时显示横线。'),
        item('重复查询',repeat?.ok===true?dnsMs(repeat.ms):repeat?.ok===false?'失败':'—','手动 IP / DNS 检测中的同域名重复查询，不等于确认命中缓存。限额存在时跳过。'),
        item('缓存命中率','未采集','核心未提供可靠的全量命中计数，不能用探测耗时推算。'));
    var bindText=b.ok===true?'配置绑定正常':b.ok===false?'配置绑定异常':q.consistency===false?'一致性诊断关闭':'等待配置核对';
    var tag=span('ip-pill '+(b.ok===true?'ip-green':b.ok===false?'ip-warn':''),bindText);
    tag.title=(b.message||'未获得运行配置')+'。这是配置核对，不是全量泄漏测试。';tag.setAttribute('tabindex','0');tag.setAttribute('aria-label',tag.title);
    return box('ip-address ip-dns-quality',summary,
        box('ip-row',span('ip-muted',q.optimize===false?'速度优化关闭 · 原生缓存':mode+(q.algorithm?' · '+q.algorithm.toUpperCase()+' / '+q.cache_size:'')),tag),
        metrics,dnsTrend(q.samples,app.ipPanel.querySelector('.ip-dns-trend')),
        box('ip-muted',(q.domain?'检测域名：'+q.domain+' · ':'')+'现有健康探测；成功 '+(q.count?q.success:'—')+'，失败 '+(q.count?q.failed:'—')+'。橙点表示失败，不按零延迟计入。'),
        app.dnsResolverNote&&q.consistency===true?box('ip-muted',app.dnsResolverNote):null,
        box('ip-muted','不修改 DNS 时间或网络路径，不依据时延预测代理识别。统计范围不含节点引导、直连设备及应用自带 DNS。'));
}

// Only the supervisor publishes proxy results. A previous failure (even in the
// same second) must not finish a newly queued request or bring back its countdown.
function strictReason(app){
    if(app.ips[1]?.renewing)return '正在复检，显示上次已确认地址';
    return app.ips[1]?.pending&&app.st.strict_exit?.blocked?'路由器正在核对出口，受管设备保持锁定':app.st.strict_exit?.reason||'严格出口检查';
}
function applyAutoExit(app,st){
    var x=st.exit_ip,strict=st.strict_exit,job=app.exitWait;
    if(x?.check_id&&x.check_id===app.obsoleteCheck)x=null;
    if(job?.accepted&&x?.check_id&&!x.pending&&x.check_id!==job.previous)app.exitWait=null;
    var key=JSON.stringify([x,strict,!!app.exitWait,st.healthy,st.running]);
    if(app.autoExitKey===key)return false;
    app.autoExitKey=key;
    if(app.exitWait||x?.pending){
        // Only retain the previous approved observation within its original route.
        // An unverified result must never enable an approval or a new map frame.
        var keep=st.running&&st.healthy&&strict?.enabled&&!strict.blocked&&strict.current&&strict.current===strict.approved&&
            app.exitRoute===app.signature&&app.ips[1]?.geo?.ip===strict.current;
        app.ips[1]=keep?Object.assign({},app.ips[1],{pending:true,renewing:true,next_check_at:null}):{pending:true,message:'路由器正在检测代理出口…'};
    }
    else if(!st.running||!st.healthy&&!strict?.enabled)app.ips[1]={message:'链路未就绪，未发起查询'};
    else if(strict?.enabled&&x?.ok&&x.geo?.ip!==strict.current)app.ips[1]={message:'等待当前线路出口确认'};
    else if(!x)app.ips[1]={message:strict?.enabled||flag(app.cfg?.main||{},'auto_exitip',true)?'等待公网出口检测':'自动检测已关闭'};
    else app.ips[1]=x.ok&&x.geo?.ip?x:Object.assign({},x,{message:x.message||'未能获取出口地址'});
    if(app.ips[1].geo&&!app.ips[1].pending)app.exitRoute=app.signature;
    return true;
}
// Display clocks are independent of network polling and use a monotonic local
// elapsed interval anchored to the last successful server timestamp.
function monotonicMs(){return typeof performance!=='undefined'&&typeof performance.now==='function'?performance.now():Date.now();}
function anchorClock(app,st){
    app.clockAnchor={local:monotonicMs(),server:Number.isFinite(st.server_time)?st.server_time:Date.now()/1000};
}
function clockNow(app){var a=app.clockAnchor;return a?a.server+Math.max(0,monotonicMs()-a.local)/1000:Date.now()/1000;}
function durationLabel(sec){
    var n=Math.max(0,Math.floor(sec)),d=Math.floor(n/86400),h=Math.floor(n%86400/3600),m=Math.floor(n%3600/60),s=n%60;
    return (d?d+' 天 ':'')+[h,m,s].map(function(v){return String(v).padStart(2,'0');}).join(':');
}
function retryLabel(info,now){
    if(!info||!info.retry_at)return '';
    var left=Math.max(0,Math.ceil(info.retry_at-(Number.isFinite(now)?now:Date.now()/1000)));
    return '连续失败 '+(info.failures||1)+' 次 · '+(left?left+' 秒后重试':'等待后台重试');
}
function clockText(app,kind){
    var st=app.st||{},now=clockNow(app);
    if(app.statusUnknown)return kind==='retry'?'等待状态恢复':'—';
    if(kind==='retry')return retryLabel(app.ips?.[1],now);
    var start=kind==='core'?st.core_started_at:st.connected_at;
    if(!st.running||(kind!=='core'&&(!st.healthy||st.strict_exit?.blocked))||!Number.isFinite(start)||start<=0)return '—';
    return durationLabel(now-start);
}
function clockNode(app,kind,cls){var node=span(cls||'ip-muted',clockText(app,kind));node.setAttribute('data-ip-clock',kind);return node;}
function updateClocks(app){
    var roots=[app.end,app.ipPanel||app.connection,...Object.values(app.minis||{}).map(function(m){return m.win;})];
    roots.forEach(function(root){root?.querySelectorAll('[data-ip-clock]').forEach(function(n){textValue(n,clockText(app,n.getAttribute('data-ip-clock')));});});
}
function stopClock(app){if(app.clockTimer!=null){window.clearInterval(app.clockTimer);app.clockTimer=null;}}
function startClock(app){
    stopClock(app);updateClocks(app);
    app.clockTimer=window.setInterval(function(){if(!app.root.isConnected){if(app.attached)stopClock(app);return;}if(visible(app))updateClocks(app);},1000);
}
// Map consent lives in this page and is scoped to one route, address and point.
function mapLayer(app,info,point){
    if(!app.mapConsent){
        var load=button('加载地图','pin',function(){
            app.mapConsent={route:app.signature,info:info};
            paintIPs(app);
        },'ip-primary');
        return box('ip-map-layer ip-map-start',load,span('ip-muted','点击后浏览器将向 OpenStreetMap 发送坐标，地图服务可见请求来源。'));
    }
    var lat=info.lat,lon=info.lon,dx=0.11/Math.max(0.25,Math.cos(lat*Math.PI/180));
    var bounds=[Math.max(-180,lon-dx),Math.max(-85.0511,lat-0.065),Math.min(180,lon+dx),Math.min(85.0511,lat+0.065)];
    var frame=el('iframe','ip-map-frame');
    frame.setAttribute('title','OpenStreetMap 代理出口大致位置');
    frame.setAttribute('referrerpolicy','no-referrer');
    frame.setAttribute('sandbox','allow-scripts allow-same-origin allow-popups');
    frame.setAttribute('src','https://www.openstreetmap.org/export/embed.html?bbox='+bounds.map(function(n){return n.toFixed(5);}).join('%2C')+'&layer=mapnik&marker='+point);
    function external(cls,url,label){
        var a=el('a',cls,label);
        a.setAttribute('href',url);a.setAttribute('target','_blank');a.setAttribute('rel','noopener noreferrer');a.setAttribute('referrerpolicy','no-referrer');
        return a;
    }
    var google=external('ip-map-google','https://www.google.com/maps/search/?api=1&query='+point,'在 Google 地图中打开');
    google.append(icon('go'));
    return box('ip-map-layer',frame,google,external('ip-map-credit','https://www.openstreetmap.org/copyright','© OpenStreetMap 贡献者'));
}
function geoCards(app){
    var st=app.st,info=st.ipinfo,x=st.exit_ip,consent=app.mapConsent,strict=st.strict_exit;
    function note(msg){
        app.mapConsent=null;
        return box('ip-address ip-geo-note',box('ip-key',icon('pin'),'IPinfo.io'),span('ip-muted',msg));
    }
    if(app.hidden)return note('已开启「隐藏 IP」，点击「显示 IP」可查看归属地和地图。');
    if(!flag(app.cfg.main,'ipinfo_enabled',true)||info?.disabled)return note('归属地查询已关闭');
    if(app.statusUnknown||!st.running)return note('等待代理核心就绪');
    var ready=st.healthy&&!strict?.blocked,ip=app.ips[1]?.geo?.ip;
    // A fresh, approved strict address may stay visible during its periodic
    // refresh. Never create a new frame from a pending or mismatched result.
    if(ready&&consent&&consent.route===app.signature&&app.ips[1]?.pending&&strict?.current===consent.info.ip&&strict.approved===strict.current&&(!info?.ip||info.ip===strict.current)){
        info=consent.info;
    }else{
        var renewing=app.ips[1]?.renewing&&app.exitRoute===app.signature&&ready&&ip&&strict?.current===ip&&strict.approved===ip;
        if(!renewing&&(!x?.ok||!ip||ip!==x.geo?.ip)){
            if(!x&&!strict?.enabled&&!flag(app.cfg.main,'auto_exitip',true))return note('自动检测已关闭。点击「检测 IP / DNS」后可查询归属地。');
            return note(x?.ok===false?'未取得有效出口地址，暂时无法查询归属地。':'等待代理出口检测');
        }
        if(!info||info.pending)return note(st.healthy?'正在查询代理出口归属地…':'等待链路健康检查通过后查询归属地');
        if(!info.ok)return note(info.message||'暂无归属地信息，不影响联网');
        if(info.ip!==ip)return note('查询地址与代理出口不一致，已隐藏归属地');
    }
    if(!ready||consent&&(consent.route!==app.signature||['ip','lat','lon'].some(function(k){return info[k]!==consent.info[k];})))app.mapConsent=null;
    var where=locationName({country_code:info.country,country:info.country,region:info.region,city:info.city}),fallback=info.source==='IP.SB';
    function field(name,v){return box('ip-info-field',span('ip-muted',name),span('',v||'—'));}
    var card=box('ip-address ip-info-card',
        box('ip-row',box('ip-key',icon('globe'),fallback?'IP.SB · 备用归属地':'IPinfo.io · 代理出口'),info.stamp?span('ip-muted',dateTime(info.stamp,true)):null),
        info.warning?box('ip-warn',info.warning):null,box('ip-info-place',where),field('组织 / ASN',info.org),
        info.hostname||!fallback?field('主机名',info.hostname):null,info.postal||!fallback?field('邮编',info.postal):null,
        field('时区',info.timezone),box('ip-muted','位置由 IP 地址估算，无法定位到具体设备。'));
    var lat=info.lat,lon=info.lon,map;
    if(!ready)map=box('ip-address ip-map-empty',icon('pin'),'出口放行后可加载地图');
    else if(app.ips[1]?.pending&&!app.mapConsent)map=box('ip-address ip-map-empty',icon('pin'),'复检完成后可加载地图');
    else if(!Number.isFinite(lat)||!Number.isFinite(lon)||Math.abs(lat)>85.0511||Math.abs(lon)>180)
        map=box('ip-address ip-map-empty',icon('pin'),'暂无可用地图坐标');
    else{
        var point=lat.toFixed(4)+'%2C'+lon.toFixed(4);
        var label=Math.abs(lat).toFixed(4)+(lat<0?' S':' N')+', '+Math.abs(lon).toFixed(4)+(lon<0?' W':' E');
        map=box('ip-geo-map',mapLayer(app,info,point),box('ip-coordinates',label));
    }
    return box('ip-geo-row',card,map);
}
function exitDnsTile(app){
    var basic=!app.statusUnknown&&app.st.running&&app.st.checks?.dns;
    var dns=app.dnsResult||(basic?Object.assign({stamp:app.st.checks.stamp,basic:true},basic):{}),observed=dns.resolver||{};
    return box('ip-address ip-exit-dns',box('ip-row',box('ip-key',icon('dns'),'出口 DNS 检测'),dns.stamp?span('ip-muted',dateTime(dns.stamp,true)):null),
        box('ip-row',span('ip-pill '+(dns.ok===true?'ip-green':dns.ok===false?'ip-bad':''),dns.pending?'正在检测…':dns.ok===true?'DNS 正常':dns.ok===false?'检测失败':'未检测'),Number.isFinite(dns.ms)?span('ip-muted',dns.ms+' ms'):null),
        !app.statusUnknown&&app.st.dns_transport_note?box('ip-label ip-warn',app.st.dns_transport_note):null,
        box('ip-label',(dns.basic?'健康探测 · ':'')+(dns.message||'点击检测 IP / DNS 发起查询')),dns.domain?box('ip-muted','测试域名：'+dns.domain):null,
        Array.isArray(dns.answers)&&dns.answers.length?box('ip-muted','返回 A 记录：'+(app.hidden?'已隐藏':dns.answers.join('、'))):null,
        box('ip-muted','配置的出口解析器：'+(dns.upstreams||[app.cfg.main.dns||'https://1.1.1.1/dns-query']).join(' · ')),
        box('ip-key','递归解析器 · Akamai 外部观测'),
        box('ip-label',observed.ok&&observed.answers?.length?(app.hidden?'已隐藏':observed.answers.join('、')):observed.message||'未检测'),
        box('ip-muted','经本机核心发出；可能命中缓存。观测地址属于递归解析器，不代表客户端公网 IP 或所有应用的 DNS 路径。'));
}
function paintIPs(app,deferMinis){
    var slot=app.ipPanel;
    function tile(i,label,sym){
        var p=app.ips[i]||{},g=p.geo;
        var provider=g&&(g.isp||g.asn_organization||g.organization||'运营商未知');
        var detail=p.message||'未检测';
        var strict=i&&!app.statusUnknown?app.st.strict_exit:null,changed=!!(strict?.blocked&&strict?.current&&strict?.current!==strict?.approved);
        var compare=changed?('上次已确认：'+(app.hidden?'已隐藏':strict.approved||'未确认')+'\n本次检测：'+(app.hidden?'已隐藏':strict.current)+'\n检测时间：'+dateTime(strict.stamp)+'\n'+strict.reason):'';
        var address=g?box('ip-addr '+(g.ip.includes(':')?'ip-v6 ':'')+(changed?'ip-bad':i?'ip-green':''),app.hidden?'•••• ••••':g.ip):null;
        if(address&&compare){address.title=compare;address.setAttribute('tabindex','0');address.setAttribute('aria-label',compare);}
        var approve=changed&&strict.challenge&&g?.ip===strict.current&&!app.readonly?
            (app.hidden?button('显示 IP 并核对','eye',function(){toggleHidden(app);}):button('确认本次放行','check',function(){confirmExit(app,strict.challenge);},'ip-primary')):null;
        if(approve)approve.disabled=app.confirming===strict.challenge;
        var v=box('ip-address',
            box('ip-row',box('ip-key',icon(sym),label),p.stamp?span('ip-muted',icon('clock'),' '+dateTime(p.stamp,true)+(p.auto?' · 自动':'') ):null),
            g?box('ip-row',address,approve):box('ip-label '+(p.message?'ip-warn':'ip-muted'),detail),
            changed&&g&&!app.hidden?box('ip-muted',strict.approved?'上次已确认 '+strict.approved:'首次使用，请核对上方地址'):null,
            strict?.enabled?box('ip-label '+(strict.blocked?'ip-bad':'ip-green'),strictReason(app)):null,
            i&&g&&p.next_check_at?box('ip-muted','下次出口复检 '+dateTime(p.next_check_at,true)):null,
            i&&g&&!strict?.enabled&&flag(app.cfg.main,'auto_exitip',true)?box('ip-muted','本次查询已成功，换线或重新连接后再自动检测。'):null,
            g&&!app.hidden?box('ip-place',span('ip-pill',g.ip.includes(':')?'IPv6':'IPv4'),locationName(g)):null,
            g&&app.hidden?box('ip-muted','位置与运营商已隐藏'):g?box('ip-muted',g.asn?'AS'+String(g.asn).replace(/^AS/i,'')+' · ':'',provider):
                box('ip-muted',i?'经当前主线路和已启用的落地出口':'遵循本设备实际分流，可能经过代理'),
            i&&!g&&p.retry_at?box('ip-exit-retry ip-warn',clockNode(app,'retry')):null,
            i&&p.source?box('ip-muted','检测来源：'+p.source):null,
            i&&!g&&p.last_observation?.geo?.ip?box('ip-muted','上次观测（已过期）：'+(app.hidden?'已隐藏':p.last_observation.geo.ip)):null,
            i&&!app.statusUnknown&&app.st.last_check_retry?box('ip-muted ip-retry-note',app.st.last_check_retry):null,
            i&&!app.statusUnknown&&app.st.last_interruption?box('ip-muted ip-interruption','上次中断 · '+app.st.last_interruption):null);
        return v;
    }
    var dnsTile=exitDnsTile(app),boot=app.st.bootstrap||{};
    var bootTile=box('ip-address',box('ip-key',icon('dns'),'节点引导 DNS'),box('ip-row',span('ip-pill '+(boot.ok===true?'ip-green':boot.ok===false?'ip-bad':''),boot.ok===true?'首选节点 DNS 通过':boot.ok===false?'首选节点 DNS 失败':'未测'),Number.isFinite(boot.ms)?span('ip-muted',boot.ms+' ms'):null),box('ip-label',boot.message||'正式核心启动后检测'),box('ip-muted','引导：'+(boot.configured||['自动']).join(' · ')),box('ip-muted','节点：'+(boot.node||['继承引导']).join(' · ')),
        boot.initial_result?box('ip-muted','首选引导：'+boot.initial_result.message+' · '+boot.initial_result.ms+' ms'):null,
        boot.node_result?box('ip-muted','首选节点：'+boot.node_result.message+' · '+boot.node_result.ms+' ms'):null);
    var test=button(app.exitWait?'检测中':'检测 IP / DNS','refresh',function(){lookup(app);});
    test.disabled=!!app.exitWait||!!app.statusUnknown;
    var eye=button(app.hidden?'显示 IP':'隐藏 IP',app.hidden?'eye':'hide',function(){toggleHidden(app);},'ip-plain',true);
    var link=el('a','ip-link','ip.skk.moe ',icon('go'));
    link.href='https://ip.skk.moe/';link.target='_blank';link.rel='noopener noreferrer';link.referrerPolicy='no-referrer';
    patchDisplay(slot,box('ip-blocktitle',title('globe','公网出口'),box('ip-tools',eye,test,miniLaunch(app,'exit'))),
        box('ip-ipgrid',tile(0,'浏览器当前出口','device'),tile(1,'代理最终出口','pin'),geoCards(app),dnsTile,bootTile),
        dnsQualityCard(app),privacyCard(app),
        box('ip-ipfoot ip-muted',span('','路由器经代理向 IP.SB 查询出口 IP，并可向 IPinfo.io 查询该地址的归属地。点击「检测 IP / DNS」后，本页还会在换线并放行后重测浏览器 IP（IP.SB）和出口 DNS（含 Akamai 观测）。伪装检测需单独发起。'),link));
    if(!app.dnsResize)app.dnsResize=watchWidth(slot,function(){
        var chart=slot.querySelector('.ip-dns-trend');
        if(chart)reconcile(chart,dnsTrend(app.statusUnknown||!app.st.running?[]:app.st.dns_quality?.samples,chart));
    });
    if(!deferMinis)paintMinis(app);
}
// Use the same serialized status request as the ordinary sampler even when the
// user has selected a long interval. Stop early on completion or navigation.
async function followStatus(app,waiting){
    for(var i=0;i<20&&app.root.isConnected&&waiting();i++){
        if(i)await wait(i<=2?1000:2000);
        if(!app.root.isConnected||!waiting()||!visible(app))return;
        if(i&&monotonicMs()-app.lastStatusMs<750)continue;
        await refresh(app,false);
    }
}
async function confirmExit(app,challenge){
    if(app.confirming||app.readonly||app.hidden||app.statusUnknown||app.st.strict_exit?.challenge!==challenge||app.ips[1]?.geo?.ip!==app.st.strict_exit.current)return;
    app.confirming=challenge;paintIPs(app);
    try{
        var result=await api.exitconfirm(challenge);
        say(app.toast,result.message,result.ok?'ip-hint':'ip-bad');
        if(result.ok){
            await followStatus(app,function(){return app.confirming===challenge;});
            if(app.toast.textContent===result.message){
                if(app.confirming===challenge)say(app.toast,'尚未收到放行结果，请核对当前状态后再操作。','ip-warn');
                else set(app.toast);
            }
        }else await refresh(app,false);
    }catch(_){say(app.toast,'未收到确认结果，请核对当前出口','ip-warn');}
    finally{if(app.confirming===challenge){app.confirming=null;paintIPs(app);}}
}
function clearDetails(app){
    app.details?.abort();app.details=null;app.ips[0]=null;app.dnsResult=null;app.dnsResolverNote='';
}
async function browserIP(controller){
    var timer=window.setTimeout(function(){controller.abort();},6500);
    try{
        var r=await fetch('https://api.ip.sb/geoip',{credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',redirect:'error',signal:controller.signal});
        if(!r.ok)throw new Error();
        var g=await r.json();
        if(typeof g.ip!=='string'||!/^[0-9:.a-f]{3,45}$/i.test(g.ip))throw new Error();
        return {geo:g,stamp:Math.floor(Date.now()/1000)};
    }catch(_){return {message:'浏览器无法访问 IP.SB'};}
    finally{window.clearTimeout(timer);}
}
function checkDetails(app){
    var key=JSON.stringify([app.signature,app.st.strict_exit?.current]);
    if(!app.followDetails||app.details||app.checkedDetails===key||app.detailRetry>=2||app.exitWait||app.statusUnknown||!app.root.isConnected||document.hidden||!app.st.healthy||app.st.strict_exit?.blocked||app.st.exit_ip?.pending)return;
    // A temporary status read failure or health retry is not a new route.
    app.checkedDetails=key;
    var job=app.details=new AbortController(),previous=app.dnsResult?.resolver?.answers;
    app.ips[0]={pending:true,message:'正在检测浏览器出口…'};
    app.dnsResult=app.readonly?null:{pending:true,message:'正在查询出口 DNS…'};
    app.dnsResolverNote='';
    browserIP(job).then(function(r){
        if(app.details!==job)return;
        app.ips[0]=r;paintIPs(app);
    });
    if(app.readonly)return;
    api.dnscheck().catch(function(){return {ok:false,message:'DNS 检测请求失败，未回退直连'};}).then(function(r){
        if(app.details!==job)return;
        if(r.changed){
            clearDetails(app);app.checkedDetails=null;
            // One retry if the server saw a transition between two identical samples.
            if(++app.detailRetry<2)window.setTimeout(function(){if(app.root.isConnected)refresh(app,false);},500);
        }else{
            app.dnsResult=r;
            if(app.st.dns_quality?.consistency&&previous?.length&&r.resolver?.ok&&r.resolver.answers?.length)
                app.dnsResolverNote=JSON.stringify(previous.slice().sort())===JSON.stringify(r.resolver.answers.slice().sort())?'两次观测的递归解析器相同。':'两次观测的递归解析器不同，公共 DNS 负载均衡、缓存及任播均可能造成变化，不能仅凭此判断泄漏。';
        }
        paintIPs(app);drawReview(app);
    });
}
async function lookup(app){
    if(app.exitWait||app.statusUnknown)return;
    var st=app.st,x=st.exit_ip;
    if(!st.running||!st.healthy&&!st.strict_exit?.enabled){paintIPs(app);return;}
    app.followDetails=true;app.detailRetry=0;app.checkedDetails=null;
    if(!app.ips[0]?.pending&&!app.dnsResult?.pending)app.details=null;
    if(app.readonly){checkDetails(app);paintIPs(app);return;}
    var job=app.exitWait={previous:x?.pending?null:x?.check_id};
    applyAutoExit(app,st);paintIPs(app);guardNotice(app);
    try{
        var result=x?.pending?x:await api.exitip();
        if(app.exitWait!==job)return;
        if(!result.pending){say(app.toast,result.message||'未能提交检测','ip-warn');return;}
        // A sampler started before the acknowledgement may hold an older snapshot.
        if(app.polling)await app.polling;
        if(app.exitWait!==job)return;
        if(result.previous_id!==undefined)job.previous=result.previous_id;
        job.accepted=true;
        await followStatus(app,function(){return app.exitWait===job;});
        if(app.exitWait===job)say(app.toast,'后台尚未返回新结果，将随运行状态更新。','ip-hint');
    }catch(_){say(app.toast,'未收到检测请求的回执，请核对后台状态。','ip-warn');}
    finally{
        if(app.exitWait===job){
            app.exitWait=null;applyAutoExit(app,app.st);checkDetails(app);paintIPs(app);guardNotice(app);
        }
    }
}
// Only the save path replaces app.cfg. Reuse read-only rows until that point.
function configRows(app){
    if(app.rowsConfig!==app.cfg){
        app.rowsConfig=app.cfg;
        app.rows=Object.values(app.cfg).filter(function(r){return r['.name']!=='main';}).sort(function(a,b){return a['.index']-b['.index'];});
        app.directRules=app.rows.filter(function(r){return r['.type']==='client'&&flag(r,'enabled',true)&&r.action==='direct';}).length;
        app.feedkey=null;
    }
    return app.rows;
}
function sourceRecords(app){
    var reports=(app.st.sources||[]).slice();
    var rows=configRows(app);
    return rows.map(function(r,i){
        if(r['.type']!=='source')return null;
        var name=String(r.label||'').trim().replace(/\s+/g,' ');
        if(!name||/:\/\/|(?:password|token|key)=|:[^ ]+@/i.test(name))name='#'+(+r['.index']+1);
        name=Array.from(name).slice(0,48).join('');
        var j=flag(r,'enabled',true)?reports.findIndex(function(s){return s.label===name;}):-1;
        if(j===-1&&!r.label&&flag(r,'enabled',true))j=reports.findIndex(function(s){return /^#\d+$/.test(s.label);});
        var s=j>=0?reports.splice(j,1)[0]:{};
        return {i:i,name:s.label||name,on:flag(r,'enabled',true),s:s};
    }).filter(Boolean);
}
function paintSources(app){
    configRows(app);
    var key=JSON.stringify([app.st.sources,app.st.running,app.st.sync?.busy]);
    if(key===app.feedkey)return;
    app.feedkey=key;
    var rows=sourceRecords(app);
    var add=button('添加订阅','plus',function(){edit(app,'sources',null,'source');},'ip-primary');
    var update=button(app.st.running?'更新订阅':'同步节点','refresh',function(){runAction(app,app.st.running?'refresh':'sync',app.toast);});
    update.title=app.st.running?'更新全部启用的订阅并应用':'同步已保存的订阅，不启动核心';
    add.disabled=app.readonly;update.disabled=app.readonly||!rows.length||!!app.st.sync?.busy;
    var manage=button('管理订阅','settings',function(){edit(app,'sources');},'',true);
    patchDisplay(app.headSources,title('book','代理订阅'),box('ip-tools',manage,update,add));
    patchDisplay(app.feeds,rows.map(function(rec){
        var s=rec.s,q=s.quota||{},percent=q.total&&q.used!=null?Math.round(1000*q.used/q.total)/10:null;
        var bar=box('ip-bar'),state=rec.on?(s.state||'待同步'):'已停用';
        if(percent!==null){
            var remainingPct=Math.max(0,Math.round(1000-10*percent)/10);var progress=box('');progress.style.width=remainingPct+'%';
            if(percent>=90)progress.style.setProperty('--bar','#fa7d87');
            bar.append(progress);bar.setAttribute('role','progressbar');bar.setAttribute('aria-label',rec.name+' 剩余流量');bar.setAttribute('aria-valuenow',remainingPct);
        }
        var used=percent!=null?'已用 '+bytes(q.used):q.used!=null?'已用 '+bytes(q.used):'订阅未提供流量额度';
        var exp=q.expire?dateTime(q.expire)+' 到期'+(q.days==null?'':q.days>0?' · 剩余 '+q.days+' 天':' · 已到期'):q.expire===0?'未设置到期时间':'未提供到期日期';
        var editBtn=button('编辑订阅','edit',function(){edit(app,'sources',rec.i);},'',true);
        var selectBtn=button('选择此订阅的节点','node',function(){picker(app,'main',null,rec.name);},'',true);
        selectBtn.disabled=!rec.on;
        var top=box('ip-row',box('ip-title',span('ip-dot'),rec.name),span('ip-chip',icon('clock'),q.updated?dateTime(q.updated):state));
        var quota=box('ip-quota',q.remaining!=null?span('ip-balance '+(percent>=90?'ip-warn':'ip-green'),'剩余 '+bytes(q.remaining)+' / '+bytes(q.total)+'  ('+remainingPct+'%)'):null,span('',used),
            span(q.days!=null&&q.days<=5?'ip-warn':'',exp));
        return box('ip-feed',top,percent===null?box('ip-footnote'):bar,quota,
            box('ip-row ip-feedfoot',box('ip-tools',span('ip-chip','公共资源'),span('ip-muted',s.count!=null?s.count+' 个节点 · '+(s.groups||0)+' 个策略组':'尚无节点'),
                span(/失败/.test(state)?'ip-bad':'ip-muted',state),q.upload!=null&&q.download!=null?span('ip-muted','↑ '+bytes(q.upload)+'   ↓ '+bytes(q.download)):null),
            box('ip-tools',selectBtn,editBtn)));
    }));
    if(!rows.length)app.feeds.append(box('ip-empty','暂无订阅。可以添加 HTTPS 订阅，或在设置中使用独立 SOCKS5 节点。'));
}
function group(app,role){
    return (app.st.groups||[]).find(function(g){return g.name===role.toUpperCase();})||{};
}
function guardNotice(app){
    configRows(app);
    var m=app.cfg.main,s=app.st,exceptions=app.directRules;
    var detail='';var tone='ip-warn';var label='未保护';
    if(!flag(m,'enabled')){
        label=s.guard?'保护仍在':'总开关关闭';
        detail=s.guard?'检测到保护规则仍在。请重新应用或检查系统日志。':'总开关关闭，未接管局域网流量。';
    }else if(!flag(m,'transparent',true))detail='仅 SOCKS5 模式不接管局域网转发，设备仍可直连。';
    else if(!flag(m,'kill_switch',true))detail='断网保护关闭，核心离线时设备可能直连。';
    else if(s.offload){tone='ip-bad';detail='检测到流量分载，断网保护可能失效。请关闭软件和硬件流量分载并重启防火墙。';}
    else if(s.lan_present===false){tone='ip-bad';detail='找不到 '+(m.lan||'br-lan')+'。当前保护无法覆盖该接口，请检查 LAN 设备名。';}
    else if(!s.guard||!s.guard_bound){tone='ip-bad';detail='未确认断网保护已绑定 '+(m.lan||'br-lan')+'。设备可能直连，请检查网络接口、分载和防火墙。';}
    else {
        var rechecking=!s.healthy&&s.forwarding_locked===false&&!s.strict_exit?.blocked;
        var locked=!rechecking&&(!s.healthy||s.strict_exit?.blocked);
        label=rechecking?'线路复检中':locked?'保护已锁定':'断网保护';
        tone=locked||rechecking?'ip-warn':'ip-green';
        if(locked)detail='断网保护规则已加载。'+(s.strict_exit?.blocked?strictReason(app):s.message||'');
        if(s.strict_exit?.blocked&&s.strict_exit.challenge&&app.ips[1]?.geo?.ip===s.strict_exit.current)
            detail+=app.readonly?' 请联系管理员确认出口。':' 请在下方「公网出口」核对地址，再点击「确认本次放行」。';
        if(m.device_default==='direct')detail+=' 未登记设备默认直连。';
        if(exceptions)detail+=' '+exceptions+' 条直连规则不受保护。';
    }
    var badgeKey=[label,tone,m.lan].join('/');
    if(app.badgeKey!==badgeKey){
        var badge=button(label,'shield',function(){edit(app,'protection');},'ip-status-guard '+tone);
        badge.title='断网保护 · '+(m.lan||'br-lan')+' · 查看设置';
        patchDisplay(app.guard,badge);app.badgeKey=badgeKey;
    }
    if(s.healthy&&s.message&&s.message!=='出口及 DNS 正常'&&!s.message.endsWith('已优先选用该出口'))detail+=' '+s.message;
    if(!s.healthy&&s.message&&!detail.includes(s.message)&&flag(m,'enabled',false)&&!s.offload)detail+=' '+s.message;
    if(s.sync?.busy)detail+=' 正在同步订阅…';
    else if(s.sync?.stamp&&Date.now()/1000-s.sync.stamp<30)detail+=' '+s.sync.message;
    if(s.lan_suggestion&&s.lan_suggestion!==(m.lan||'br-lan')&&flag(m,'enabled')&&flag(m,'transparent',true)){
        detail+=' 系统 LAN 为 '+s.lan_suggestion+'，请核对接管入口。';
        if(tone==='ip-green')tone='ip-warn';
    }
    var failure=s.running&&(!s.healthy||s.strict_exit?.blocked);
    var key=JSON.stringify([detail,tone,failure]);
    if(key!==app.alertKey){
        app.alertKey=key;
        say(app.alert,detail.trim()||(failure?'正在检查出口和 DNS。':''),tone==='ip-green'?'ip-hint':tone);
        if(failure&&app.alert.firstChild)app.alert.firstChild.append(button('查看诊断','pulse',function(){topology(app);},'ip-diagnose'));
    }
}
function pathKey(st){
    return JSON.stringify([st.running,st.diagnostic_run,(st.groups||[]).filter(function(g){return ['PRE','MAIN','POST'].includes(g.name);}).map(function(g){return [g.name,g.id,g.now,g.resource_id];})]);
}
function paintState(app,st){
    var key=[app.statusUnknown,st.strict_exit?.blocked,st.healthy,st.running,st.supervising,st.checks?.https?.ok,st.checks?.dns?.ok].join('/');
    if(app.stateKey!==key){patchDisplay(app.state,runBadge(app,st));app.stateKey=key;}
}
function paint(app,st,record){
    var restored=app.statusUnknown,signature=pathKey(st),changed=app.signature!==signature;
    var ready=st.running&&st.healthy&&!st.strict_exit?.blocked;
    var availability=app.st.healthy!==st.healthy||!!app.st.strict_exit?.blocked!==!!st.strict_exit?.blocked;
    if(changed){
        app.obsoleteCheck=app.st.exit_ip?.check_id;
        app.signature=signature;app.exitWait=null;app.autoExitKey=null;app.checkedDetails=null;
    }
    app.statusUnknown=false;app.st=st;anchorClock(app,st);
    if(changed||availability||restored){clearDetails(app);app.detailRetry=0;}
    if(app.confirming&&app.confirming!==st.strict_exit?.challenge)app.confirming=null;
    var autoChanged=applyAutoExit(app,st);
    if(ready)checkDetails(app);
    else if(st.strict_exit?.blocked)app.ips[0]={message:'严格出口锁定，放行后可检测浏览器 IP'};
    var bootKey=JSON.stringify([st.bootstrap,st.ipinfo,st.last_check_retry,st.last_interruption,st.exit_detection]),expired=app.report&&Math.abs(Date.now()/1000-app.report.stamp)>300;
    var bootChanged=bootKey!==app.bootKey;app.bootKey=bootKey;
    var qualityKey=JSON.stringify([st.dns_quality,st.checks?.dns,st.checks?.stamp,st.dns_transport_note]),qualityChanged=qualityKey!==app.qualityKey;app.qualityKey=qualityKey;
    if((changed||expired||!ready)&&(app.report||app.privacyTask))discardReview(app,expired?'结果已超过 5 分钟，请重测':'线路已变化，已清除旧评分。需要时可重新检测。',true);
    else if(changed||restored||bootChanged||availability||autoChanged){paintIPs(app,true);if(changed||restored||availability)drawReview(app);}
    else if(qualityChanged){
        reconcile(app.ipPanel.querySelector('.ip-exit-dns'),exitDnsTile(app));
        reconcile(app.ipPanel.querySelector('.ip-dns-quality'),dnsQualityCard(app));
    }
    paintState(app,st);
    guardNotice(app);paintTraffic(app,record);paintSources(app);paintMinis(app);drawSwitchHistory(app);
    var applied={selector:'节点热切换',reload:'核心热重载',restart:'核心重启',fallback:'回退重启',unchanged:'配置未变'}[st.apply_mode];
    if(!app.versionLabel){
        app.versionLabel=span('ip-muted');app.sampleLabel=span('');
        set(app.end,app.versionLabel,span('ip-muted','已连接 ',clockNode(app,'connected'),' · 核心运行 ',clockNode(app,'core')),span('ip-muted',icon('pulse'),app.sampleLabel));
    }
    textValue(app.versionLabel,'iProxy 2.2.9-r1  ·  Mihomo '+(st.core||'未安装')+(applied?' · 上次应用方式为'+applied:''));
    textValue(app.sampleLabel,' '+(app.watchTask?Math.min(2,app.interval):app.interval)+' 秒采样  ·  '+dateTime(Date.now()/1000,true));updateClocks(app);
    if(app.topology?.d.open)drawTopology(app,app.topology);
    if(app.connectionDialog?.d.open){if(changed||restored)app.connectionDialog.invalidate();app.connectionDialog.tick(changed||restored);}
}
async function refresh(app,record){
    if(app.polling)return app.polling;
    app.polling=boundedStatus().then(function(s){
        if(!s||s.ok===false||typeof s.running!=='boolean')throw new Error();
        paint(app,s,record);app.lastStatusMs=monotonicMs();
    }).catch(function(){
        if(app.statusUnknown)return;
        app.statusUnknown=true;app.connectionDialog?.invalidate();app.exitWait=null;app.confirming=null;clearDetails(app);app.ips[1]={message:'状态读取失败，出口信息已失效'};app.autoExitKey=null;discardReview(app,'请重新检测');
        paintState(app,app.st);app.badgeKey=null;
        set(app.guard,span('ip-chip ip-bad','保护未确认'));
        app.alertKey=null;updateClocks(app);
        say(app.alert,'无法读取运行状态，以下为上次采样。请检查 rpcd 与服务日志。');
        if(app.live)paintTraffic(app,false);
    }).finally(function(){app.polling=null;app.probeView?.();});
    return app.polling;
}
async function runAction(app,action,where){
    if(app.readonly)return false;
    try{
        say(where,'正在提交…','ip-hint');
        var result=await api[action]();
        if(result.ok&&['stop','restart'].includes(action))discardReview(app,'核心状态已变化，请重测');
        if(result.ok&&action==='stop')app.justStopped=true;
        if(result.ok&&action==='restart')app.justStopped=false;
        say(where,result.message||(result.ok?'已提交':'操作失败'),result.ok?'ip-hint':'ip-bad');
        if(result.ok&&where===app.toast)window.setTimeout(function(){if(where.textContent===result.message)set(where);},6000);
        window.setTimeout(function(){refresh(app);},550);
        return !!result.ok;
    }catch(_){say(where,'没有收到操作结果，请检查服务状态。');return false;}
}
async function syncNodes(app,dialog,ctx,redraw){
    if(app.syncing||app.readonly)return;
    app.syncing=true;
    try{
        if(!await runAction(app,'sync',dialog.msg))return;
        for(var i=0;i<95&&dialog.d.open;i++){
            var before=app.st;
            await wait(2000);
            if(!dialog.d.open||document.hidden)continue;
            if(app.st===before)await refresh(app,false);
            if(app.statusUnknown)continue;
            var st=app.st;
            if(!st.sync?.busy){
                var data=await readCatalog();
                ctx.catalog.splice(0,ctx.catalog.length,...data);redraw();
                say(dialog.msg,st.sync?.message||'已重新读取节点',/失败/.test(st.sync?.message||'')?'ip-warn':'ip-hint');
                return;
            }
        }
        say(dialog.msg,'同步尚未完成，请稍后刷新。','ip-warn');
    }catch(_){say(dialog.msg,'无法读取同步结果，请稍后重试。');}
    finally{app.syncing=false;}
}
async function save(app,dialog,ctx){
    if(app.readonly||dialog.d.busy)return;
    var before=app.cfg.main,after=ctx.main,issue=settings.strictIssue(after,ctx.catalog);
    if(issue){say(dialog.msg,issue.message,'ip-warn');return;}
    if(flag(before,'enabled')&&flag(before,'transparent',true)&&flag(before,'kill_switch',true)&&
      (!flag(after,'enabled')||!flag(after,'transparent',true)||!flag(after,'kill_switch',true))&&
      !window.confirm('这会解除断网保护，受管设备可能恢复直连。确定保存吗？'))return;
    dialog.busy(true);say(dialog.msg,'正在保存 iProxy 配置…','ip-hint');
    try{
        var touched=await config.save(app.cfg,ctx);
        if(!touched){dialog.d.close();return;}
        discardReview(app,'配置已更新，请重测');
        app.cfg=await config.load();paintIPs(app);
        var ok=true,prior=app.signature,switching=Object.keys(roles).some(function(r){
            return [r,r+'_mode',r+'_id'].some(function(k){return before[k]!==after[k];});
        });
        if(!app.st.supervising||app.justStopped){
            try{ok=(await api.restart()).ok;app.justStopped=false;}catch(_){ok=false;}
        }else if(flag(app.cfg.main,'enabled')){
            try{ok=(await api.reload()).ok;}catch(_){ok=false;}
        }
        app.feedkey=null;
        dialog.d.close();
        if(ok)window.setTimeout(function(){if(app.toast.textContent.includes('请等待运行状态更新'))set(app.toast);},6500);
        say(app.toast,ok?'已保存。请等待运行状态更新。':'配置已保存，服务重载未确认，请在设置中重新启动。',ok?'ip-hint':'ip-warn');
        if(ok&&switching&&flag(app.cfg.main,'enabled')){
            var ticket=app.switchTicket={};
            followStatus(app,function(){
                var st=app.st;
                if(ticket!==app.switchTicket||app.statusUnknown)return false;
                if(app.signature===prior||st.exit_ip?.pending)return true;
                if(st.strict_exit?.enabled)return !st.exit_ip;
                return !st.healthy||flag(app.cfg.main,'auto_exitip',true)&&!st.exit_ip;
            });
        }else await refresh(app);
        if(!flag(app.cfg.main,'enabled')&&(ctx.tab==='sources'||ctx.sourcesChanged)&&ctx.rows.some(function(s){return s['.type']==='source'&&flag(s,'enabled',true);}))
            await runAction(app,'sync',app.toast);
    }catch(err){say(dialog.msg,err.message||'读取配置失败，请刷新后核对保存结果。');}
    finally{dialog.busy(false);}
}
function closeBtn(m){return button('取消',null,function(){m.d.close();},'ip-plain');}
async function edit(app,tab,editIndex,add){
    var m=modal('设置','settings','ip-settings'),form,ctx=config.draft(app.cfg);
    Object.assign(ctx,{readonly:app.readonly,status:app.st,tab:tab||'basic',editIndex:editIndex,add:add,catalog:[],
        pick:function(r){picker(app,r,{ctx:ctx,refresh:function(){form.refresh();}});},
        sync:function(){syncNodes(app,m,ctx,function(){form.refresh();});}});
    set(m.body,box('ip-muted','正在读取节点…'));
    await Promise.all([readCatalog().then(function(v){ctx.catalog=v;}).catch(function(){say(m.msg,'未能获取节点目录。现有设置仍可查看，固定节点请同步后再选。','ip-warn');}),
        api.interfaces().then(function(r){ctx.interfaces=Array.isArray(r?.interfaces)?r.interfaces:[];}).catch(function(){ctx.interfaces=[];})]);
    if(!m.d.open)return;
    form=settings.render(ctx);set(m.body,form.node);
    var buttons=box('ip-tools');
    async function action(name){
        if(app.pendingAction)return;
        app.pendingAction=true;
        var previous=Array.from(buttons.children).map(function(btn){var d=btn.disabled;btn.disabled=true;return d;});
        try{await runAction(app,name,m.msg);}
        finally{
            app.pendingAction=false;
            Array.from(buttons.children).forEach(function(btn,i){btn.disabled=previous[i];});
        }
    }
    if(!app.readonly){
        append(buttons,[button('校验核心','shield',function(){action('install');}),
            button('重新启动','refresh',function(){action('restart');}),
            button('停止核心','pause',async function(){
                var c=app.cfg.main,locked=flag(c,'enabled')&&flag(c,'transparent',true)&&flag(c,'kill_switch',true);
                if(window.confirm(locked?'停止核心并保留断网保护？受管设备将无法联网。':'当前配置不保留断网保护，停止核心后设备可能直接联网。继续吗？'))await action('stop');
            },'ip-danger')]);
        buttons.children[1].disabled=!flag(app.cfg.main,'enabled');
        set(m.foot,buttons,box('ip-tools',closeBtn(m),button('保存并应用','check',function(){if(form.validate())save(app,m,ctx);},'ip-primary')));
    }else say(m.msg,'当前账号只有查看权限。','ip-warn');
}

// Both dialogs consume the dashboard sampler. Never launch another status
// loop or accept the last completed batch while a new request is queued.
function measurementActions(app,m,loadResults,sync){
    var online=button('检测线路','pulse',function(){return start(false);});
    var offline=button('独立测速','pulse',function(){return start(true);});
    online.title='先测已加载链路。未加载的节点单独测速，不经过当前前置或落地，仅用于比较单节点。';
    offline.title='独立测速不经过当前前置或落地，仅用于比较单节点。';
    var job=null,busy=false;
    function buttons(){
        var disabled=app.readonly||app.statusUnknown||!!job||busy||app.syncing;
        online.disabled=!!disabled||!app.st.running;
        offline.disabled=!!disabled||!!app.st.running;
        if(sync)sync.disabled=!!disabled;
    }
    function cadence(active){
        if(!!app.watchTask===active)return;
        app.watchTask=active;
        if(app.interval>2&&app.root.isConnected)startSamples(app);
    }
    function track(offline,id){
        job={id:id,offline:offline,run:app.st.diagnostic_run,start:monotonicMs(),seen:false};
        cadence(true);buttons();
    }
    async function finish(message,warning,reload){
        job=null;busy=true;cadence(false);buttons();
        try{
            if(reload&&loadResults)await loadResults();
            if(m.d.open)say(m.msg,message,warning?'ip-warn':'ip-hint');
        }catch(_){if(m.d.open)say(m.msg,'结果读取失败，请点击「刷新列表」重试。','ip-warn');}
        finally{busy=false;buttons();}
    }
    function progress(){
        if(!m.d.open||busy)return;
        var st=app.st,active=st.running?st.probe:st.standalone;
        if(!job&&!app.statusUnknown&&active?.running&&active.check_id&&(st.running||loadResults))track(!st.running,active.check_id);
        buttons();
        if(!job)return;
        var elapsed=monotonicMs()-job.start;
        if(elapsed>390000)return finish('长时间未收到检测结果，请稍后刷新。',true,false);
        if(app.statusUnknown){say(m.msg,'暂时无法读取进度，等待状态恢复。','ip-warn');return;}
        if(job.offline===!!st.running||!job.offline&&job.run!==st.diagnostic_run)
            return finish('运行状态已变化，请刷新后重新检测。',true,false);
        if(!active||active.check_id!==job.id){
            if(job.seen||elapsed>30000)return finish('未能核对本轮检测，请刷新后重试。',true,false);
            return;
        }
        job.seen=true;
        var count=(active.done||0)+' / '+(active.total||0)+' · '+(active.ok||0)+' 可用 · '+(active.failed||0)+' 失败';
        if(active.running===false)return finish(active.message||'检测完成 · '+count,!!active.error,true);
        var message=(active.message||'检测中')+' · '+count+(active.workers?' · '+active.workers+' 并发':'');
        if(m.msg.textContent!==message)say(m.msg,message,'ip-hint');
        // During long scans refresh at most one page of visible results at a
        // time. The final full read also refreshes sorting, filters and totals.
        if(loadResults&&active.done>0&&job.done!==active.done&&elapsed>=(job.nextRead||0)){
            job.done=active.done;job.nextRead=elapsed+8000;
            loadResults(true).catch(function(){/* A transient page failure can wait for the final read. */});
        }
    }
    async function start(offlineOnly){
        if(job||busy||app.readonly||app.statusUnknown||offlineOnly===!!app.st.running)return;
        busy=true;buttons();say(m.msg,'正在提交线路检测…','ip-hint');
        try{
            var result=await api[offlineOnly?'standalone_probe':'probe']();
            if(!m.d.open)return;
            if(!result.ok||!result.check_id){say(m.msg,result.message||'未能提交检测，请稍后重试。','ip-warn');return;}
            track(offlineOnly,result.check_id);
            say(m.msg,result.message||'等待检测进度…','ip-hint');
            busy=false;
            refresh(app,false);
        }catch(_){if(m.d.open)say(m.msg,'未收到检测回执，请稍后刷新。','ip-warn');}
        finally{busy=false;buttons();}
    }
    app.probeView=progress;
    m.d.addEventListener('close',function(){if(app.probeView===progress){app.probeView=null;cadence(false);}},{once:true});
    progress();
    return [online,loadResults?offline:null];
}
function measuredNode(node,role){
    var paths=node.paths||{},sample=paths[role],label='';
    function measured(v){return !!v&&(v.delay>0||v.alive===false||!!v.error||v.history?.length>0);}
    // A measured failure for this role takes precedence over a successful
    // independent test: the latter says nothing about this route.
    if(!measured(sample)){
        if(measured(node.independent)){sample=node.independent;label='独立';}
        else{
            var r=Object.keys(roles).find(function(k){return measured(paths[k]);});
            if(r){sample=paths[r];label=roles[r];}
            else if(measured(node)){sample=node;label='最近';}
        }
    }
    var done=measured(sample),ok=done&&sample.delay>0&&sample.alive!==false&&!sample.error;
    return Object.assign({},node,{current:(node.current_roles||[]).includes(role),delay:ok?sample.delay:0,
        alive:done?ok:null,history:sample?.history||[],error:sample?.error,measurement:label,stamp:sample?.stamp});
}
function nodeCard(node,selected,choose,disabled){
    var auto=!node.id,caption=auto?'自动优选':node.name;
    var head=box('ip-row',auto?span('ip-green',icon('auto')):null,span('ip-nodename ip-ellipsis',caption),
        selected?span('ip-check',icon('check')):null);
    var meta=box('ip-row',span('ip-muted ip-ellipsis',auto?'全部已启用来源':node.source),
        node.current?span('ip-pill ip-green','使用中'):null);
    var group=node.kind&&node.kind!=='node';
    var note=box('ip-row ip-node-test',span('ip-protocol',auto?'按延迟择优':(node.kind==='subscription'?'订阅 · ':node.kind==='group'?'策略组 · ':'')+String(node.type||'').toUpperCase()),auto?
        span('ip-pill',node.count+' 个'):group&&node.alive==null?span('ip-pill',node.count+' 个成员'):delayTag(node.delay,node.alive===false,node.measurement));
    var track=box('ip-track'),hist=(node.history||[]).slice(-6);
    if(!hist.length&&node.alive!=null)hist=[node.delay||0];
    for(var i=0;i<6;i++){
        var t=hist[i-6+hist.length],dot=box('');
        if(t!=null){dot.style.background=t>0?t<300?'#24ca92':t<800?'#fabe56':'#fa6576':'#fa6576';dot.title=t>0?t+' ms':'检测失败';}
        track.append(dot);
    }
    var independent=node.measurement==='独立'?null:node.independent;
    var b=el('button','ip-node'+(selected?' ip-picked':''),head,meta,note,track,
        group&&node.alive!=null?box('ip-muted',node.count+' 个成员 · 当前策略'):null,
        node.error?box('ip-muted',node.error):null,independent?box('ip-muted',independent.alive?'独立测速 '+independent.delay+' ms':(independent.error||'独立测速失败')):null);
    b.type='button';b.title=auto?'跨全部公共节点自动选择':node.name+' · '+node.source;
    if(node.stamp)b.title+=' · '+dateTime(node.stamp);
    b.setAttribute('aria-pressed',String(selected));b.setAttribute('aria-label',caption);
    b.onclick=choose;b.disabled=disabled;
    return b;
}
async function picker(app,start,parent,filter){
    var m=modal('节点选择','node','ip-picker'),ctx=parent?parent.ctx:config.draft(app.cfg);
    var local=Object.assign({},ctx.main),role=start||'main',dirty=new Set(),limit=40;
    set(m.body,box('ip-muted','读取节点目录…'));
    if(!parent){
        ctx.catalog=[];
        try{ctx.catalog=await readCatalog();}catch(_){say(m.msg,'未能读取节点目录，请检查订阅缓存和服务日志。');}
    }
    if(!m.d.open)return;
    var tabs=box('ip-tools ip-tabs'),active=box('ip-summary'),grid=box('ip-nodes'),more=box('ip-more');
    var search=el('input','ip-entry'),source=el('select','ip-entry'),sort=el('select','ip-entry');
    search.type='search';search.placeholder='搜索节点或协议';
    search.setAttribute('aria-label','搜索节点');source.setAttribute('aria-label','筛选来源');sort.setAttribute('aria-label','排序方式');
    sort.add(new Option('默认顺序','default'));sort.add(new Option('延迟优先','delay'));sort.add(new Option('名称排序','name'));
    var details=box('ip-summary'),summary=box('ip-summary');
    var listEpoch=0;
    async function updateList(partial){
        if(partial&&reload.disabled)return;
        var attempt=++listEpoch;
        reload.disabled=true;
        try{
            if(partial){
                var displayed=Array.from(grid.children).find(function(n){return n.dataset.resource!=='@auto';});
                var idx=ctx.catalog.findIndex(function(n){return n.id===displayed?.dataset.resource;});
                if(idx<0)return;
                var offset=Math.floor(idx/100)*100,page=await api.catalog(offset,100);
                if(attempt!==listEpoch||!m.d.open||page.offset!==offset||page.total!==ctx.catalog.length||
                    !Array.isArray(page.nodes)||!page.nodes.every(function(n,i){return n.id===ctx.catalog[offset+i]?.id;}))return;
                ctx.catalog.splice(offset,page.nodes.length,...page.nodes);draw();
                return;
            }
            var rows=await readCatalog();
            if(attempt!==listEpoch||!m.d.open)return;
            ctx.catalog=rows;renderSources(source.value);draw();
        }finally{if(attempt===listEpoch)reload.disabled=false;}
    }
    var reload=button('刷新列表','refresh',async function(){
        try{await updateList();if(!app.watchTask)say(m.msg,'');}
        catch(_){say(m.msg,'刷新失败，保留原有列表。');}
    },'',true);
    var sync=button('同步节点','refresh',async function(){
        var task=syncNodes(app,m,ctx,function(){renderSources(source.value);draw();});
        app.probeView?.();await task;app.probeView?.();
    });
    var probes=measurementActions(app,m,updateList,sync);
    function renderSources(wanted){
        var sources=Array.from(new Set(ctx.catalog.map(function(n){return n.source;})));
        set(source,new Option('全部来源',''));sources.forEach(function(s){source.add(new Option(s,s));});
        source.value=sources.includes(wanted)?wanted:'';
    }
    function choose(n){
        if(app.readonly)return;
        local[role+'_mode']=n?'fixed':'auto';
        if(n)local[role+'_id']=n.id;else delete local[role+'_id'];
        if(role==='post')delete local.post_match;
        dirty.add(role);draw();
    }
    function draw(){
        var items=ctx.catalog.map(function(n){return measuredNode(n,role);});
        var mode=roleMode(local,role),key=local[role+'_id'],pick=items.find(function(n){return n.id===key;});
        var on=role==='main'||flag(local,role),s=search.value.trim().toLowerCase();
        var filtered=items.filter(function(n){return (!source.value||n.source===source.value)&&(!s||[n.name,n.type,n.source].join(' ').toLowerCase().includes(s));});
        if(sort.value==='delay')filtered.sort(function(a,b){return (a.delay||Infinity)-(b.delay||Infinity);});
        if(sort.value==='name')filtered.sort(function(a,b){return a.name.localeCompare(b.name,'zh-CN');});
        if(!sort.value||sort.value==='default')filtered.sort(function(a,b){return Number(a.kind==='node')-Number(b.kind==='node');});
        patchDisplay(tabs,Object.keys(roles).map(function(r){
            var b=button(roles[r],null,function(){role=r;search.value='';limit=40;renderSources('');draw();},r===role?'ip-on':'');
            b.setAttribute('aria-pressed',String(r===role));return b;
        }));
        var selected=mode==='auto'?'自动优选':pick?pick.name:!key&&role==='post'&&local.post_match?'按名称匹配落地节点':!key&&role==='post'&&items.length===1?items[0].name:'请重新选择';
        var online=filtered.filter(function(n){return n.alive===true;}).length,measured=filtered.filter(function(n){return n.alive!=null;}).length;
        patchDisplay(details,span('ip-muted',measured?'可用 '+online+' / 已测 '+measured:'暂无测速'),span('ip-pill',filtered.length+' 个候选'));
        patchDisplay(active,span('ip-muted','当前选择'),span('ip-label',selected),!on?span('ip-pill ip-warn','尚未启用'):null);
        var ids=new Set(),duplicates=new Set();
        items.forEach(function(n){if(ids.has(n.id))duplicates.add(n.id);ids.add(n.id);});
        var nextCards=[];
        if(!s&&!source.value){var auto=nodeCard({count:items.filter(function(n){return !n.kind||n.kind==='node';}).length,history:items.find(function(n){return n.current;})?.history},mode==='auto',function(){choose(null);},app.readonly);auto.dataset.resource='@auto';nextCards.push(auto);}
        filtered.slice(0,limit).forEach(function(n){
            var tile=nodeCard(n,mode==='fixed'&&key===n.id,function(){choose(n);},app.readonly||duplicates.has(n.id));
            if(duplicates.has(n.id))tile.title='存在重复节点，请先区分来源或名称';
            tile.dataset.resource=duplicates.has(n.id)?'@duplicate:'+nextCards.length:n.id;nextCards.push(tile);
        });
        var oldCards=new Map(Array.from(grid.children).map(function(n){return [n.dataset.resource,n];}));
        nextCards.forEach(function(n,i){var old=oldCards.get(n.dataset.resource);if(old){oldCards.delete(n.dataset.resource);n=reconcile(old,n);}if(grid.children[i]!==n)grid.insertBefore(n,grid.children[i]||null);});
        oldCards.forEach(function(n){n.remove();});
        patchDisplay(more,filtered.length>limit?button('加载更多 · 还有 '+(filtered.length-limit)+' 个',null,function(){limit+=60;draw();}):
            !filtered.length?span('ip-muted',items.length?'没有匹配的节点':'请先保存公共订阅或 SOCKS5 节点，然后同步。'):null);
        patchDisplay(summary,span('ip-muted',parent?'确认后返回设置，保存后生效':dirty.size?'将应用 '+Array.from(dirty).map(function(r){return roles[r];}).join('、'):'点击卡片选择节点'));
        confirm.disabled=app.readonly||!dirty.size;
    }
    var confirm=button(parent?'确认选择':'保存并应用','check',async function(){
        for(var r of dirty){
            if(roleMode(local,r)==='fixed'&&ctx.catalog.filter(function(n){return n.id===local[r+'_id'];}).length!==1){
                say(m.msg,roles[r]+'的节点已失效或重名，请重新选择。');return;
            }
        }
        for(var r of dirty){
            var k=r+'_id';ctx.main[r+'_mode']=local[r+'_mode'];
            if(local[k])ctx.main[k]=local[k];else delete ctx.main[k];
            if(r==='post')delete ctx.main.post_match;
        }
        if(parent){m.d.close();parent.refresh();}else await save(app,m,ctx);
    },'ip-primary');
    search.oninput=source.onchange=sort.onchange=function(){limit=40;draw();};
    renderSources(filter);
    set(m.body,box('ip-row',tabs,box('ip-tools',reload,sync,probes)),
        box('ip-row ip-filters',box('ip-tools',source,search,sort),details),active,grid,more,
        box('ip-muted ip-footnote','检测线路时，未加载的节点会独立测速，不经过当前前置或落地，仅用于比较单节点。停核后可用「独立测速」。卡片优先显示当前链路位置的延迟，其他结果标明来源，灰色表示未测。'),
        box('ip-muted','前置和后置需在「设置 → 代理链路」独立启用。保存后优先热切换，实际应用方式见首页底部。'));
    set(m.foot,summary,box('ip-tools',closeBtn(m),confirm));draw();
}
function checkPanel(st){
    var checks=st.checks||{};
    function probe(key,label,symbol){
        var status=st.running?checks[key]:null;
        var done=typeof status?.ok==='boolean';
        var tone=!done?'':status.ok?'ip-green':'ip-bad';
        var result=done?(status.ok?'通过':'失败'):'未检测';
        var description=st.running?status?.message||'等待检测结果':'核心已停止';
        if(key==='https'&&done&&status.ok&&status.fallback)result='备用站通过';
        if(done&&Number.isFinite(status.ms))result+=' · '+status.ms+' ms';
        return box('ip-address ip-check-'+key,box('ip-row',box('ip-key',icon(symbol),label),span('ip-pill '+tone,result)),box('ip-label',description));
    }
    return box('ip-routeinfo ip-checks',probe('https','出口 HTTPS 204','globe'),probe('dns','DNS 解析','dns'));
}
function loadPanel(app){
    var cap=app.st.capacity||{}, active=app.st.running?cap.items||[]:[];
    var configured=config.draft(app.cfg).rows.filter(function(r){return r['.type']==='limit'&&flag(r,'enabled',true);});
    if(!configured.length&&!active.length&&!cap.message)return null;
    var pools=new Map();
    active.forEach(function(item){
        var key=item.pool?'pool:'+item.pool:'node:'+item.id;
        if(!pools.has(key))pools.set(key,[]);
        pools.get(key).push(item);
    });
    var auto=flag(app.cfg.main,'capacity_auto',true);
    var panel=box('ip-loads',box('ip-row',title('traffic','限额占用'),box('ip-tools',
        cap.quiet?span('ip-pill ip-warn','已减少额外探测'):null,
        span('ip-muted',auto?'自动分配已开启':'仅监测占用'))));
    if(cap.message&&app.st.running)panel.append(box('ip-muted',cap.message));
    function rate(v){return Number.isFinite(v)?String(+(v/125000).toFixed(3)):'—';}
    function datum(name,value,max,unit){
        return box('ip-data',span('ip-muted',name),span('ip-measure',value,
            span('ip-muted',max>0?' / '+max+unit:' '+unit)));
    }
    var sets=Array.from(pools.values()).sort(function(a,b){
        function rank(rows){return (rows.some(function(x){return x.current;})?2:0)+(rows[0].busy?1:0);}
        return rank(b)-rank(a);
    });
    sets.forEach(function(members){
        var n=members[0], used=members.some(function(x){return x.current;});
        var percent=Number.isFinite(n.load)?Math.round(n.load*10)/10:null;
        var bar=box('ip-meter'), progress=box('');
        if(percent!=null){
            progress.style.width=Math.max(0,Math.min(100,percent))+'%';
            if(n.busy)progress.style.background='var(--orange)';
            bar.append(progress);
        }
        var capName=n.pool?'共享组 · '+n.pool:n.name;
        var role=roles[n.role]||n.role||'线路';
        var source=n.pool?members.map(function(row){return row.name;}).join('、'):n.source!==n.name?n.source:'';
        panel.append(box('ip-load',
            box('ip-quotahead',box('ip-row',box('ip-label',capName),
                span('ip-pill '+(n.busy?'ip-warn':used?'ip-green':''),n.busy?'繁忙':used?'使用中':'待选')),
                box('ip-muted',role+(source?' · '+source:''))),
            datum('下载',rate(n.down),n.down_mbps,' Mbps'),datum('上传',rate(n.up),n.up_mbps,' Mbps'),
            datum('并发会话',number(n.active),n.sessions,''),box('ip-util',span(n.busy?'ip-warn':'ip-green',percent==null?'—':percent+'%'),bar)));
    });
    if(!active.length)panel.append(box('ip-muted',app.st.running?'暂无采样。请确认限额对应的节点已同步、启用并参与运行。':'核心启动后显示实时占用。'));
    else {
        var reserve=+app.cfg.main.capacity_reserve||0;
        panel.append(box('ip-muted','占用率取下载、上传和会话中最高的一项。'+(reserve?'会话容量先扣除 '+reserve+' 个预留名额，至少按 1 个计算。':'')+'按核心可见连接估算，不会强制限速。'));
    }
    return panel;
}
function timingPanel(st){
    var sample=st.running&&st.metrics?.window;
    var ready=sample&&Number.isInteger(sample.count)&&sample.count>0;
    var site=!ready?'':sample.fallback===true?'备用检测站 · ':sample.fallback===false?'主检测站 · ':'';
    function metric(label,v){
        return box('ip-time',span('ip-muted',label),span('ip-label',Number.isFinite(v)&&v>=0?v+' ms':'—'));
    }
    return box('ip-timing',
        box('ip-row',title('pulse','出口链路实测'),span('ip-pill',ready?site+'最近 '+sample.count+' 次成功':st.running?'等待成功采样':'核心已停止')),
        ready?box('ip-times',metric('首字节 P50',sample.p50_ms),metric('首字节 P95',sample.p95_ms),
            metric('P95 − P50',sample.spread_ms),metric('本次 TLS 完成至首字节',sample.wait_ms)):null,
        ready&&st.metrics.phase_window?box('ip-times',...['connect_ms','tls_ms','wait_ms'].flatMap(function(k){var w=st.metrics.phase_window[k]||{},name={connect_ms:'SOCKS 建连',tls_ms:'TLS 握手',wait_ms:'TLS 后首字节'}[k];return [metric(name+' P50',w.p50_ms),metric(name+' P95',w.p95_ms)];})):null,
        ready&&st.capacity?.items?.some(function(x){return x.busy;})?box('ip-muted ip-warn','部分配置了限额的线路接近容量上限。可对照当前负载与延迟趋势排查拥塞；不代表已确认拥塞。'):null,
        box('ip-muted','完整链路 HTTPS 健康探测；首字节耗时是实测，不是所有用户请求。SOCKS 建连包含本机协商和目标拨号，不等于远端 TCP RTT。不同层的延迟不可直接相减推断中转；仅用于网络性能诊断。'));
}
function topology(app){
    var m=modal('网络拓扑','route','ip-topology');app.topology=m;
    drawTopology(app,m);
    var probe=measurementActions(app,m);
    set(m.foot,box('ip-muted','逻辑路径 · 随状态采样刷新'),box('ip-tools',probe,
        button('检测设置','pulse',function(){m.d.close();edit(app,'checks');}),
        button('线路限额','traffic',function(){m.d.close();edit(app,'limits');}),
        button('代理链路设置','settings',function(){m.d.close();edit(app,'chain');},'ip-primary')));
}
function drawTopology(app,m){
    var st=app.st,c=app.cfg.main,metrics=st.metrics||{},last=flag(c,'post')?'post':'main';
    var visible=JSON.stringify([st.strict_exit,st.request_latency,st.healthy,st.running,st.groups,st.checks,st.capacity,st.message,metrics,st.guard_bound,st.traffic?.connections,app.ips[1]?.geo?.ip,app.hidden,st.bootstrap,st.switching,st.regional,st.switch_error,st.last_interruption,st.last_check_retry,st.interruptions,st.exit_detection,c]);
    if(m.stamp===visible)return;m.stamp=visible;
    var graph=box('ip-graph'+(st.healthy&&!st.strict_exit?.blocked?' ip-connected':''));
    function step(label,sym,name,tag,role){
        var tile=el(role?'button':'div','ip-tile'+(role==='post'?' ip-exit':''),icon(sym));
        if(role){tile.type='button';tile.title='选择'+roles[role]+'节点';tile.setAttribute('aria-label',tile.title);tile.onclick=function(){m.d.close();picker(app,role);};}
        var node=box('ip-phase',box('ip-key',label),tile,box('ip-label',name),tag);
        graph.append(node);
    }
    step('客户端','device',flag(c,'transparent',true)?c.lan||'br-lan':'SOCKS5',span('ip-pill',number(st.traffic?.connections)+' 连接'));
    step('软路由','logo','iProxy',span('ip-pill '+(st.running?'ip-green':''),st.running?'运行中':'已停止'));
    ['pre','main','post'].forEach(function(r){
        if(r!=='main'&&!flag(c,r))return;
        var g=group(app,r);
        step(roles[r]+' · '+(roleMode(c,r)==='auto'?'全局自动':'指定方案'),r==='post'?'pin':r==='pre'?'chain':'node',
            st.running?([g.resource&&g.resource!==g.node?g.resource:'',g.node||g.now||'等待核心'].filter(Boolean).join(' → ')):'未运行',delayTag(g.delay),r);
    });
    var lat=st.request_latency||{};
    step('目标网络','globe','互联网',span('ip-pill '+(st.healthy?'ip-green':'ip-warn'),st.healthy?(Number.isFinite(lat.ttfb_ms)?'最终延迟 '+lat.ttfb_ms+' ms':'探测正常 · 等待延迟'):'未就绪'));
    function branch(sym,label,v){return box('ip-address',box('ip-key',icon(sym),label),box('ip-label',v));}
    var media=group(app,'media');
    var geo=app.ips[1]?.geo;
    var direct=app.directRules||0;
    var info=box('ip-routeinfo',
        branch('dns','引导 / 节点 DNS',(st.bootstrap?.configured||['自动']).join(' · ')+' / '+(st.bootstrap?.node||['继承引导']).join(' · ')+(st.bootstrap?.message?' · '+st.bootstrap.message:'')),
        branch('dns','普通 DNS · DoH',roles[last]+' → '+(c.dns||'https://1.1.1.1/dns-query').split('?')[0]+(c.dns_fallback?' · 含备用 DoH':'')),
        branch('pin','最终出口 IP',geo?(app.hidden?'已隐藏':geo.ip+' · '+locationName(geo)):'可在首页点击「检测 IP / DNS」'),
        branch('play','流媒体分流',flag(c,'stream')?(media.node||media.now||'等待运行数据'):'未单独启用'),
        branch('route','直连例外',direct+' 条设备规则 · '+(c.device_default==='direct'?'默认直连':'区域绕过 '+(c.region&&c.region!=='none'?c.region:'关闭'))));
    var regionInfo=st.regional||{};
    var switchInfo=(st.switching||[]).map(function(r){return branch('auto',roles[r.role.toLowerCase()]+' · 自定义切换',
        [r.message, r.delay==null?'':'延迟 '+r.delay+' ms','失败 '+(r.failed||0)+' 次'].filter(Boolean).join(' · '));});
    var rulesInfo=regionInfo.message?box('ip-routeinfo',branch('route','区域规则',regionInfo.message),
        (regionInfo.items||[]).map(function(row){return branch('book',row.name==='region-site'?'域名规则':'IP 规则',row.source+(row.stamp?' · '+dateTime(row.stamp):'')+(row.auto?' · 自动更新':' · 固定快照'));})):null;
    var switchingInfo=switchInfo.length||st.switch_error?box('ip-routeinfo',switchInfo,st.switch_error?branch('pulse','自动切换诊断',st.switch_error):null):null;
    var stats=box('ip-stats',counter('SOCKS 建连',metrics.connect_ms,'ms'),counter('TLS 握手',metrics.tls_ms,'ms'),counter('首字节总耗时',metrics.ttfb_ms,'ms'),counter('近期抖动',metrics.jitter_ms,'ms'));
    patchDisplay(m.body,box('ip-row',box('ip-label','默认代理路径'),stateTag(st.strict_exit?.blocked?'严格出口锁定':st.healthy?'出口及 DNS 正常':'链路未就绪',st.healthy&&!st.strict_exit?.blocked?'ip-green':'ip-warn')),
        graph,checkPanel(st),box('ip-routeinfo',branch('clock','线路总延迟（HTTPS 首字节）',dnsMs(lat.ttfb_ms)),branch('pulse','最近实际探测',lat.stamp?dateTime(lat.stamp)+' · HTTPS '+dnsMs(lat.https_ms)+' · DNS '+dnsMs(lat.dns_ms):'等待成功探测')),st.running&&st.checks?.stamp?box('ip-muted ip-lastcheck','上次检测 '+dateTime(st.checks.stamp)):null,
        st.running&&!st.healthy&&st.message?box('ip-alert ip-warn',st.message):null,
        st.last_interruption?box('ip-muted','上次中断 · '+st.last_interruption):null,
        st.last_check_retry?box('ip-muted',st.last_check_retry):null,
        st.exit_detection?box('ip-routeinfo',branch('pulse','出口检测服务统计','本进程累计 / 最近一小时请求数'),Object.entries(st.exit_detection).map(function(pair){var d=pair[1];return branch('clock',pair[0],d.requests+' 次 / '+d.hourly+' 次 · 成功 '+d.successes+' · 失败 '+d.failures+' · 取消 '+d.canceled+(d.ms==null?'':' · '+d.ms+' ms')+(d.cooldown?' · 冷却 '+d.cooldown+' 秒':'')+(d.last?' · '+d.last:''));})):null,
        st.interruptions?.length?box('ip-routeinfo',branch('clock','断网事件记录','本进程最近 50 条'),st.interruptions.slice().reverse().map(function(e){return branch('pulse',dateTime(e.stamp),e.reason+' · '+e.mode+' · '+(e.recovered_at?'恢复 '+Math.max(0,e.recovered_at-e.stamp)+' 秒':'未记录恢复'));})):null,loadPanel(app),switchingInfo,rulesInfo,info,stats,timingPanel(st),
        flag(c,'stream_check')&&st.healthy&&st.message?.includes('Netflix')?box('ip-muted',st.message):null,box('ip-muted','点击代理节点可更换线路。拓扑展示已配置角色和核心当前选路。延迟为各组到测试目标的耗时，不能逐段相加。'),
        box('ip-muted','直连设备和域名例外可走其他路径。DNS 路径表示普通查询策略，实际解析器出口需单独验证。'));
}
function drawSwitchHistory(app){
    var m=app.switchHistory;if(!m?.d.open)return;
    var rows=(app.st.switch_history||[]).slice().reverse();
    var key=JSON.stringify(rows);if(m.historyKey===key)return;m.historyKey=key;
    patchDisplay(m.body,box('ip-muted','最多保留最近 100 条，路由器重启后清空。只记录实际观测到的节点变化；核心继承策略未提供具体原因时不猜测。'),
        rows.length?rows.map(function(r){return box('ip-address ip-switch-record',box('ip-row',box('ip-label',roles[String(r.role).toLowerCase()]||r.role),span('ip-muted',dateTime(r.stamp))),
            box('ip-label',r.before||'—',icon('arrow'),r.after||'—'),box('ip-row',span('ip-pill ip-green',r.detail||'原因未知'),span('ip-muted','节点延迟 '+dnsMs(r.before_delay)+' → '+dnsMs(r.after_delay))),
            box('ip-muted',[Number.isFinite(r.failed)?'连续失败 '+r.failed+' 次':'',Number.isFinite(r.slow)?'延迟超标 '+r.slow+' 次':'',Number.isFinite(r.delay)?'触发检测 '+r.delay+' ms':''].filter(Boolean).join(' · ')));}):box('ip-muted','暂无节点切换记录'));
}
function showSwitchHistory(app){app.switchHistory=modal('节点切换记录','clock','ip-picker');drawSwitchHistory(app);set(app.switchHistory.foot,button('关闭',null,function(){app.switchHistory.d.close();},'ip-plain'));}
function isolateStandalone(root){
    // LuCI themes may place their menu toggle above our fixed panel. Hide only
    // siblings outside the mounted view, leaving scripts and styles untouched.
    if(!root.isConnected)return;
    document.documentElement?.classList.add('iproxy-standalone-page');
    for(var n=root;n&&n!==document.body;n=n.parentElement){
        var parent=n.parentElement;if(!parent)break;
        Array.from(parent.children).forEach(function(other){if(other!==n&&!['SCRIPT','STYLE','LINK','META'].includes(other.tagName))other.setAttribute('data-iproxy-standalone-hidden','');});
    }
}
function stopStandaloneSamples(app){if(app.timer!=null){window.clearInterval(app.timer);app.timer=null;}}
function startStandaloneSamples(app){
    stopStandaloneSamples(app);app.timer=window.setInterval(function(){if(!app.root.isConnected){if(app.attached)stopStandaloneSamples(app);return;}if(!app.attached){app.attached=true;isolateStandalone(app.root);}if(!document.hidden)return refreshStandalone(app);},app.interval*1000);
}
function paintStandalone(app,st){
    var sig=pathKey(st);
    if(app.signature!==sig){app.obsoleteCheck=app.st.exit_ip?.check_id;app.ips=[];app.autoExitKey=null;app.signature=sig;}
    app.st=st;app.statusUnknown=false;anchorClock(app,st);
    applyAutoExit(app,st);recordSample(app,monitorSample(st));
    patchDisplay(app.state,runBadge(app,st));patchDisplay(app.connection,span('','已连接 · LuCI 会话'),span('',' · 线路 ',clockNode(app,'connected')));
    paintMinis(app);
}
async function refreshStandalone(app){
    if(app.polling)return app.polling;
    app.polling=boundedStatus().then(function(st){
        if(!st||st.ok===false||typeof st.running!=='boolean')throw new Error('status');
        paintStandalone(app,st);
    }).catch(function(){
        app.statusUnknown=true;app.ips=[];app.autoExitKey=null;
        textValue(app.connection,'连接中断或登录已失效，请重新登录');patchDisplay(app.state,runBadge(app,app.st));paintMinis(app);
    }).finally(function(){app.polling=null;});return app.polling;
}
function renderStandalone(kind,initial,writable){
    var app={standaloneKind:kind,readonly:!writable,interval:intervalChoice(),hidden:hiddenChoice(),samples:[],st:{},ips:[],statusUnknown:true,minis:{},state:box(''),connection:span('ip-muted','正在连接…')};
    var stamp=span('ip-mini-stamp'),short=span('ip-mini-brief'),body=box('ip-mini-body'),name=miniKinds[kind][0];
    var back=button('返回网页内悬浮','attach',function(){returnStandalone(kind);},'ip-plain',true);
    var close=button('关闭'+name,'close',function(){stopStandaloneSamples(app);stopClock(app);window.close();},'ip-plain',true);
    var dashboard=button('打开主面板','go',function(){openDashboard(app);},'ip-on ip-mini-dashboard');
    var mini=box('ip-mini ip-mini-detached ip-mini-'+kind,box('ip-mini-head',box('ip-mini-drag',icon(miniKinds[kind][1]),span('ip-mini-name',name),stamp,short),back,close),body);
    app.minis[kind]={kind:kind,win:mini,body:body,stamp:stamp,short:short};
    document.documentElement?.classList.add('iproxy-standalone-page');
    app.root=box('ip-shell ip-mini-window ip-standalone',el('style','',theme.css),box('ip-standalone-tools',app.state,sampleChoice(app),button('切换 IP 隐藏','hide',function(){toggleHidden(app);},'ip-plain',true)),mini,box('ip-standalone-footer',app.connection,box('ip-standalone-actions',dashboard,button('重新连接','refresh',function(){window.location.reload();},'ip-plain'))));
    document.title='iProxy · '+name;
    if(initial&&initial.ok!==false&&typeof initial.running==='boolean')paintStandalone(app,initial);else {patchDisplay(app.state,runBadge(app,app.st));paintMinis(app);}
    listenInterval(app,function(){startStandaloneSamples(app);refreshStandalone(app);});
    startStandaloneSamples(app);startClock(app);if(app.statusUnknown)refreshStandalone(app);
    window.setTimeout(function(){isolateStandalone(app.root);},100);
    var observer=watchWidth(body,function(){paintMinis(app);});
    window.addEventListener?.('pagehide',function(){stopStandaloneSamples(app);stopClock(app);observer?.disconnect();});
    window.addEventListener?.('pageshow',function(e){if(e.persisted){startStandaloneSamples(app);startClock(app);refreshStandalone(app);}});
    document.addEventListener?.('visibilitychange',function(){if(app.root.isConnected&&!document.hidden)refreshStandalone(app);});
    return app.root;
}
return view.extend({
    handleSave:null,handleSaveApply:null,handleReset:null,
    load:function(){
        var k=monitorParam('iproxy-mini');
        if(Object.prototype.hasOwnProperty.call(miniKinds,k))return Promise.all([null,config.writable().catch(function(){return false;}),api.status().catch(function(){return null;})]);
        return Promise.all([config.load(),config.writable(),api.status().catch(function(){return null;})]);
    },
    render:function(data){
        var standalone=monitorParam('iproxy-mini');
        if(Object.prototype.hasOwnProperty.call(miniKinds,standalone))return renderStandalone(standalone,data[2],data[1]);
        var app={interval:intervalChoice(),hidden:hiddenChoice(),cfg:data[0],readonly:!data[1],samples:[],st:{},ips:[],state:box(''),guard:box(''),alert:box('ip-slot'),toast:box('ip-slot'),
            traffic:box('ip-panel ip-live'),ipPanel:box('ip-panel ip-public'),feeds:box('ip-feeds'),headSources:box('ip-blocktitle ip-subhead'),end:box('ip-row ip-end')};
        if(!app.cfg.main)return box('ip-alert','无法读取 iProxy 配置，请检查 LuCI 权限。');
        var header=box('ip-head',box('ip-brand',span('ip-logo',icon('logo')),'iProxy',app.state,app.guard),
            box('ip-tools',button('节点选择','node',function(){picker(app,'main');}),button('网络拓扑','route',function(){topology(app);}),
            button('核心日志','book',function(){showLogs(app);}),button('切换记录','clock',function(){showSwitchHistory(app);}),miniLaunch(app,'all'),button('设置','settings',function(){edit(app,'basic');})));
        var root=box('ip-shell ip-root',el('style','',theme.css),header,app.alert,app.toast,app.traffic,app.ipPanel,app.headSources,app.feeds,app.end);
        app.root=root;
        app.toast.setAttribute('role','status');app.alert.setAttribute('role','status');
        if(data[2]&&data[2].ok!==false)paint(app,data[2]);
        else {say(app.alert,'暂时无法读取状态。正在重试…');paintSources(app);paintIPs(app);}
        startSamples(app);startClock(app);
        listenInterval(app,function(){startSamples(app);refresh(app);});
        // Independent windows are navigated pages and are never disposed with the dashboard.
        window.addEventListener?.('message',function(e){
            var k=e.data?.kind;
            if(e.origin!==window.location.origin||e.data?.type!=='iproxy-return'||!Object.prototype.hasOwnProperty.call(miniKinds,k)||e.source!==app.popups?.[k])return;
            delete app.popups[k];if(!app.minis?.[k])openMini(app,k);
            try{e.source.postMessage({type:'iproxy-return-ack',kind:k},e.origin);}catch(_){}
        });
        window.addEventListener?.('pagehide',function(e){app.connectionDialog?.d.close();app.dnsCacheDialog?.d.close();if(app.mapConsent){app.mapConsent=null;paintIPs(app);}clearDetails(app);app.exitWait=null;app.confirming=null;app.autoExitKey=null;stopSamples(app);stopClock(app);disposeMinis(app);if(!e.persisted){app.dnsResize?.disconnect();Object.values(app.live?.plots||{}).forEach(function(p){p.destroy();});}});
        window.addEventListener?.('pageshow',function(e){if(e.persisted&&app.root.isConnected){startSamples(app);startClock(app);refresh(app);}});
        document.addEventListener?.('visibilitychange',function(){if(app.root.isConnected&&!document.hidden){startSamples(app);refresh(app);}else if(app.root.isConnected&&externalWindows(app).length)startSamples(app);});
        var requested=monitorParam('iproxy-inline'),showSettings=monitorParam('iproxy-settings')==='basic';
        if(Object.prototype.hasOwnProperty.call(miniKinds,requested)||showSettings)window.setTimeout(function(){
            if(!app.root.isConnected)return;
            if(Object.prototype.hasOwnProperty.call(miniKinds,requested))openMini(app,requested);
            if(showSettings)edit(app,'basic');
            cleanMonitorIntent();
        },100);
        return root;
    }
});
