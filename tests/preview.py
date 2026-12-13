"""Build the single-file local preview from the real LuCI UI and test fixtures."""
from pathlib import Path
import sys
here=Path(__file__).resolve().parent
base=here.parent/'root/www/luci-static/resources'
html="""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; form-action 'none'; base-uri 'none'">
<title>iProxy 2.2.9-r1 · 离线交互预览</title>
<style>
body{margin:0;padding:18px 12px 30px;background:#0a121b;font:14px/1.5 Arial,"Microsoft YaHei",sans-serif;color:#e5eef6}
main{max-width:1000px;margin:0 auto}
.demo-top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:5px 3px}
.demo-tag{font-size:12px;display:inline-block;padding:4px 8px;background:#263b45;color:#9fe6ce;border-radius:6px;margin-right:8px}
.demo-desc{color:#9aaec0;font-size:12px;margin-top:6px}
.demo-top button,.demo-top select{background:#152635;border:1px solid #314c5e;padding:7px 10px;border-radius:8px;color:#c7dedf;cursor:pointer}
.demo-top button:hover{border-color:#51cba9}
.ip-shell select,.ip-shell input,.ip-shell textarea{font-family:inherit}
@media(max-width:600px){body{padding:8px 5px}.demo-top{padding:8px}}
</style></head>
<body><main>
<div class="demo-top"><div><div><span class="demo-tag">离线预览</span>iProxy 2.2.9-r1</div>
<div class="demo-desc">数据均为模拟。将鼠标移到「公网出口」的提示上查看建议，点击「伪装检测」查看明细。请勿输入真实订阅或密码。</div></div>
<div><button id="retry" type="button">模拟严格出口重试</button> <button id="geoFallback" type="button">模拟 IPinfo 限流</button> <button id="check" type="button">模拟 DNS 超时</button> <button id="fault" type="button">模拟核心退出</button> <button id="reset" type="button">重置示例</button></div></div>
<div class="demo-top" style="justify-content:flex-start"><label for="example">伪装检测示例</label>
<select id="example"><option value="warning">系统与握手提示</option><option value="clean">六项一致</option><option value="partial">部分站点无响应</option><option value="split">多个公网出口</option><option value="empty">全部超时</option></select>
<span class="demo-desc" id="exampleNote" role="status">切换示例后，请查看下方「公网出口」。</span></div>
<div id="mount"></div>
<noscript>请保存到本地并用支持 JavaScript 的现代浏览器打开。</noscript>
</main>
<script>
'use strict';
"""
fixture=(here/'luci-integration.cjs').read_text()
fixture=fixture[fixture.index('const cfg ='):fixture.index('async function run()')].replace('if (process.env.DEBUG)','if (false)')
html+=fixture
html+="""
const baseclass={extend:x=>x},view=baseclass;
function E(tag,attrs){const n=document.createElement(tag); for(const [k,v] of Object.entries(attrs)) n.setAttribute(k,v);return n;}
let update, lastUpdate, previewTimer=null, previewSeconds=2, previewReady=false;
function schedulePreview(){
    if(previewTimer!==null)clearInterval(previewTimer);
    previewTimer=previewReady&&update?setInterval(update,previewSeconds*1000):null;
}
const poll={
    add(fn,seconds=2){
        if(update&&update!==fn)throw new Error('检测到重复的状态轮询');
        update=lastUpdate=fn;previewSeconds=Number(seconds);schedulePreview();return true;
    },
    remove(fn){
        if(fn!==update)return false;
        update=null;schedulePreview();return true;
    }
};
let fetch=async url=>{
    if(url==='offline-ipquery')return {ok:true,json:async()=>({ip:geo.ip})};
    if(url==='offline')return {ok:true,json:async()=>({...geo})};
    throw new Error('演示仅提供离线样本');
};
st.exit_detection={ipify:{requests:14,hourly:8,successes:13,failures:1,canceled:0,ms:680,cooldown:0,last:'通过'},aws:{requests:6,hourly:4,successes:2,failures:1,canceled:3,ms:920,cooldown:0,last:'竞速取消'},ipsb:{requests:3,hourly:3,successes:1,failures:2,canceled:0,ms:1400,cooldown:45,last:'HTTP 429'}};
st.interruptions=[{stamp:now-120,reason:'模拟 HTTPS / DNS 检测超时',mode:'global',recovered_at:now-93}];
let stopped=false,failedDNS=false,exampleMode='warning';
let dnsPreviewKey=null;
function reroute(){
    const c=cfg.main;
    const enabled=c.enabled==='1';
    const lock=enabled&&c.transparent==='1'&&c.kill_switch==='1';
    const live=enabled&&!stopped;
    st.supervising=st.healthy=st.running=live;
    st.guard=st.guard_bound=lock;
    st.groups=[];
    nodes.forEach(n=>n.current=false);
    if(live){
        for(const r of ['pre','main','post']){
            if(r!=='main' && c[r]!=='1')continue;
            const options=nodes.filter(n=>n.role===r);
            const pick=c[r+'_mode']==='fixed'?options.find(n=>n.id===c[r+'_id']):options.filter(n=>n.alive).sort((a,b)=>a.delay-b.delay)[0];
            if(pick){pick.current=true;st.groups.push(group(r.toUpperCase(),pick));if(!pick.alive)st.healthy=false;}
        }
        if(c.stream==='1'&&st.groups.length)st.groups.push({...st.groups.at(-1),name:'MEDIA'});
    }
    st.message=st.healthy?'出口及 DNS 正常':live?'模拟节点超时，等待恢复。':lock?'核心已停止，受管设备仍被拦截。':'服务已暂停。';
    st.checks={stamp:Math.floor(Date.now()/1000),https:{ok:st.healthy,ms:207,message:st.healthy?'HTTP 204':'连接超时'},
        dns:{ok:st.healthy&&!failedDNS,ms:failedDNS?1000*+(c.test_timeout||6):68,message:failedDNS||!st.healthy?'DNS 检测超时':'已解析 '+(c.dns_test_host||'example.org')}};
    if(failedDNS&&live){
        st.healthy=false;st.message='DNS 检测超时。请检查出口 DoH 和落地节点的连通性。';
        st.last_interruption=new Date().toTimeString().slice(0,8)+' · DNS 检测超时';
        if(c.confirm_retry!=='0')st.last_check_retry='DNS 复试仍然超时';
    }
    const dnsKey=JSON.stringify([live,st.groups.map(g=>g.id),c.dns,c.dns_fallback,c.dns_optimize,c.dns_consistency,c.dns_quality_mode,c.dns_cache_size]);
    let samples=dnsPreviewKey===null?dnsDemoSamples:dnsPreviewKey===dnsKey?st.dns_quality.samples:[];
    if(live&&dnsPreviewKey!==null){const d=st.checks.dns;samples=[...samples,{stamp:st.checks.stamp,ms:d.ms,ok:d.ok,timeout:!d.ok}].slice(-40);}
    st.dns_quality=live?dnsDemo(c,samples):{};
    if(c.strict_exit==='1')st.strict_exit={enabled:true,blocked:true,approved:st.strict_exit?.approved,reason:'等待出口检测'};
    else delete st.strict_exit;
    if(st.healthy&&(st.strict_exit||c.auto_exitip!=='0'))completeExit();
    else st.exit_ip=null;
    if(dnsPreviewKey!==null&&dnsPreviewKey!==dnsKey){
        st.apply_mode=live?'reload':'restart';
        st.diagnostic_run=(parseInt(st.diagnostic_run,16)+1).toString(16).padStart(16,'0');
    }
    dnsPreviewKey=dnsKey;
    document.getElementById('check').textContent=failedDNS?'恢复 DNS':'模拟 DNS 超时';
    document.getElementById('check').disabled=!live;
    if(document.getElementById('retry'))document.getElementById('retry').disabled=!st.healthy;
    document.getElementById('fault').textContent=stopped?'模拟核心恢复':'模拟核心退出';
}
function mocked(spec,args){
    const params={};(spec.params||[]).forEach((k,i)=>params[k]=args[i]);
    if(spec.object==='iproxy'&&spec.method==='status'){
        st.server_time=Math.floor(Date.now()/1000);
        if(st.exit_ip?.demoRetry&&st.exit_ip.retry_at<=st.server_time)completeExit();
    }
    let data=reply({params:['',spec.object,spec.method,params]}).result[1];
    if(spec.object==='uci'&&spec.method==='commit'){stopped=false;reroute();}
    if(spec.object==='iproxy'){
        if(['selfreport','timing','stack'].includes(spec.method)){
            if(exampleMode==='empty'||exampleMode==='partial'&&spec.method!=='selfreport')data={ok:false};
            if(exampleMode==='clean'&&spec.method==='stack')data.os='macOS';
            if(exampleMode==='clean'&&spec.method==='timing')Object.assign(data,{tcp:18,tls:20,suspected:false});
            if(exampleMode==='split'&&spec.method!=='selfreport')data.ip='198.51.100.97';
        }
        if(['restart','stop'].includes(spec.method)){
            stopped=spec.method==='stop';reroute();
            data.message=stopped?'模拟核心已停止':'模拟核心已启动';
            setTimeout(()=>lastUpdate?.(),30);
        }
        if(spec.method==='status'&&!st.running){data.traffic={};data.metrics={};}
    }
    if(spec.expect){const key=Object.keys(spec.expect)[0];return structuredClone(data[key]??spec.expect[key]);}
    return structuredClone(data);
}
const declared=[];
const rpc={declare:spec=>{
    declared.push({object:spec.object,method:spec.method});
    return async (...args)=>mocked(spec,args);
}};
"""
for name,source in [('theme','iproxy/theme.js'),('config','iproxy/configuration.js'),('settings','iproxy/settings.js'),('privacy','iproxy/privacy.js'),('demo','view/iproxy.js')]:
    body=(base/source).read_text()
    if name=='privacy':
        marker='function clientHints(){'
        if body.count(marker)!=1:
            raise ValueError('Check preview client fixture against privacy.js')
        body=body.replace(marker,marker+"return {os:'macOS',zone:'America/New_York'};")
    body=body.replace('https://api.ipquery.io/?format=json','offline-ipquery')
    body=body.replace('link.href=s[1];',"link.title='仅模拟查询 · 离线模式';")
    if name=='demo':
        body=body.replace("link.href='https://ip.skk.moe/';","link.textContent='仅模拟查询 · 离线模式';")
        body=body.replace('路由器经代理向 IP.SB 查询出口 IP，并可向 IPinfo.io 查询该地址的归属地。点击「检测 IP / DNS」后，本页还会在换线并放行后重测浏览器 IP（IP.SB）和出口 DNS（含 Akamai 观测）。伪装检测需单独发起。','预览不联网。点击「模拟严格出口重试」后可手动检测，再核对示例 IP 并确认放行。')
        # Seed chart data only in the preview, without driving the entire UI
        # through 61 synthetic RPC calls, paints and synchronous layouts.
        marker='app.root=root;'
        if body.count(marker)!=1:
            raise ValueError('Check dashboard chart seed against iproxy.js')
        body=body.replace(marker,marker+"""
        for(let i=60;i>0;i--){
            const row=monitorSample({traffic:traffic()});
            row.time-=i*app.interval*1000;
            recordSample(app,row);
        }
""")
        body=body.replace('手动检测会访问 IPQuery、incolumitas 和 tls.peet.ws。浏览器按本机分流访问 IPQuery，查询站可见请求来源。','离线示例模拟纽约的 macOS 浏览器和 Linux 出口。正式插件需要手动发起检测。')
        body=body.replace('以下链接由当前浏览器打开，可能走不同线路。','预览中已停用以下外部链接。')
        body=body.replace("https://api.ip.sb/geoip","offline")
        body=body[:body.index('function mapLayer(')]+"""
// Original schematic. No map tiles, external links or remote requests.
function mapLayer(){
    const map=svg('svg',{viewBox:'0 0 480 236',preserveAspectRatio:'xMidYMid slice',class:'ip-map-frame',role:'img','aria-label':'纽约 · 布鲁克林离线位置示意图'});
    const path=(d,fill,extra)=>svg('path',{d,fill,...extra});
    const land=(d,n)=>map.append(path(d,'url(#blocks'+n+')',{stroke:'#b9d7d1','stroke-width':1.8}));
    const patterns=[-24,28,-11].map((angle,i)=>svg('pattern',{id:'blocks'+i,width:32,height:21,patternUnits:'userSpaceOnUse',patternTransform:'rotate('+angle+')'},
        svg('rect',{width:32,height:21,fill:'#edf0ef'}),
        path('M0 0H32M0 11H32M0 0V21M12 0V21M22 0V21','none',{stroke:'#fff','stroke-width':1.6}),
        path('M0 0H32M0 0V21','none',{stroke:'#d2dcdf','stroke-width':1.3})));
    map.append(svg('defs',{},patterns),svg('rect',{width:480,height:236,fill:'#9ddcea'}));
    land('M-5 -5H215L143 84L142 97L134 108L127 113L123 137L102 152L71 148L62 174L21 193L-5 183Z',0);
    land('M235 -6L259 -6L235 24L206 65L199 78L178 96L169 90L172 71Z',1);
    land('M282 -6H490V167L461 150L416 161L417 181L399 196L378 194L365 170L342 177L332 153L311 158L295 176L303 212L277 232L244 225L221 215L197 189L184 154L172 132L186 111L212 87L226 67L257 41Z',2);
    land('M35 243L55 200L120 161L148 158L161 198L144 243Z',2);
    land('M349 231Q419 205 490 181L493 198L360 243L313 242Z',2);
    [
      'M203 49L225 18L233 23L208 55Z','M305 57L328 41L342 51L322 71L314 75Z',
      'M196 157L211 140L224 153L210 174Z','M58 198L92 190L87 203L61 219Z',
      'M410 42L480 10V36L419 68Z','M277 180L291 164L296 181L287 192Z',
      'M344 141L363 151L350 163L336 153Z','M62 106L89 98L102 110L77 117Z'
    ].forEach(d=>map.append(path(d,'#a9dabc')));
    const roads='M-5 128C75 90 89 110 128 97S173 64 234 57S351 101 485 45M-10 189L61 141Q79 115 100 147L156 186L199 184Q223 171 281 161T360 97L415 74L495 85M-5 71L53 94Q82 105 107 67L162 48L200 26M154 240Q93 183 136 164L138 118L174 81L238 -6M365 -5L348 44L365 78L457 153M178 94L204 122L222 149L248 220M283 -6L254 52L259 99Q241 138 209 166L187 205M210 107L248 104L331 93L393 135L439 130L485 151M281 115L284 40L263 16M318 11L446 53';
    for(const [stroke,width] of [['#fff',5],['#a7b9d2',3.2],['#d7deed',1.3]])map.append(path(roads,'none',{stroke,'stroke-width':width,'stroke-linejoin':'round'}));
    const label=(x,y,text,size=12,c='#485c73',weight=500)=>map.append(svg('text',{x,y,fill:c,'text-anchor':'middle','font-size':size,'font-weight':weight,'paint-order':'stroke',stroke:'#fff','stroke-width':3},text));
    label(151,84,'纽约',17,'#26384e',650);label(151,103,'New York',18,'#26384e',700);
    label(319,121,'布鲁克林',14);label(363,48,'Queens',14);label(66,137,'Jersey City');
    label(113,212,'Staten Island');label(365,213,'Jamaica Bay',11,'#337794');
    map.append(svg('circle',{cx:240,cy:118,r:11,fill:'#1770dd',opacity:.2}),svg('circle',{cx:240,cy:118,r:6,fill:'#176bce',stroke:'#fff','stroke-width':2.5}));
    const google=span('ip-map-google','在 Google 地图中打开',icon('go'));google.style.left='10px';google.title='离线预览已停用外部链接';
    return box('ip-map-layer',map,google,span('ip-map-credit','离线示意图 · 非实测位置'));
}
"""+body[body.index('function geoCards('):]
    html+='const '+name+'=(()=>{\n'+body+'\n})();\n'
html+="""
(async()=>{
    reroute();
    const mount=document.getElementById('mount');
    mount.append(demo.render(await demo.load()));
    if(typeof location!=='undefined'&&new URLSearchParams(location.search).has('iproxy-mini'))return;
    document.getElementById('retry').onclick=()=>{
        if(!st.healthy)return;
        st.strict_exit={enabled:true,blocked:true,approved:'198.51.100.80',reason:'模拟出口检测超时，保持锁定'};
        st.exit_ip={ok:false,demoRetry:true,check_id:String(++exitSequence),retry_at:Math.floor(Date.now()/1000)+60,failures:1,message:'等待重试，可立即手动检测'};
        lastUpdate?.();
    };
    document.getElementById('check').onclick=()=>{failedDNS=!failedDNS;reroute();lastUpdate?.();};
    const fallback=document.getElementById('geoFallback');
    fallback.onclick=()=>{
        fallbackGeo=!fallbackGeo;
        fallback.textContent=fallbackGeo?'恢复 IPinfo':'模拟 IPinfo 限流';
        if(st.exit_ip?.ok)updateGeo();
        lastUpdate?.();
    };
    document.getElementById('fault').onclick=()=>{stopped=!stopped;reroute();lastUpdate?.();};
    document.getElementById('reset').onclick=()=>location.reload();
    const scenario=document.getElementById('example');
    scenario.value='warning';
    scenario.onchange=()=>{
        const b=document.querySelector('[aria-label="开始伪装检测"]');
        const note=document.getElementById('exampleNote');
        if(b.disabled){scenario.value=exampleMode;note.textContent='请先恢复模拟核心及 DNS，或等待当前检测完成。';return;}
        exampleMode=scenario.value;
        note.textContent='已切换示例，结果见「公网出口」。';
        b.click();
    };
    document.querySelector('[aria-label="检测 IP / DNS"]').click();
    // Finish the mock IP / DNS lookup before running the preview-only example.
    for(let i=0;i<50;i++){
        await Promise.resolve();
        const ready=document.querySelector('[aria-label="检测 IP / DNS"]');
        const check=document.querySelector('[aria-label="开始伪装检测"]');
        if(ready&&!ready.disabled&&check&&!check.disabled){check.click();break;}
    }
    previewReady=true;schedulePreview();
})();
</script></body></html>
"""
Path(sys.argv[1]).write_text(html,encoding='utf-8')
