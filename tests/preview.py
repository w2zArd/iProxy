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
<title>iProxy 2.2.2-r1 · 离线交互预览</title>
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
<div class="demo-top"><div><div><span class="demo-tag">离线预览</span>iProxy 2.2.2-r1 正式版</div>
<div class="demo-desc">数据均为模拟。将鼠标移到「公网出口」的提示上查看建议，点击「伪装检测」查看明细。请勿输入真实订阅或密码。</div></div>
<div><button id="check" type="button">模拟 DNS 超时</button> <button id="fault" type="button">模拟核心退出</button> <button id="reset" type="button">重置示例</button></div></div>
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
const fetch=async url=>{
    if(url==='offline-ipquery')return {ok:true,json:async()=>({ip:geo.ip})};
    if(url==='offline')return {ok:true,json:async()=>({...geo})};
    throw new Error('演示仅提供离线样本');
};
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
    if(failedDNS&&live){st.healthy=false;st.message='DNS 检测超时。请检查出口 DoH 和落地节点的连通性。';}
    const dnsKey=JSON.stringify([live,st.groups.map(g=>g.id),c.dns,c.dns_fallback,c.dns_optimize,c.dns_consistency,c.dns_quality_mode]);
    let samples=dnsPreviewKey===null?dnsDemoSamples:dnsPreviewKey===dnsKey?st.dns_quality.samples:[];
    if(live&&dnsPreviewKey!==null){const d=st.checks.dns;samples=[...samples,{stamp:st.checks.stamp,ms:d.ms,ok:d.ok,timeout:!d.ok}].slice(-40);}
    st.dns_quality=live?dnsDemo(c,samples):{};dnsPreviewKey=dnsKey;
    st.exit_ip=st.healthy&&c.auto_exitip!=='0'?{ok:true,geo:structuredClone(geo),stamp:Math.floor(Date.now()/1000),auto:true}:null;
    document.getElementById('check').textContent=failedDNS?'恢复 DNS':'模拟 DNS 超时';
    document.getElementById('check').disabled=!live;
    document.getElementById('fault').textContent=stopped?'模拟核心恢复':'模拟核心退出';
}
function mocked(spec,args){
    const params={};(spec.params||[]).forEach((k,i)=>params[k]=args[i]);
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
        body=body.replace(marker,marker+"return {os:'macOS',zone:'Asia/Tokyo'};")
    body=body.replace('https://api.ipquery.io/?format=json','offline-ipquery')
    body=body.replace('link.href=s[1];',"link.title='仅模拟查询 · 离线模式';")
    if name=='demo':
        body=body.replace("link.href='https://ip.skk.moe/';","link.textContent='仅模拟查询 · 离线模式';")
        body=body.replace('连接就绪后经代理出口自动查询 IP.SB（可关闭）；手动检测另查询浏览器 IP 及 DNS。结果仅代表本次请求。','预览不联网，IP 和归属地均为示例。')
        body=body.replace('手动检测会访问 IPQuery、incolumitas 和 tls.peet.ws。浏览器按本机分流访问 IPQuery，查询站可见请求来源。','离线示例模拟东京的 macOS 浏览器和 Linux 出口。正式插件需要手动发起检测。')
        body=body.replace('以下链接由当前浏览器打开，可能走不同线路。','预览中已停用以下外部链接。')
        body=body.replace("var browser=fetch('https://api.ip.sb/geoip',","var browser=fetch('offline',")
    html+='const '+name+'=(()=>{\n'+body+'\n})();\n'
html+="""
(async()=>{
    reroute();
    const mount=document.getElementById('mount');
    mount.append(demo.render(await demo.load()));
    if(typeof location!=='undefined'&&new URLSearchParams(location.search).has('iproxy-mini'))return;
    document.getElementById('check').onclick=()=>{failedDNS=!failedDNS;reroute();lastUpdate?.();};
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
    const original=Date.now;
    const step=previewSeconds*1000;
    let t=original()-60*step;
    try{
        Date.now=()=>t;
        for(let i=0;i<61;i++){await update();t+=step;}
    }finally{Date.now=original;}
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
