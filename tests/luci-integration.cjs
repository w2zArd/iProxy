// Chromium against unmodified OpenWrt 24.10 LuCI JS and CSS with local ubus fixtures.
// OPENWRT_ROOT should point to an extracted OpenWrt rootfs with LuCI installed.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../root');
const web = path.resolve(process.env.OPENWRT_ROOT || 'openwrt', 'www');
const env = {
  media:'/luci-static/bootstrap',resource:'/luci-static/resources',scriptname:'/cgi-bin/luci',
  pathinfo:'/admin/services/iproxy', documentroot:'/www',
  requestpath:['admin','services','iproxy'], dispatchpath:['admin','services','iproxy'],
  pollinterval:5, ubuspath:'/ubus/', token:'mock',sessionid:'mock',nodespec:{satisfied:true},
  apply_rollback:90,apply_holdoff:4,apply_timeout:5,apply_display:1.5
};
const html = `<!doctype html><html lang="zh-CN" data-darkmode="false"><head>
<meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1.0">
<link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
<link rel="stylesheet" media="only screen and (max-device-width:854px)" href="/luci-static/bootstrap/mobile.css">
<script src="/luci-static/resources/cbi.js"></script></head>
<body data-page="admin-services-iproxy">
<header><a class="brand">iStoreOS &nbsp; / &nbsp; 服务 &nbsp; &nbsp; &nbsp; &nbsp; iProxy &nbsp; · &nbsp; 界面预览（模拟数据）</a><div id="indicators" class="pull-right"></div></header>
<div id="maincontent" class="container"><div id="tabmenu" style="display:none"></div>
<script src="/luci-static/resources/luci.js?v=1"></script>
<script>L=new LuCI(${JSON.stringify(env)});</script>
<div id="view"><script>L.require('ui').then(function(ui){ui.instantiateView('iproxy');});</script></div></div></body></html>`;
// All addresses are TEST-NET examples. The browser uses only local scripts and fixtures.
const cfg = {
  main:{'.name':'main','.type':'main','.anonymous':false,'.index':0,enabled:'1',pre:'1',post:'1',lan:'br-lan',transparent:'1',socks_lan:'0',socks_pass:'abcdefgh',socks_user:'tester',kill_switch:'1',region:'none',device_default:'global',sniff:'1',domain_whitelist:'0',pre_mode:'auto',main_mode:'fixed',post_mode:'fixed',stream:'1',stream_check:'1',unified_delay:'1',tcp_concurrent:'1',auto_update:'1',update_hours:'12',interval:'300',tolerance:'50',dns:'https://1.1.1.1/dns-query',test_url:'https://www.gstatic.com/generate_204'},
  abc:{'.name':'abc','.type':'source','.anonymous':true,'.index':1,label:'奶云 MilkCloud',enabled:'1',role:'main',url:'https://example.org/sub?token=protected'},
  xyz:{'.name':'xyz','.type':'source','.anonymous':true,'.index':2,label:'星港 StarPort',enabled:'1',role:'main',url:'https://example.net/sub?token=other'},
  def:{'.name':'def','.type':'node','.anonymous':true,'.index':3,label:'深圳 · 入口',enabled:'1',role:'pre',server:'192.0.2.2',port:'1080',username:'example',password:'hidden'},
  ghi:{'.name':'ghi','.type':'node','.anonymous':true,'.index':4,label:'东京 · 住宅 01',enabled:'1',role:'post',server:'198.51.100.1',port:'1080'},
  pqr:{'.name':'pqr','.type':'node','.anonymous':true,'.index':5,label:'大阪 · 住宅 02',enabled:'1',role:'post',server:'198.51.100.2',port:'1080'},
  jkl:{'.name':'jkl','.type':'client','.anonymous':true,'.index':6,label:'客厅电视',enabled:'1',id:'02:00:00:00:00:08',action:'proxy'},
  mno:{'.name':'mno','.type':'client','.anonymous':true,'.index':7,label:'访客设备',enabled:'1',id:'192.168.1.99',action:'block'}
};
const now = Math.floor(Date.now()/1000);
const g = 1073741824;
const nodes = [];
function node(section,name,type,delay,current=false) {
  const i=nodes.length;
  const history=[-6,4,-4,0,7,16,2,-3,1,0].map((d,j)=>((i*3+j)%17===0 && j<9)?0:delay?Math.max(1,delay+d):j<5?251+d:0);
  nodes.push({id:(i+1).toString(16).padStart(32,'0'),role:section.role,name,source:section.label,type,delay,alive:!!delay,history,current});
}
node(cfg.def,cfg.def.label,'socks5',12,true);
[
  ['香港 Reality 01','vless',56],['日本 · 东京 02','vless',64],['香港 Reality 03','vless',59],['日本 · 东京 04','hysteria2',72],
  ['新加坡 01','trojan',93],['日本 · 大阪 03','vless',0],['美国 · 西雅图 01','hysteria2',183],['德国 · 法兰克福','vmess',249],
  ['英国 · 伦敦 01','trojan',281],['美国 · 洛杉矶 02','vless',165],['韩国 · 首尔 01','ss',78],['日本 · 东京 05','vmess',69],
  ['新加坡 02','hysteria2',99],['中国台湾 · 台北','vless',52],['澳大利亚 · 悉尼','trojan',0]
].forEach(([name,type,delay],i)=>node(i<10?cfg.abc:cfg.xyz,name,type,delay,i===1));
node(cfg.ghi,cfg.ghi.label,'socks5',81,true);
node(cfg.pqr,cfg.pqr.label,'socks5',97);
cfg.main.main_id=nodes[2].id;
cfg.main.post_id=nodes[16].id;
cfg.main.capacity_reserve='3';
cfg.home={'.name':'home','.type':'limit','.anonymous':true,'.index':8,enabled:'1',node_id:nodes[16].id,label:nodes[16].name,pool:'东京住宅',down_mbps:'80',up_mbps:'12.5',sessions:'45'};
cfg.trunk={'.name':'trunk','.type':'limit','.anonymous':true,'.index':9,enabled:'1',node_id:nodes[2].id,label:nodes[2].name,down_mbps:'300',up_mbps:'30',sessions:'200'};
cfg.stale={'.name':'stale','.type':'limit','.anonymous':true,'.index':10,enabled:'0',node_id:'f'.repeat(32),label:'旧套餐',sessions:'15'};
function group(name,n){
  return {name,now:n.role.toUpperCase()+' · '+(n.source===n.name?'':n.source+' / ')+n.name,
    node:n.name,source:n.source,id:n.id,type:n.type,delay:n.delay};
}
function quota(size,up,down,days,minutes) {
  const upload=Math.round(up*g),download=Math.round(down*g),total=size*g,used=upload+download;
  return {upload,download,total,used,remaining:total-used,days,expire:now+days*86400-1500,updated:now-minutes*60};
}
// Fixed mock-only samples, including one timeout. Never shipped as live metrics.
const dnsDemoSamples=[76,49,82,39,120,null,55,72,58,63,90,45].map((ms,i)=>({stamp:now-(11-i)*15,ms:ms===null?6000:ms,ok:ms!==null,timeout:ms===null}));
function dnsDemo(main,samples){
  const vals=samples.filter(x=>x.ok).map(x=>x.ms).sort((a,b)=>a-b), n=vals.length, count=samples.length;
  const diffs=samples.slice(1).flatMap((v,i)=>v.ok&&samples[i].ok?[Math.abs(v.ms-samples[i].ms)]:[]);
  const round=x=>Math.round(x*10)/10;
  const mode=main.dns_quality_mode||'balanced',optimize=main.dns_optimize!=='0',consistency=main.dns_consistency!=='0';
  return {mode,optimize,consistency,algorithm:optimize&&mode==='speed'?'arc':'lru',cache_size:main.dns_cache_size&&main.dns_cache_size!=='auto'?Number(main.dns_cache_size):optimize&&mode!=='balanced'?8192:4096,
    binding:{ok:consistency?true:null,group:main.post==='1'?'POST':'MAIN',message:consistency?'普通 DNS 配置绑定最终代理组；策略 DNS 仍遵循现有规则':'一致性诊断已关闭'},
    domain:main.dns_test_host||'example.org',count,success:n,failed:count-n,limit:40,
    mean_ms:n?round(vals.reduce((a,b)=>a+b,0)/n):null,p50_ms:n?round((vals[Math.floor((n-1)/2)]+vals[Math.floor(n/2)])/2):null,p95_ms:n?vals[Math.ceil(n*.95)-1]:null,
    jitter_ms:diffs.length?round(diffs.reduce((a,b)=>a+b,0)/diffs.length):null,failure_pct:count?round(100*(count-n)/count):null,
    timeout_pct:count?round(100*samples.filter(x=>x.timeout).length/count):null,cache_hit_pct:null,samples,stamp:samples.at(-1)?.stamp};
}
const st={
  dns_quality:dnsDemo(cfg.main,dnsDemoSamples),
  diagnostic_run:'0000000000000001',
  server_time:now,core_started_at:now-900,connected_at:now-800,
  request_latency:{stamp:now,ttfb_ms:207,https_ms:210,dns_ms:68,connect_ms:64,tls_ms:76,wait_ms:67},
  switch_history:[{stamp:now-120,role:'MAIN',before:'香港 Reality 01',after:'日本 · 东京 02',reason:'fault',detail:'故障自动转移',before_delay:0,after_delay:64,failed:2}],
  running:true,healthy:true,guard:true,guard_bound:true,lan_present:true,supervising:true,lan:'br-lan',
  checks:{https:{ok:true,message:'HTTP 204',ms:207},dns:{ok:true,message:'已解析 example.org',ms:68},stamp:now},
  core:'v1.19.34',updated:new Date((now-12*60)*1000).toISOString().replace('T',' ').slice(0,19),
  message:'出口及 DNS 正常 · Netflix 两个片目页可达，已优先选用该出口',
  sync:{busy:false,stamp:0,message:''},
  groups:[group('PRE',nodes[0]),group('MAIN',nodes[2]),group('POST',nodes[16]),group('MEDIA',nodes[16])],
  sources:[{label:cfg.abc.label,count:10,state:'已下载',quota:quota(600,4.8,31.1,29,12)},
    {label:cfg.xyz.label,count:5,state:'已下载',quota:quota(200,8,73,23,12)}],
  nodes:nodes.map(n=>({name:n.name,alive:n.alive,delay:n.delay})),
  total_nodes:nodes.length,alive_nodes:nodes.filter(n=>n.alive).length,
  metrics:{connect_ms:64,tls_ms:76,ttfb_ms:207,jitter_ms:8,failures:0,window:{count:12,p50_ms:202.5,p95_ms:226.7,spread_ms:24.2,wait_ms:67,fallback:false}}
};
const geo={ip:'203.0.113.18',country:'United States',country_code:'US',region:'New York',city:'Brooklyn',isp:'Example Fiber',asn:64512};
const writes=[],calls=[];
let exitSequence=0, fallbackGeo=false;
function updateGeo(stamp=Math.floor(Date.now()/1000)){
  const data={ok:true,ip:geo.ip,city:'Brooklyn',region:'New York',country:'US',org:'AS64512 Example Fiber',
      timezone:'America/New_York',lat:40.6794,lon:-73.9496,stamp};
  st.ipinfo=cfg.main.ipinfo_enabled==='0'?{disabled:true}:fallbackGeo?
      {...data,source:'IP.SB',warning:'IPinfo 查询已限流，暂用同一出口地址的 IP.SB 归属地。'}:
      {...data,source:'IPinfo.io',hostname:'nyc.example.org',postal:'11216'};
}
function completeExit(){
  const check_id=String(++exitSequence),stamp=Math.floor(Date.now()/1000);
  st.exit_ip={ok:true,check_id,geo:structuredClone(geo),stamp,ms:207};
  updateGeo(stamp);
  if(st.strict_exit?.enabled){
    st.exit_ip.next_check_at=stamp+(+cfg.main.strict_interval||+cfg.main.exit_retry_seconds||60);
    const approved=st.strict_exit.approved,blocked=approved!==geo.ip;
    st.strict_exit={enabled:true,blocked,approved,current:geo.ip,stamp,challenge:blocked?check_id.padStart(32,'0'):null,reason:blocked?'请核对本次出口地址':'出口与已确认地址一致'};
  }
  return check_id;
}
let sample=0, uploadTotal=248796424, downloadTotal=6100481057, nextSection=0;
function traffic() {
  const x=sample++;
  const up=Math.floor(318000+91000*Math.sin(x*0.84)+55000*(x%8)+90000*Math.cos(x*0.32));
  const down=Math.floor(5840000+2100000*Math.sin(x*0.35)+1100000*Math.cos(x*1.09)+(x%13===0?2600000:0));
  uploadTotal+=2*up; downloadTotal+=2*down;
  return {up,down,uploadTotal,downloadTotal,connections:48,proxied:42,relayed:38,threads:11,memory:54525952,categories:{proxy:{up,down,uploadTotal,downloadTotal,connections:42},direct:{up:Math.round(up/4),down:Math.round(down/5),uploadTotal:Math.round(uploadTotal/4),downloadTotal:Math.round(downloadTotal/5),connections:6}},forward:{available:true,up:10000,down:40000,uploadTotal:90000,downloadTotal:400000,flows:7}};
}
// A small model of the dashboard data for local browser testing only.
function capacities(tr){
  const groups=new Map(),items=[];
  for(const row of Object.values(cfg)){
    if(row['.type']!=='limit'||row.enabled==='0'||!st.running)continue;
    const n=nodes.find(entry=>entry.id===row.node_id);
    if(!n || (n.role!=='main'&&cfg.main[n.role]!=='1'))continue;
    const key=row.pool?'pool:'+row.pool:'node:'+n.id;
    if(!groups.has(key))groups.set(key,[]);
    groups.get(key).push({row,n});
  }
  for(const members of groups.values()){
    function min(k){return Math.min(...members.map(({row})=>+row[k]).filter(x=>x>0),Infinity);}
    const running=members.filter(({n})=>cfg.main[n.role+'_mode']!=='fixed'||cfg.main[n.role+'_id']===n.id);
    const live=running.some(({n})=>n.current)&&st.healthy;
    const up=live?tr.up:0,down=live?tr.down:0,active=live?tr.relayed:0;
    const sessions=min('sessions'),up_mbps=min('up_mbps'),down_mbps=min('down_mbps');
    const available=Math.max(1,sessions-(+cfg.main.capacity_reserve||0));
    const load=100*Math.max(active/available,up/125000/up_mbps,down/125000/down_mbps);
    const busy=load>=+(cfg.main.capacity_threshold||85);
    for(const {row,n} of running){
      const {id,name,source,role,current}=n;
      items.push({id,name,source,role,current,up,down,pool:row.pool||'',active,load,busy,
          sessions:isFinite(sessions)?sessions:0,up_mbps:isFinite(up_mbps)?up_mbps:0,down_mbps:isFinite(down_mbps)?down_mbps:0});
    }
  }
  const quiet=items.some(i=>i.busy)&&cfg.main.capacity_quiet!=='0';
  const fixed=items.some(i=>i.current&&i.busy&&cfg.main[i.role+'_mode']==='fixed');
  const notes=[];
  if(fixed)notes.push('当前固定节点接近上限，保持原出口。');
  if(items.some(i=>i.sessions)&&cfg.main.capacity_quiet!=='0')notes.push('已关闭并发拨号');
  return {items,quiet,message:notes.join(' · ')};
}
let probeSequence=0,probeKey=null;
function mockProbe(online){
  const key=online?'probe':'standalone';
  if(!!st.running!==online)return {ok:false,message:'模拟核心状态已变化'};
  if(!st[key]?.running){
    probeKey=key;
    st[key]={check_id:String(++probeSequence),running:true,done:0,total:nodes.length,workers:4,ok:0,failed:0,message:'准备检测'};
  }
  return {ok:true,pending:true,check_id:st[key].check_id,message:'已提交模拟检测'};
}
function progressProbe(){
  const p=st[probeKey];
  if(!p?.running)return;
  if((probeKey==='probe')!==!!st.running){p.running=false;p.error=true;p.message='核心状态已变更';return;}
  const stop=Math.min(p.total,p.done+Math.ceil(p.total/2));
  for(;p.done<stop;p.done++){
    const n=nodes[p.done],delay=n.delay?n.delay+3:0;
    const sample={delay,alive:delay>0,history:[...n.history.slice(-5),delay],stamp:Math.floor(Date.now()/1000)};
    if(!delay)sample.error='检测超时';
    if(st.running&&n.current){n.demoPath=sample;delete n.independent;}
    else {n.independent=sample;delete n.demoPath;}
    p[delay?'ok':'failed']++;
  }
  p.running=p.done<p.total;
  p.message=p.running?'模拟检测中':'检测完成，'+p.ok+' / '+p.total+' 可用';
  if(!p.running)probeKey=null;
}
let committed=structuredClone(cfg);
let writable=true, dirty=false;
function reply(req) {
  const [,object,method,args={}] = req.params || [];
  let result={};
  calls.push({object,method,config:args.config,scope:args.scope,target:args.object});
  if (object==='session') result={access:writable};
  if (object==='iproxy') {
    if (method==='status') {progressProbe();const tr=traffic();result={...st,traffic:tr,capacity:capacities(tr)};}
    else if (method==='probe'||method==='standalone_probe')result=mockProbe(method==='probe');
    else if (method==='catalog') {
      const offset=Number(args.offset)||0, limit=Math.min(100,Number(args.limit)||100);
      const entries=nodes.slice(offset,offset+limit).map(n=>({...n,kind:'node',
        current_roles:n.current?[n.role]:[],
        paths:!st.running||n.independent?{}:{[n.role]:n.demoPath||{delay:n.delay,alive:n.alive,history:n.history}}}));
      result={nodes:entries,total:nodes.length,offset,version:'c1e811fd0f3c9d1a67a5'};
    } else if (method==='interfaces') result={ok:true,interfaces:[{name:'br-lan',kind:'bridge',up:true,ipv4:['192.168.0.2/24']},{name:'eth0',kind:'ether',up:true,ipv4:['192.168.0.2/24']},{name:'pppoe-wan',kind:'ppp',up:false,ipv4:[]}]};
    else if (method==='exitconfirm') { if(st.strict_exit?.challenge===args.challenge&&st.strict_exit?.current){st.strict_exit={...st.strict_exit,blocked:!st.healthy,approved:st.strict_exit.current,challenge:null,reason:'本次出口已手动确认'};result={ok:true,message:'模拟确认成功'};}else result={ok:false,message:'模拟确认已过期'}; }
    else if (method==='exitip') {
      const previous_id=st.exit_ip?.check_id;
      result={ok:true,pending:true,previous_id,check_id:completeExit()};
    }
    else if (method==='selfreport') result={ok:true,ip:geo.ip,vpn:false,proxy:false,tor:false,hosting:false,zone:'America/New_York',stamp:now,run:st.diagnostic_run};
    else if (method==='stack') result={ok:true,ip:geo.ip,os:'Linux',mss:1300,stamp:now,run:st.diagnostic_run};
    else if (method==='timing') result={ok:true,ip:geo.ip,tcp:15,tls:221,suspected:true,mss:1300,stamp:now,run:st.diagnostic_run};
    else if(method==='connections') {
      const sample=Date.now()/1000,base={scope:'core',source:'192.168.0.100',source_port:50100,target:'203.0.113.80',target_port:443,network:'tcp',inbound:'gateway',configured_dialer:[],start:'2026-12-12T10:00:00Z'};
      const all=[{...base,id:'00000000-0000-0000-0000-000000000001',kind:'direct',host:'live.douyin.example',rule:'RuleSet',payload:'region-site',route:[],up:Math.floor(sample*120),down:Math.floor(sample*320000)},
        {...base,id:'00000000-0000-0000-0000-000000000002',kind:'proxy',host:'cdn.example.test',rule:'Match',payload:'',route:['MAIN','POST'],up:Math.floor(sample*200),down:Math.floor(sample*60000)},
        {...base,id:'',kind:'direct',scope:'bypass',host:'',target:'198.51.100.23',rule:'',payload:'',route:[],up:null,down:null,start:''}];
      const q=String(args.query||'').toLowerCase(),rows=all.filter(r=>(!args.path||args.path==='all'||args.path===r.kind)&&(!q||[r.host,r.target,r.source,r.rule,r.payload].join(' ').toLowerCase().includes(q)));
      result=st.running?{ok:true,rows,counts:{direct:1,proxy:1,other:0},matching:rows.length,shown:rows.length,truncated:false,bypass_count:1,bypass_status:args.path==='proxy'||args.path==='other'?'not_requested':'observed',stamp:sample,sample,run:st.diagnostic_run}:{ok:false,message:'模拟核心未运行'};
    }
    else if(method==='dnsclear') {
      const results={};if(['core','all'].includes(args.scope))results.core={ok:st.running,message:st.running?'模拟核心已接受 DNS 清理请求':'模拟核心未运行'};
      if(['router','all'].includes(args.scope))results.router={ok:true,message:'模拟 dnsmasq 已提交 SIGHUP'};
      result={ok:Object.keys(results).length>0&&Object.values(results).every(x=>x.ok),results,message:Object.values(results).map(x=>x.message).join('；')||'无效范围'};
    }
    else if (method==='dnscheck') result={ok:st.healthy,message:st.healthy?'DNS 返回有效 A 记录':'DNS 检测失败',ms:68,stamp:now,domain:'example.org',answers:st.healthy?['203.0.113.80']:[],upstreams:['https://1.1.1.1/dns-query#POST'],resolver:st.healthy?{ok:true,answers:['198.51.100.40'],source:'Akamai'}:{ok:false,message:'未检测'}};
    else if (method==='sync') {
      st.sync={busy:false,stamp:Math.max(now,st.sync.stamp+1),message:'已同步 2/2 个订阅'};
      result={ok:true,message:'已提交订阅同步，当前线路保持不变'};
    } else result={ok:true,message:method==='install'?'内核 SHA-256 校验通过':'操作已提交'};
  }
  if (object==='uci') {
    if (method==='get') result={values:cfg};
    if (method==='changes') result={changes:dirty?{iproxy:[['set','main','enabled','0']]}:{}};
    if (method==='set') {
      writes.push(args);
      Object.assign(cfg[args.section],args.values);
    }
    if (method==='add') {
      const section='cfgtest'+(++nextSection);
      writes.push(args);
      cfg[section]={'.type':args.type,'.name':section,'.anonymous':true,'.index':Object.keys(cfg).length,...args.values};
      result={section};
    }
    if (method==='delete') {
      writes.push(args);
      if (args.options) for (const k of args.options) delete cfg[args.section][k];
      else delete cfg[args.section];
    }
    if (method==='order') {
      writes.push(args);
      args.sections.forEach((section,index)=>{cfg[section]['.index']=index;});
    }
    if (method==='commit') committed=structuredClone(cfg);
    if (method==='revert') {
      Object.keys(cfg).forEach(k=>delete cfg[k]);
      Object.assign(cfg,structuredClone(committed));
    }
  }
  if (object==='file') result={entries:[]};
  if (typeof process!=='undefined'&&process.env.DEBUG) console.log('mock',object,method);
  return {jsonrpc:'2.0',id:req.id,result:[0,result]};
}
async function run(){
  const browser=await chromium.launch({executablePath:process.env.CHROME});
  const page=await browser.newPage({viewport:{width:1280,height:1060},locale:'zh-CN',timezoneId:'America/New_York',serviceWorkers:'block',
    userAgent:'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'});
  await page.addInitScript(()=>{
    Object.defineProperty(navigator,'platform',{value:'MacIntel'});
    Object.defineProperty(navigator,'userAgentData',{value:{platform:'macOS'}});
  });
  let browserChecks=0;
  page.setDefaultTimeout(5000);
  const errors=[];
  page.on('pageerror',e=>{console.error(e);errors.push(e.message);});
  page.on('console',e=>{if(e.type()==='error'||process.env.DEBUG)console.log(e.text());});
  await page.route('**/*', async route=>{
    const request=route.request(), url=new URL(request.url());
    if(url.origin==='https://api.ip.sb' && url.pathname==='/geoip')
      return route.fulfill({json:geo,headers:{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'*'}});
    if(url.href==='https://api.ipquery.io/?format=json'){
      browserChecks++;
      return route.fulfill({json:{ip:geo.ip},headers:{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'*'}});
    }
    if(url.origin!=='http://mock.local'){
      errors.push('Unexpected browser origin: '+url.origin);
      return route.abort();
    }
    if(url.pathname==='/cgi-bin/luci/admin/services/iproxy') return route.fulfill({body:html,contentType:'text/html'});
    if(url.pathname.startsWith('/ubus/')||url.pathname.startsWith('/cgi-bin/luci/admin/ubus')){
      const q=request.postDataJSON();
      return route.fulfill({json:Array.isArray(q)?q.map(reply):reply(q)});
    }
    const plugin=url.pathname.endsWith('/view/iproxy.js') || url.pathname.startsWith('/luci-static/resources/iproxy/');
    const file=(plugin ? root+'/www' : web)+url.pathname;
    if(url.pathname.startsWith('/luci-static/') && fs.existsSync(file)) return route.fulfill({path:file});
    console.error('unmapped',url.pathname);return route.fulfill({status:404});
  });
  async function fillTraffic(){
    await page.evaluate(async()=>{
      const poll=L.Poll.queue.find(x=>x.i===2);
      if(!poll) throw new Error('Missing dashboard poll');
      const original=Date.now;
      let time=original()-120000;
      Date.now=()=>time;
      try {
        for(let i=0;i<=60;i++){await poll.fn();time+=2000;}
      } finally { Date.now=original; }
    });
  }
  try {
    await page.goto('http://mock.local/cgi-bin/luci/admin/services/iproxy');
    const get=(name,scope=page)=>scope.getByRole('button',{name,exact:true});
    const modal=page.locator('dialog[open]').last();
    const screenshot=async(name,root)=>{
      await page.mouse.move(0,0);if(process.env.PREVIEW)await root.screenshot({path:path.join(process.env.PREVIEW,'iProxy-'+name+'.png'),animations:'disabled'});
    };
    const ctrl=(key)=>modal.locator('[data-option="'+key+'"]').first();
    const click=(s)=>get(s,modal).click();
    const save=async()=>{await click('保存并应用');await page.locator('dialog[open]').waitFor({state:'detached'});};
    await page.waitForSelector('.ip-root');
    await page.addStyleTag({content:'body>header{position:static!important}'});
    assert.equal(await page.locator('dialog[open],.ip-root input,.ip-root select:not(.ip-sample-select),.ip-root textarea').count(),0);
    assert.equal(await page.locator('.ip-sample-select').inputValue(),'2');
    assert(!(await page.locator('body').innerText()).includes('token=protected'));
    assert.equal(await page.locator('.ip-feed').count(),2);
    assert((await page.locator('.ip-feed').first().innerText()).includes('剩余 29 天'));
    assert((await page.locator('.ip-feed').last().innerText()).includes('119.0 GiB'));
    assert.equal(await page.locator('[role=progressbar]').last().getAttribute('aria-valuenow'),'59.5');
    assert.equal(calls.filter(c=>c.method==='exitip').length,0);
    await get('检测 IP / DNS').click();
    await page.locator('.ip-addr').nth(1).waitFor();
    assert.equal(await page.locator('.ip-addr').count(),2);
    const probes=['selfreport','stack','timing'];
    const probeCalls=()=>calls.filter(c=>c.object==='iproxy'&&probes.includes(c.method)).map(c=>c.method);
    assert.deepEqual(probeCalls(),[]);
    assert.equal(browserChecks,0);
    await get('开始伪装检测').click();
    const score=page.locator('.ip-public .ip-privacy .ip-pscore').filter({hasText:'60%'});
    await score.waitFor();
    assert.equal(browserChecks,1);
    assert.deepEqual(probeCalls().sort(),probes);
    assert.equal(await page.locator('dialog[open]').count(),0);
    await get('伪装检测').click();
    const report=page.locator('.ip-privacy-dialog');
    await report.waitFor();
    for(const text of ['推测','Linux','macOS','206 ms','MSS']) assert((await report.innerText()).includes(text),text);
    await screenshot('Privacy',report);
    await click('关闭');
    await get('隐藏 IP').click();
    assert(!(await page.locator('.ip-public').innerText()).includes(geo.ip));
    await get('显示 IP').click();
    await Promise.race([fillTraffic(),new Promise((_,reject)=>{const guard=setTimeout(()=>reject(new Error('Timed out while drawing the plot')),26000);guard.unref();})]);
    assert.equal(await page.locator('.ip-plot path').count(),7);
    assert((await page.locator('.ip-plot path').first().getAttribute('d')).includes('L'));
    assert((await page.locator('.ip-stats').innerText()).includes('38'));
    assert.equal(await score.count(),1);
    assert.equal(browserChecks,1);
    assert.deepEqual(probeCalls().sort(),probes);
    await screenshot('Dashboard',page.locator('.ip-root'));
    await get('网络拓扑').click();
    await page.locator('.ip-graph').waitFor();
    assert.equal(await page.locator('.ip-phase').count(),6);
    assert((await page.locator('.ip-graph').innerText()).includes(nodes[16].name));
    assert.equal(await modal.locator('.ip-checks .ip-green').count(),2);
    assert.equal(await modal.locator('.ip-load').count(),2);
    assert((await modal.locator('.ip-loads').innerText()).includes('38 / 45'));
    assert((await modal.locator('.ip-loads').innerText()).includes('繁忙'));
    await screenshot('Topology',modal);
    await click('选择主线路节点');
    await page.locator('.ip-node').first().waitFor();
    assert.equal(await page.locator('.ip-node').count(),nodes.length+1);
    await screenshot('Nodes',modal);
    await get(nodes[1].name,modal).click();
    await click('取消');
    assert.equal(writes.length,0);
    await get('设置').click();
    await modal.locator('.ips-nav').waitFor();
    await click('代理链路');
    await screenshot('Settings',modal);
    assert.equal(await ctrl('post_id').evaluate(x=>x.tagName),'SELECT');
    assert.equal(await modal.locator('[data-option=post_match]').count(),0);
    await ctrl('post_id').selectOption(nodes[17].id);
    await click('选择主线路节点');
    assert.equal(await page.locator('dialog[open]').count(),2);
    await get(nodes[4].name,modal).click();await click('确认选择');
    await page.locator('dialog.ip-picker').waitFor({state:'detached'});
    assert.equal(await ctrl('main_id').inputValue(),nodes[4].id);
    assert.equal(writes.length,0);
    await save();
    assert.equal(calls.filter(c=>c.object==='iproxy'&&c.method==='reload').length,1);
    assert(!calls.some(c=>c.object==='iproxy'&&c.method==='restart'));
    assert.equal(committed.main.post_id,nodes[17].id);
    assert.equal(committed.main.main_id,nodes[4].id);
    assert.equal(committed.def.password,'hidden');
    await get('节点选择').click();
    await click('前置');await get(nodes[0].name,modal).click();
    await click('主线路');await click('自动优选');
    await click('后置落地');await get(nodes[16].name,modal).click();
    await save();
    assert.equal(committed.main.pre_mode,'fixed');assert.equal(committed.main.pre_id,nodes[0].id);
    assert.equal(committed.main.main_mode,'auto');assert.equal(committed.main.main_id,undefined);
    assert.equal(committed.main.post_id,nodes[16].id);
    await get('编辑订阅').first().click();
    assert.equal(await ctrl('url').getAttribute('type'),'password');
    await ctrl('url').fill('https://example.org/sub?token=replaced');
    await save();
    assert.equal(committed.abc.url,'https://example.org/sub?token=replaced');
    await get('添加订阅').click();
    await ctrl('label').fill('测试订阅');
    await ctrl('url').fill('https://example.org/extra');
    await save();
    assert.equal(committed.cfgtest1.label,'测试订阅');
    await get('设置').click();await click('SOCKS5');
    await ctrl('socks_lan').click();
    assert.equal(await ctrl('socks_pass').getAttribute('type'),'password');
    await ctrl('socks_pass').fill('password1');
    await click('域名名单');
    await ctrl('bypass_domains').fill('one.example.org\ntwo.example.org');
    await ctrl('proxy_domains').fill('invalid.example.com/path');
    await click('保存并应用');
    await modal.locator('[aria-invalid=true]').waitFor();
    await ctrl('proxy_domains').fill('proxy.example.org');
    await save();
    assert.deepEqual(committed.main.bypass_domains,['one.example.org','two.example.org']);
    assert.deepEqual(committed.main.proxy_domains,['proxy.example.org']);
    assert.equal(committed.main.socks_pass,'password1');
    await get('设置').click();await click('设备规则');
    await get('编辑',modal).first().click();
    await ctrl('action').selectOption('direct');
    await save();
    assert.equal(committed.jkl.action,'direct');
    assert.equal(committed.mno.action,'block');
    const pollNow=async()=>page.evaluate(async()=>L.Poll.queue.find(x=>x.i===2).fn());
    await get('设置').click();await click('线路限额');
    await modal.getByText('未匹配',{exact:true}).waitFor();
    await get('编辑',modal).first().click();
    assert.equal(await ctrl('node_id').inputValue(),nodes[16].id);
    await screenshot('Limits',modal);
    await ctrl('down_mbps').fill('1.3333');await click('保存并应用');
    assert.equal(await ctrl('down_mbps').getAttribute('aria-invalid'),'true');
    await ctrl('down_mbps').fill('75.125');await ctrl('sessions').fill('0.5');await click('保存并应用');
    assert.equal(await ctrl('sessions').getAttribute('aria-invalid'),'true');
    await ctrl('sessions').fill('40');
    await ctrl('capacity_threshold').fill('49');await click('保存并应用');
    assert.equal(await ctrl('capacity_threshold').getAttribute('aria-invalid'),'true');
    await ctrl('capacity_threshold').fill('80');
    await ctrl('capacity_cooldown').fill('70');await ctrl('capacity_reserve').fill('5');
    await ctrl('capacity_quiet').click();
    await click('＋ 添加限额');
    await click('保存并应用');
    assert.equal(await ctrl('node_id').getAttribute('aria-invalid'),'true');
    assert.equal(await ctrl('_role').inputValue(),'main');
    await ctrl('_source').selectOption(cfg.xyz.label);
    assert.equal(await modal.locator('select[data-option=node_id] option').count(),6);
    await ctrl('node_id').selectOption(nodes[11].id);
    await click('保存并应用');
    assert.equal(await ctrl('down_mbps').getAttribute('aria-invalid'),'true');
    await ctrl('pool').fill('东京住宅');
    await click('保存并应用');assert.equal(await ctrl('pool').getAttribute('aria-invalid'),'true');
    await ctrl('_role').selectOption('post');
    assert(await ctrl('node_id').locator('option[value="'+nodes[16].id+'"]').isDisabled());
    await ctrl('node_id').selectOption(nodes[17].id);
    await click('代理链路');await click('后置（落地出口） · 全局自动');
    await click('更新与检测');await ctrl('test_timeout').fill('10');
    await ctrl('test_fallback').fill('http://bad.example/');await click('保存并应用');
    assert.equal(await ctrl('test_fallback').getAttribute('aria-invalid'),'true');
    await ctrl('test_fallback').fill('https://example.org/204');
    await ctrl('dns_test_host').fill('https://example.org/');await click('保存并应用');
    assert.equal(await ctrl('dns_test_host').getAttribute('aria-invalid'),'true');
    await ctrl('dns_test_host').fill('example.net');
    await click('分流与 DNS');await ctrl('dns_fallback').fill('https://bad.example/dns-query');
    await click('保存并应用');assert.equal(await ctrl('dns_fallback').getAttribute('aria-invalid'),'true');
    await ctrl('dns_fallback').fill('https://9.9.9.9/dns-query');await save();
    assert.equal(committed.cfgtest2['.type'],'limit');
    assert.equal(committed.cfgtest2.node_id,nodes[17].id);
    assert.equal(committed.cfgtest2.pool,'东京住宅');
    assert.equal(committed.cfgtest2._role,undefined);assert.equal(committed.cfgtest2._source,undefined);
    assert.equal(committed.cfgtest2.label,nodes[17].name);
    assert.equal(committed.home.down_mbps,'75.125');
    assert.equal(committed.home.sessions,'40');
    assert.equal(committed.main.capacity_quiet,'0');
    assert.equal(committed.main.capacity_reserve,'5');
    assert.equal(committed.main.capacity_threshold,'80');
    assert.equal(committed.main.capacity_cooldown,'70');
    assert.equal(committed.main.test_timeout,'10');
    assert.equal(committed.main.dns_fallback,'https://9.9.9.9/dns-query');
    assert.equal(committed.main.test_fallback,'https://example.org/204');
    assert.equal(committed.main.dns_test_host,'example.net');
    assert.equal(committed.stale.node_id,'f'.repeat(32));
    await get('网络拓扑').click();
    assert.equal(await modal.locator('.ip-load').count(),2);
    assert((await modal.locator('.ip-load').first().innerText()).includes(nodes[17].name));
    await click('关闭');
    const ok=structuredClone(st);
    st.checks.dns={ok:false,ms:6010,message:'DNS 检测超时'};st.healthy=false;
    st.message='DNS 未通过检测';st.lan_suggestion='eth0';await pollNow();
    await page.locator('.ip-root .ip-alert').getByText(/系统 LAN 为 eth0/).waitFor();
    await get('查看诊断').click();
    assert.equal(await modal.locator('.ip-check-dns .ip-bad').count(),1);
    assert.equal(await modal.locator('.ip-check-https .ip-green').count(),1);
    await screenshot('Diagnostics',modal);
    st.checks.dns=structuredClone(ok.checks.dns);st.checks.https={ok:false,ms:402,message:'HTTP 403'};
    st.message='HTTPS 未返回 204';await pollNow();
    assert.equal(await modal.locator('.ip-check-https .ip-bad').count(),1);
    assert.equal(await modal.locator('.ip-check-dns .ip-green').count(),1);
    await click('检测设置');await ctrl('test_url').waitFor();await click('取消');
    delete st.lan_suggestion;Object.assign(st,ok);await pollNow();
    console.log('PASS limits editor, stale IDs, scope filters, grouped quotas, duplicate and invalid input guards, automatic policy, reserve, fallback DoH and HTTPS, isolated checks, live occupancy, LAN hint.');

    await page.setViewportSize({width:375,height:812});
    await page.evaluate(async()=>L.Poll.queue.find(x=>x.i===2).fn());
    const fits=async loc=>assert(await loc.evaluate(x=>x.scrollWidth<=x.clientWidth+2),await loc.evaluate(x=>[x.className,x.scrollWidth,x.clientWidth].join(' ')));
    await fits(page.locator('.ip-root'));
    await get('开始伪装检测').click();
    await score.waitFor();
    await get('伪装检测').click();
    await fits(modal.locator('.ip-modalbody'));
    await click('关闭');
    await screenshot('Mobile',page.locator('.ip-root'));
    await get('设置').click();await click('代理链路');
    await fits(modal.locator('.ip-modalbody'));
    await fits(modal.locator('.ips-pane'));
    await click('取消');
    await get('节点选择').click();await page.locator('.ip-node').first().waitFor();
    await fits(modal.locator('.ip-modalbody'));
    await modal.getByRole('searchbox').fill('现实中不存在的节点');
    assert.equal(await modal.locator('.ip-node').count(),0);
    await click('取消');await get('网络拓扑').click();
    await fits(modal.locator('.ip-modalbody'));
    await click('关闭');
    Object.assign(st,{running:false,healthy:false,supervising:false,message:'核心已停止，保留断网保护',groups:[]});
    await page.evaluate(async()=>L.Poll.queue.find(x=>x.i===2).fn());
    assert((await page.locator('.ip-head').innerText()).includes('保护已锁定'));
    assert.equal(await score.count(),0);
    assert(await get('开始伪装检测').isDisabled());
    assert(!(await page.locator('.ip-public').innerText()).includes('线路已变化，请重新检测'));
    const ipCalls=calls.filter(c=>c.method==='exitip').length;
    await get('检测 IP / DNS').click();await page.getByText('链路未就绪，未发起查询').waitFor();
    assert.equal(calls.filter(c=>c.method==='exitip').length,ipCalls);
    st.guard_bound=false;
    await page.evaluate(async()=>L.Poll.queue.find(x=>x.i===2).fn());
    assert((await page.locator('.ip-root').innerText()).includes('未确认断网保护'));
    await get('设置').click();await ctrl('enabled').click();
    page.once('dialog',d=>d.accept());await save();
    assert.equal(committed.main.enabled,'0');
    assert(calls.some(c=>c.method==='restart'));
    assert(!calls.some(c=>c.method==='apply'));
    console.log('PASS dashboard, manual dual IP + masking, two quotas, real plot, current topology, modal picker, three role pins, old secrets, nested confirm/cancel, source add/edit, domains, SOCKS5, device rules, UCI-only commits, mobile, stopped status and release.');
    const earlier=writes.length;
    await get('设置').click();await ctrl('lan').fill('br-test');
    dirty=true;
    await click('保存并应用');await modal.getByText(/有未提交/).waitFor();
    dirty=false;await click('取消');
    assert.equal(earlier,writes.length);
    await get('设置').click();await ctrl('lan').fill('br-test');
    cfg.main.test_edit='changed';
    await click('保存并应用');await modal.getByText(/其他窗口/).waitFor();
    await click('取消');assert.equal(earlier,writes.length);
    writable=false;
    await page.reload();
    assert(await get('开始伪装检测').isDisabled());
    await get('伪装检测').click();assert(await get('开始伪装检测',modal).isDisabled());await click('关闭');
    await get('设置').click();
    await modal.getByText(/只有查看权限/).waitFor();
    assert(await ctrl('enabled').isDisabled());await click('线路限额');
    assert(await ctrl('capacity_auto').isDisabled());
    await get('查看',modal).first().click();assert(await ctrl('node_id').isDisabled());
    assert(await get('＋ 添加限额',modal).isDisabled());await click('关闭');
    await get('节点选择').click();await modal.locator('.ip-node').first().waitFor();
    assert(await modal.locator('.ip-node').first().isDisabled());
    assert(await get('保存并应用',modal).isDisabled());
    await click('取消');
    assert.equal(earlier,writes.length);
    console.log('PASS refuses pre-existing staged changes and concurrent edits, read-only mode blocks writes.');
    assert(calls.some(c=>c.object==='iproxy' && c.method==='status'));
    assert(writes.length>0 && writes.every(change=>change.config==='iproxy'));
    assert.deepEqual(errors,[]);


  } finally {await browser.close();}
}
run().catch(e=>{console.error(e);process.exitCode=1});
