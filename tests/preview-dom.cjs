const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm')
class Node {
 constructor(tag,ns=null,t=1) {
 this.nodeType=t;this.nodeName=this.tagName=tag.toUpperCase();this.namespaceURI=ns;
 this._attrs={};this.childNodes=[];this.parentNode=null;this.dataset={};this.style={setProperty(k,v){this[k]=String(v)}};this.events={};this.value='';this.scrollTop=0;this.disabled=false;
 this.classList={contains:k=>this.className.split(' ').includes(k),add:k=>{if(!this.classList.contains(k))this.className+=' '+k},
 remove:k=>{this.className=this.className.split(' ').filter(v=>v!==k).join(' ')},
 toggle:(k,v=!this.classList.contains(k))=>{if(v)this.classList.add(k);else this.classList.remove(k);return !!v}}
 }
 get disabled(){return this.hasAttribute('disabled')}
 set disabled(v){if(v)this.setAttribute('disabled','');else this.removeAttribute('disabled')}
 get className(){return this._attrs.class||''}
 set className(v){this.setAttribute('class',v)}
 get children(){return this.childNodes.filter(n=>n.nodeType===1)}
 get attributes(){return Object.entries(this._attrs).map(([name,value])=>({name,value}))}
 get firstChild(){return this.childNodes[0]||null}
 get textContent(){return this.nodeType===3?this.data:this.childNodes.map(n=>n.textContent).join('')}
 set textContent(s){this.replaceChildren(document.createTextNode(String(s)))}
 get isConnected(){return this===document.body||!!this.parentNode?.isConnected}
 setAttribute(k,v){this._attrs[k]=String(v)}
 getAttribute(k){return this._attrs[k]??null}
 hasAttribute(k){return k in this._attrs}
 removeAttribute(k){delete this._attrs[k]}
 appendChild(n){this.insertBefore(n,null);return n}
 insertBefore(n,ref){if(typeof n==='string')n=document.createTextNode(n);n.remove();this.childNodes.splice(ref?this.childNodes.indexOf(ref):this.childNodes.length,0,n);n.parentNode=this;return n}
 append(...a){a.forEach(v=>this.appendChild(v))}
 prepend(n){this.insertBefore(n,this.firstChild)}
 remove(){if(this.parentNode){let a=this.parentNode.childNodes;a.splice(a.indexOf(this),1);this.parentNode=null}}
 replaceWith(n){this.parentNode.insertBefore(n,this);this.remove()}
 replaceChildren(...a){this.childNodes.slice().forEach(v=>v.remove());this.append(...a)}
 add(n){this.appendChild(n)}
 showModal(){this.open=true}
 close(){this.open=false;this.fire('close')}
 focus(){document.activeElement=this}
 addEventListener(k,fn){(this.events[k]??=[]).push(fn)}
 fire(k,init={}){let e={preventDefault(){},stopPropagation(){},target:this,currentTarget:this,...init};for(let fn of this.events[k]||[])fn(e);return this['on'+k]?.(e)}
 click(){if(!this.disabled)return this.fire('click')}
 matches(s){if(s.startsWith('.'))return this.classList.contains(s.slice(1));
 if(s.startsWith('[')){let [k,v]=s.slice(1,-1).split('=');return v?this.getAttribute(k)===v.replaceAll('"',''):this.hasAttribute(k)}
 return this.nodeName===s.toUpperCase()}
 closest(s){return this.matches(s)?this:this.parentNode?.closest(s)}
 querySelectorAll(s){return this.children.flatMap(c=>[...(c.matches(s)?[c]:[]),...c.querySelectorAll(s)])}
 querySelector(s){return this.querySelectorAll(s)[0]}
 getBoundingClientRect(){return {x:0,y:0,width:640,height:160,top:0,bottom:160,left:0}}
}
class Option extends Node{constructor(label,value){super('option');this.textContent=label;this.value=String(value)}}
const root=new Node('body'),ids={};
for (const id of ['mount','fault','retry','check','geoFallback','reset','example','exampleNote'])root.append(ids[id]=new Node(id==='mount'?'div':'button'));
const document={body:root,getElementById:i=>ids[i],createTextNode:s=>Object.assign(new Node('#text',null,3),{data:String(s)}),createElement:s=>new Node(s),createElementNS:(ns,s)=>new Node(s,ns),createDocumentFragment:()=>new Node('#fragment',null,11),querySelector:s=>root.querySelector(s)}
// Drive polls by hand so tests can count active timers and status calls exactly.
const timers=new Map(),preferences=new Map();let clockHandle;const sampler=()=>[...timers].find(([id])=>id!==clockHandle)?.[1]
globalThis.localStorage={getItem:k=>preferences.get(k)??null,setItem:(k,v)=>preferences.set(k,v)}
Object.assign(globalThis,{Node,Option,document,window:globalThis,requestAnimationFrame:fn=>fn(),confirm:()=>true,
 setInterval:(fn,ms)=>{const id=Symbol();timers.set(id,{fn,ms});return id},clearInterval:id=>timers.delete(id)})
const src=fs.readFileSync(process.argv[2],'utf8').split('<script>')[1].split('</script>')[0]
const run=s=>vm.runInThisContext(s)
const flush=()=>new Promise(resolve=>setImmediate(resolve)), q=s=>root.querySelector(s)
const click=async label=>{let dialog=root.querySelectorAll('dialog').at(-1)||root;
 let b=dialog.querySelectorAll('button').find(n=>(n.getAttribute('aria-label')||n.textContent)===label);
 assert(b,'missing '+label);assert(!b.disabled,label+' disabled');await b.click();await flush()}
const field=k=>q('[data-option='+k+']')
const change=(k,v)=>{let i=field(k);assert(i,'missing field '+k);i.value=v;i.fire('change')}
const count=method=>run("calls.filter(c=>c.object==='iproxy'&&c.method==="+JSON.stringify(method)+").length")
const statusCount=()=>run("calls.filter(c=>c.object==='iproxy'&&c.method==='status').length")
async function checkSample(seconds){
 const input=q('.ip-sample-select')
 assert.equal(input.getAttribute('aria-label'),'采样间隔')
 input.value=String(seconds);input.fire('change');await flush()
 assert.equal(timers.size,2,'expected one status timer and one display clock')
 const {fn,ms}=sampler();assert.equal(ms,seconds*1000)
 const before=statusCount();await fn();await flush()
 assert.equal(statusCount(),before+1,'one status RPC per sample')
 assert.equal(q('.ip-sample-select').value,String(seconds))
 assert.equal(preferences.get('iproxy.sample.seconds'),String(seconds))
 for(const kind of ['flow','conn'])assert.equal(q('.ip-mini-'+kind).querySelector('.ip-mini-stamp').textContent,seconds+' 秒采样')
}
async function miniWindows(){
 const before=statusCount()
 for(const label of ['实时流量','实时连接','出口状态'])await click(label+'小窗')
 assert.equal(statusCount(),before)
 assert.equal(root.querySelectorAll('.ip-mini').length,3)
 assert.equal(root.querySelectorAll('.ip-mini-trend').length,2)
 const flow=q('.ip-mini-flow'),conn=q('.ip-mini-conn'),out=q('.ip-mini-exit')
 assert.match(flow.textContent,/中转下载/);assert.match(flow.textContent,/总下载（已采集）/);assert.match(conn.textContent,/总连接（估算）55/)
 assert.match(conn.textContent,/核心总线程11/)
 assert.equal(flow.querySelectorAll('.ip-mini-total').length,2);assert.equal(conn.querySelectorAll('.ip-mini-total').length,2);
 assert.equal(q('.ip-root').querySelectorAll('.ip-total-metric').length,4);
 assert(out.querySelector('.ip-mini-exit-head').children[1].classList.contains('ip-mini-detect'));
 assert.match(out.textContent,/一致性 60%/)
 assert(out.textContent.includes(run('geo.ip')))
 await click('隐藏 IP');assert(!out.textContent.includes(run('geo.ip')))
 assert(!q('.ip-geo-map'));assert.doesNotMatch(q('.ip-public').textContent,/40\.6794|73\.9496|nyc\.example|Brooklyn|New York/)
 await click('显示 IP');assert(out.textContent.includes(run('geo.ip')))
 await click('收起实时流量')
 assert(flow.classList.contains('ip-folded')&&flow.querySelector('.ip-mini-body').hidden)
 assert(!conn.classList.contains('ip-folded'))
 assert.equal(statusCount(),before)
 for(const seconds of [1,5,10,30,2])await checkSample(seconds)
 assert.equal(timers.size,2)
 assert.equal(q('.ip-mini-flow'),flow)
 assert(flow.classList.contains('ip-folded'))
 await click('展开实时流量')
 assert(!flow.classList.contains('ip-folded')&&!flow.querySelector('.ip-mini-body').hidden)
 const handle=flow.querySelector('.ip-mini-drag')
 handle.setPointerCapture=id=>{handle.captured=id}
 handle.fire('pointerdown',{button:0,pointerId:1,clientX:5,clientY:10})
 assert.equal(handle.captured,1)
 handle.fire('pointermove',{pointerId:1,clientX:115,clientY:80})
 assert.equal(flow.style['--mini-x'],'110px');assert.equal(flow.style['--mini-y'],'70px')
 handle.fire('pointerup')
 handle.fire('pointermove',{pointerId:1,clientX:100,clientY:30})
 assert.equal(flow.style['--mini-x'],'110px')
 flow.fire('keydown',{target:handle,key:'ArrowRight',shiftKey:true})
 assert.equal(flow.style['--mini-x'],'40px')
 flow.fire('keydown',{target:handle,key:'Home'})
 assert.equal(flow.style['--mini-x'],'');assert.match(flow.style['--mini-y'],/^max\(8px, var\(--mini-vh\)/)
 await click('关闭实时连接');assert(!q('.ip-mini-conn'))
 await click('实时连接小窗');assert(q('.ip-mini-conn'))
 await click('实时连接小窗');assert(!q('.ip-mini-conn'))
 await click('实时连接小窗')
 q('.ip-mini-conn').fire('keydown',{key:'Escape'});assert(!q('.ip-mini-conn'))
 await click('关闭实时流量')
 assert.equal(root.querySelectorAll('.ip-mini').length,1)
 assert.equal(out,q('.ip-mini-exit'))
}
// Instantiate the unmodified map code separately. Our DOM never navigates frames.
function mapChecks(){
 const file=require('node:path').resolve(__dirname,'../root/www/luci-static/resources/view/iproxy.js')
 const view=fs.readFileSync(file,'utf8').replace('return view.extend({',
   'paintIPs=function(a){patchDisplay(a.slot,geoCards(a))};return {draw:paintIPs};return view.extend({')
 const {draw}=new Function('rpc',view)({declare:()=>()=>{throw Error('unexpected RPC')}})
 const st=run('structuredClone(st)'),ip=st.ipinfo.ip,slot=new Node('div')
 const app={signature:'first',slot,st,cfg:{main:{}},ips:[null,st.exit_ip]}
 const layer=()=>slot.querySelector('iframe'),load=()=>slot.querySelector('button').click()
 draw(app);assert(!layer());assert.match(slot.textContent,/加载地图/)
 load();const frame=layer();assert(frame)
 assert.equal(frame.getAttribute('referrerpolicy'),'no-referrer');assert(frame.hasAttribute('sandbox'))
 const osm=new URL(frame.getAttribute('src')),google=new URL(slot.querySelector('.ip-map-google').getAttribute('href'))
 assert.equal(osm.origin,'https://www.openstreetmap.org');assert.equal(osm.searchParams.get('marker'),'40.6794,-73.9496')
 assert.equal(google.origin,'https://www.google.com');assert.equal(google.searchParams.get('query'),'40.6794,-73.9496')
 assert.match(slot.textContent,/OpenStreetMap 贡献者/)
 st.ipinfo={...st.ipinfo,stamp:st.ipinfo.stamp+1};draw(app);assert.equal(layer(),frame)
 st.strict_exit={enabled:true,current:ip,approved:ip,blocked:false}
 st.exit_ip={pending:true};app.ips[1]={pending:true};draw(app);assert.equal(layer(),frame)
 st.exit_ip=app.ips[1]={ok:true,geo:{ip}};draw(app);assert.equal(layer(),frame)
 app.signature='second';draw(app);assert(!layer());assert(!app.mapConsent)
 load();app.hidden=true;draw(app);assert(!layer());assert(!slot.textContent.includes('Brooklyn'))
 app.hidden=false;draw(app);assert(!layer());load()
 st.strict_exit.blocked=true;draw(app);assert(!layer());assert(!slot.querySelector('button'))
 st.strict_exit.blocked=false;draw(app);load();st.ipinfo={...st.ipinfo,ip:'192.0.2.15'}
 draw(app);assert(!layer());assert(!app.mapConsent);assert(!slot.textContent.includes('Brooklyn'))
 st.ipinfo={...st.ipinfo,ip,lat:'40.68'};draw(app);assert(!slot.querySelector('button'))
 st.ipinfo={...st.ipinfo,lat:-2.34,lon:0.5};draw(app);assert.match(slot.textContent,/2\.3400 S, 0\.5000 E/)
 load();st.ipinfo={disabled:true};draw(app);assert(!layer());assert(!app.mapConsent)
 console.log('PASS IPinfo map consent, frame identity, same-address refresh, strict gate, hiding, route/IP invalidation, decimal coordinates, provider URLs and disabled state.')
}
;(async()=>{
 await run(src);await flush()
 assert.match(q('.ip-info-card').textContent,/IPinfo.io.*New York.*Brooklyn.*AS64512.*nyc.example.org.*11216.*America\/New_York/)
 assert(statusCount()<10,'offline startup should not replay network polls to fill charts')
 const quietStart=statusCount();document.hidden=true;await run('update()');document.hidden=false
 assert.equal(statusCount(),quietStart,'hidden dashboard polled')
 ids.geoFallback.click();await flush()
 assert.match(q('.ip-info-card').textContent,/IP\.SB · 备用归属地.*限流.*Brooklyn/);assert(q('.ip-geo-map'))
 assert.doesNotMatch(q('.ip-info-card').textContent,/nyc\.example\.org/)
 ids.geoFallback.click();await flush();assert.match(q('.ip-info-card').textContent,/IPinfo\.io · 代理出口/)
 assert.equal(q('.ip-coordinates').textContent,'40.6794 N, 73.9496 W')
 assert.match(q('.ip-geo-map').textContent,/在 Google 地图中打开.*离线示意图/);assert(!q('iframe'))
 mapChecks()
 assert.equal(timers.size,2);clockHandle=[...timers].find(([id,t])=>t.ms===1000)[0];assert.equal(sampler().ms,2000);const oldStatus=statusCount();timers.get(clockHandle).fn();assert.equal(statusCount(),oldStatus)
 assert.equal(preferences.size,0)
 assert.equal(q('.ip-sample-select').value,'2')
 assert.deepEqual(q('.ip-sample-select').querySelectorAll('option').map(n=>n.value),['1','2','5','10','30'])
 assert.match(q('.ip-end').textContent,/2\.2\.7-r1/)
 assert.match(q('.ip-exit-dns').textContent,/198\.51\.100\.40/)
 assert.match(q('.ip-dns-quality').textContent,/P50|P95/);assert.match(q('.ip-dns-quality').textContent,/8.3%/);assert.match(q('.ip-dns-quality').textContent,/缓存命中率未采集/)
 const dnsCard=q('.ip-dns-quality'),dnsPlot=q('.ip-dns-trend');await run('update()');assert.equal(q('.ip-dns-quality'),dnsCard);assert.equal(q('.ip-dns-trend'),dnsPlot)
 const hasScore=()=>q('.ip-public').querySelector('.ip-privacy')?.querySelector('.ip-pscore')?.textContent.includes('60%')===true
 const probeCalls=()=>run("calls.filter(c=>c.object==='iproxy'&&['selfreport','stack','timing'].includes(c.method)).map(c=>c.method).sort()")
 assert(hasScore(),q('.ip-public').textContent)
 assert.deepEqual(probeCalls(),['selfreport','stack','timing'])
 assert(!q('dialog'))
 const tip=q('.ip-ptip').querySelector('[role=tooltip]')
 assert.match(tip.textContent,/操作系统/);assert.match(tip.textContent,/握手时延/)
 await click('伪装检测')
 for(const key of ['推测','Linux','macOS','206 ms','MSS'])assert(q('.ip-privacy-dialog').textContent.includes(key),key)
 assert(root.querySelectorAll('a').every(a=>!a.href&&!a.hasAttribute('href')))
 await click('关闭')
 await miniWindows()
 assert.equal(root.querySelectorAll('.ip-feed').length,2)
 assert(run("calls.filter(c=>c.object==='uci').every(c=>c.config==='iproxy')"))
 let plot=q('.ip-plot'),feed=q('.ip-feed');await click('中转下载');await run("update()");assert.equal(q('.ip-plot'),plot);assert.equal(q('.ip-feed'),feed)
 await click('网络拓扑')
 let graph=q('.ip-graph');assert.match(q('.ip-timing').textContent,/202.5 ms/)
 await run("window.orig=structuredClone(st.metrics.window);st.metrics.window={count:1,fallback:true,p50_ms:18.5};update()")
 assert.equal(graph,q('.ip-graph'));assert.match(q('.ip-timing').textContent,/备用检测站/);assert.match(q('.ip-timing').textContent,/18.5 ms/)
 await run("delete st.metrics.window;update()");assert.match(q('.ip-timing').textContent,/等待成功采样/)
 await run("st.metrics.window=orig;update()");await click('关闭')
 await click('运行正常 · 打开 iProxy 总开关设置');assert(field('enabled'));assert(field('auto_exitip'));assert.equal(field('ipinfo_enabled').getAttribute('aria-checked'),'true');await click('分流与 DNS')
 assert.equal(field('dns_quality_mode').value,'balanced');change('dns_quality_mode','speed');await run('update()');assert.equal(field('dns_quality_mode').value,'speed')
 assert.equal(field('dns_consistency').getAttribute('aria-checked'),'true');await field('dns_consistency').click();assert.equal(field('dns_consistency').getAttribute('aria-checked'),'false')
 await field('dns_optimize').click();assert(!field('dns_quality_mode'));await field('dns_optimize').click();assert.equal(field('dns_quality_mode').value,'speed')
 change('region','CN');change('region_mode','fast');change('bootstrap_dns','192.168.0.1')
 await run('update()');assert.equal(field('bootstrap_dns').value,'192.168.0.1')
 await click('代理链路');change('main_switch_policy','custom');change('main_switch_ping','180');change('post_switch_policy','custom')
 assert.equal(field('post_switch_cooldown').value,'120');await run('update()');assert.equal(field('main_switch_ping').value,'180')
 await click('取消')
 assert(hasScore());assert.equal(probeCalls().length,3)
 const oldDNS=count('dnscheck'),oldReload=count('reload')
 await click('节点选择');await click('后置落地');await click('大阪 · 住宅 02');await click('保存并应用')
 assert(run("committed.main.post_id===nodes[17].id"));assert(run("writes.length && writes.every(w=>w.config==='iproxy')"))
 await run('update()');assert(!hasScore(),'landing change retained score')
 assert.equal(count('reload'),oldReload+1);assert.equal(count('restart'),0);assert.equal(count('dnscheck'),oldDNS+1)
 assert.match(q('.ip-end').textContent,/热重载/);assert.doesNotMatch(q('.ip-public').textContent,/线路已变化，请重新检测/)
 assert.doesNotMatch(q('.ip-mini-exit').textContent,/60%/)
 // A new automatic lookup may legitimately return the same exit address.
 assert(q('.ip-mini-exit').textContent.includes(run('geo.ip')))
 await click('开始伪装检测');assert(hasScore());assert.equal(probeCalls().length,6)
 assert.match(q('.ip-mini-exit').textContent,/一致性 60%/)
 await click('网络拓扑');assert.match(q('.ip-graph').textContent,/大阪/);await click('关闭')
 ids.fault.click();await flush();assert.match(q('.ip-head').textContent,/保护已锁定/);await click('网络拓扑');assert.match(q('.ip-timing').textContent,/核心已停止/);await click('关闭')
 assert.doesNotMatch(q('.ip-dns-quality').textContent,/8.3%/);assert.match(q('.ip-dns-quality').textContent,/等待健康探测样本/)
 assert(!hasScore(),'stopped core retained score')
 assert.match(q('.ip-mini-exit').textContent,/核心已停止/)
 assert.doesNotMatch(q('.ip-mini-exit').textContent,/60%/)
 assert(q('.ip-pcheck').disabled)
 ids.fault.click();await flush();assert.match(q('.ip-head').textContent,/运行正常/)
 assert(!hasScore(),'core recovery restored old score');assert.equal(probeCalls().length,6)
 assert.doesNotMatch(q('.ip-mini-exit').textContent,/60%|核心已停止/)
 await click('关闭出口状态');assert(!q('.ip-mini'))
 await click('核心日志');assert(q('.ip-core-log'));await click('关闭')
 assert.equal(timers.size,2)
 // An old observation must not complete a score after a restart on the same route.
 run(`window.origMock=mocked;mocked=(spec,args)=>{
     const data=origMock(spec,args)
     if(spec.method==='timing')return new Promise(resolve=>{window.resumeSample=()=>resolve(data)})
     return data
 }`)
 const pending=q('.ip-pcheck').click();await flush()
 assert(q('.ip-pcheck').disabled);assert.equal(probeCalls().length,9)
 await run("st.diagnostic_run='0000000000000002';update()")
 run("mocked=origMock;resumeSample()");await pending;await flush()
 assert(!hasScore(),'stale asynchronous result survived restart')
 assert(!q('.ip-pcheck').disabled)
 await click('开始伪装检测');assert(hasScore())
 await run(`(async()=>{
   const clock=Date.now
   try{Date.now=()=>clock()+301000;await update()}finally{Date.now=clock}
 })()`)
 assert(!hasScore(),'expired score still visible');assert.equal(probeCalls().length,12)
 assert.match(q('.ip-privacy').textContent,/5 分钟/)
 for(const [mode,score,coverage] of [['clean','100%',100],['partial','60%',60],['empty','—',0],['split','60%',60],['warning','60%',100]]){
   ids.example.value=mode;ids.example.fire('change');await flush()
   assert.equal(q('.ip-pscore').textContent,score)
   assert(q('.ip-privacy').textContent.includes('覆盖 '+coverage+'%'),mode)
   if(mode==='split')assert(q('.ip-privacy').textContent.includes('已排除'))
 }
 // Strict validation runs before writing UCI. The same test guards picker-only saves.
 await click('设置');assert.match(q('.ips-pane').textContent,/普通模式.*停止定时查询/)
 assert.equal(field('confirm_retry').getAttribute('aria-checked'),'true')
 field('strict_exit').click()
 assert.equal(field('strict_interval').value,'0')
 assert.deepEqual(field('strict_interval').querySelectorAll('option').map(n=>String(n.value)),['0','60','120','300','600','900'])
 change('strict_interval','300');field('confirm_retry').click();assert.equal(field('confirm_retry').getAttribute('aria-checked'),'false')
 change('exit_retry_seconds','30');assert.equal(field('strict_interval').value,'300')
 await click('保存并应用')
 assert.match(q('.ips-bad').textContent,/流媒体/);await click('流媒体');field('stream').click()
 await click('保存并应用');assert.match(q('.ips-bad').textContent,/前置.*iProxy 自定义/)
 assert(!run('committed.main.strict_exit'));await click('取消')
 assert(run(`(()=>{
   const plan={strict_exit:'1',main_mode:'auto'},single=[{kind:'node',id:'one'}]
   const group={kind:'group',type:'load-balance',count:1,id:'group'}
   return !settings.strictIssue(plan,single)&&!settings.strictIssue({...plan,enabled:'0',stream:'1'},nodes)&&
     !!settings.strictIssue({...plan,main_mode:'fixed',main_id:'group'},[group])&&
     !!settings.strictIssue({...plan,main_mode:'fixed',main_id:'group'},[{...group,type:'url-test',count:3}])&&
     !settings.strictIssue({...plan,main_switch_policy:'custom'},nodes)
 })()`))
 const scans=probeCalls().length,initialDNS=count('dnscheck'),beforeExit=count('exitip')
 run(`window.oldFetch=fetch;window.ipReads=0;fetch=(url,...args)=>{if(url==='offline')ipReads++;return oldFetch(url,...args)}`)
 ids.retry.click();await flush()
 assert.match(q('.ip-exit-retry').textContent,/秒后重试/);assert(q('.ip-pcheck').disabled)
 const sample=q('.ip-sample-select');sample.value='30';sample.fire('change');await flush()
 await run(`st.healthy=false;update()`)
 // Simulate a queued check. Keep the old failure for the first poll, then
 // publish its new result with a distinct check_id even in the same second.
 run(`mocked=(spec,args)=>{
   if(spec.method!=='exitip')return origMock(spec,args)
   const previous=st.exit_ip,locked=st.strict_exit,result=origMock(spec,args)
   const latest=st.exit_ip,challenge=st.strict_exit
   st.exit_ip=previous;st.strict_exit=locked
   window.finish=()=>{st.exit_ip=latest;st.strict_exit=challenge;mocked=origMock}
   return result
 }`)
 await click('检测 IP / DNS')
 assert(q('[aria-label="检测中"]').disabled);assert(!q('.ip-exit-retry'));assert(!q('.ip-addr'))
 assert.equal(count('exitip'),beforeExit+1)
 run('finish()')
 for(let i=0;i<20&&!q('[aria-label="确认本次放行"]');i++)await new Promise(resolve=>setTimeout(resolve,100))
 assert(q('[aria-label="确认本次放行"]'),'short poll did not obtain new confirmation')
 assert.match(q('.ip-public').textContent,/上次已确认 198\.51\.100\.80/)
 await click('隐藏 IP');assert(!q('[aria-label="确认本次放行"]'))
 assert.doesNotMatch(q('.ip-public').textContent,/198\.51\.100\.80|203\.0\.113\.18|Brooklyn/);await click('显示 IP 并核对')
 assert.equal(run('ipReads'),0);assert.equal(count('dnscheck'),initialDNS)
 await click('确认本次放行')
 assert(!q('[aria-label="确认本次放行"]'));assert.match(q('.ip-state-button').textContent,/锁定/)
 assert.equal(run('ipReads'),0)
 await run("st.healthy=true;st.strict_exit.blocked=false;update()");await flush()
 assert.equal(run('ipReads'),1);assert.equal(count('dnscheck'),initialDNS+1)
 assert.equal(probeCalls().length,scans)
 assert.match(q('.ip-public').textContent,/下次出口复检/)
 const previousCard=q('.ip-info-card')
 await run("st.exit_ip={pending:true,check_id:'renewal'};update()")
 assert.equal(q('.ip-info-card'),previousCard);assert.match(q('.ip-public').textContent,/正在复检，显示上次已确认地址/)
 assert.equal(root.querySelectorAll('.ip-addr').length,2)
 await run("completeExit();update()");assert.equal(q('.ip-info-card'),previousCard);assert.equal(run('ipReads'),1)
 // Reuse an ordinary in-flight probe. A MEDIA-only change cannot cause a recheck.
 await run("delete st.strict_exit;st.exit_ip={check_id:'merged',pending:true};update()")
 await click('检测 IP / DNS');assert.equal(count('exitip'),beforeExit+1)
 await run("st.exit_ip={check_id:'merged',ok:true,geo};update()");await flush()
 assert(q('[aria-label="检测 IP / DNS"]'));assert.equal(run('ipReads'),2)
 await run("st.groups.find(g=>g.name==='MEDIA').now='media only';update()")
 assert.equal(run('ipReads'),2);assert.equal(count('dnscheck'),initialDNS+2)
 // Never paint delayed browser or DNS callbacks from a superseded generation.
 run(`fetch=(url,...args)=>new Promise(resolve=>{window.oldBrowser=()=>resolve({ok:true,json:async()=>({ip:'198.51.100.88'})})});
      mocked=(spec,args)=>spec.method==='dnscheck'?new Promise(resolve=>{window.oldDns=()=>resolve({ok:true,message:'stale-dns'})}):origMock(spec,args)`)
 await run("st.diagnostic_run='route-A';completeExit();update()");await flush()
 await run("fetch=oldFetch;mocked=origMock;st.diagnostic_run='route-B';completeExit();update()");await flush()
 run("oldBrowser();oldDns()");await flush()
 assert.doesNotMatch(q('.ip-public').textContent,/198\.51\.100\.88|stale-dns|线路已变化，请重新检测/)
 assert.equal(root.querySelectorAll('.ip-addr').length,2)
 assert.equal(probeCalls().length,scans)
 await run("st.healthy=false;st.forwarding_locked=false;st.dns_transport_note='复查出口 DNS';update()")
 assert.match(q('.ip-head').textContent,/线路复检中/);assert.match(q('.ip-exit-dns').textContent,/复查出口 DNS/)
 const sameRouteDNS=count('dnscheck'),sameRouteIP=run('ipReads')
 await run("st.healthy=true;delete st.forwarding_locked;st.last_check_retry='14:00:02 · HTTPS 复检通过';st.last_interruption='13:01:00 · DNS 超时';update()")
 assert.equal(count('dnscheck'),sameRouteDNS);assert.equal(run('ipReads'),sameRouteIP)
 assert.match(q('.ip-retry-note').textContent,/复检通过/);assert.match(q('.ip-interruption').textContent,/上次中断.*DNS 超时/)
 await click('网络拓扑');assert.match(q('.ip-topology').textContent,/上次中断.*DNS 超时/);await click('关闭')
 await run("st.healthy=false;st.guard=st.guard_bound=false;update()")
 assert.doesNotMatch(q('.ip-head').textContent,/锁定/);assert.match(q('.ip-head').textContent,/未保护/)
 await run("st.healthy=true;st.guard=st.guard_bound=true;update()")
 await measurements()
 console.log('PASS strict preflight, reload without restart, post-switch recheck, pending merge, expedited retry, 30s sampler + prompt status, strict pre-health approval, deferred browser and DNS, MEDIA isolation, stale responses discarded.')
 assert.deepEqual([...preferences.keys()].sort(),["iproxy.hide.ip","iproxy.sample.seconds"])
 console.log('PASS switchable offline examples: 6 passed, partial, no site, multiple addresses, OS and timing warnings.')
 console.log('PASS generated preview under Node with simulated DOM: dashboard, privacy score + tooltip + details, 3 shared mini windows, IP masking, 5 sample intervals + single poll, topology + timing states, DNS/chain settings, drafts, landing selection and UCI commit, score reset on route change, stop/recover, restart during RPC and expiration, logs.')
 process.exit(0)
})().catch(e=>{console.error(e);process.exit(1)})

async function measurements(){
 const card=name=>q('.ip-nodes').querySelectorAll('.ip-node').find(n=>n.getAttribute('aria-label')===name)
 const tab=q('.ip-sample-select');tab.value='30';tab.fire('change');await flush()
 await click('节点选择')
 assert.match(card('深圳 · 入口').textContent,/前置 12 ms/)
 assert.match(card('日本 · 东京 02').textContent,/64 ms/)
 assert(q('[aria-label="独立测速"]').disabled)
 const checked=count('probe'),beforeCount=statusCount(),catalog=count('catalog')
 // Simulate a delayed task acknowledgement. The old completion must not
 // terminate the new task or trigger an unnecessary catalog fetch.
 run(`window.pendingResult=mocked;mocked=(spec,args)=>{
   if(spec.method!=='status')return pendingResult(spec,args)
   const oldKey=probeKey;probeKey=null
   const r=pendingResult(spec,args);probeKey=oldKey;mocked=pendingResult
   r.probe={running:false,check_id:'previous',message:'过期结果'};return r
 }`)
 const probe=q('[aria-label="检测线路"]')
 probe.click();probe.click();await flush()
 assert.equal(count('probe'),checked+1);assert(probe.disabled)
 assert.doesNotMatch(q('.ip-msg').textContent,/过期结果/);assert.equal(count('catalog'),catalog)
 assert.equal(timers.size,2);assert.equal(sampler().ms,2000)
 await sampler().fn();await flush()
 assert.match(q('.ip-msg').textContent,/9 \/ 18.*可用.*失败/)
 assert.match(card('日本 · 东京 02').textContent,/67 ms/);assert.match(card('香港 Reality 01').textContent,/独立 59 ms/)
 assert.equal(count('catalog'),catalog+1)
 await sampler().fn();await flush()
 assert.match(q('.ip-msg').textContent,/检测完成.*16 \/ 18/)
 assert.equal(count('catalog'),catalog+2);assert.equal(statusCount(),beforeCount+3)
 assert.equal(sampler().ms,30000);assert(!probe.disabled)
 assert.match(card('日本 · 大阪 03').textContent,/检测失败.*检测超时/)
 const sort=q('[aria-label="排序方式"]');sort.value='delay';sort.fire('change')
 assert.equal(q('.ip-nodes').children[1],card('深圳 · 入口'))
 assert.equal(q('.ip-nodes').children[2],card('中国台湾 · 台北'))
 await click('后置落地')
 assert.match(card('日本 · 东京 02').textContent,/主线路 67 ms/)
 await click('取消')
 ids.fault.click();await flush();await click('节点选择')
 assert(q('[aria-label="检测线路"]').disabled)
 await click('独立测速');assert.equal(count('standalone_probe'),1);assert.equal(sampler().ms,2000)
 await sampler().fn();await flush()
 assert.match(card('日本 · 东京 02').textContent,/独立 67 ms/);assert.equal(sampler().ms,30000)
 await click('独立测速');await click('取消')
 assert.equal(sampler().ms,30000);assert.equal(timers.size,2)
 const before=count('catalog');await sampler().fn();await flush()
 assert.equal(count('catalog'),before,'closed picker loaded results')
 console.log('PASS 2.2.6 automatic vs strict settings, IPinfo fallback, approved same-route renewal, no hidden sampling or needless browser checks, interruption history, task ID, double click, progress, bounded catalog refresh, latency sorting, roles and independent tests, sampler restoration and dialog cleanup.')
}
