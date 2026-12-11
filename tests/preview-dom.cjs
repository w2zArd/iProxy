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
for (const id of ['mount','fault','check','reset','example','exampleNote'])root.append(ids[id]=new Node(id==='mount'?'div':'button'));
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
 assert.match(flow.textContent,/中转下载/)
 assert.match(conn.textContent,/核心线程11/)
 assert.match(out.textContent,/一致性 60%/)
 assert(out.textContent.includes(run('geo.ip')))
 await click('隐藏 IP');assert(!out.textContent.includes(run('geo.ip')))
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
;(async()=>{
 await run(src);await flush()
 assert.equal(timers.size,2);clockHandle=[...timers].find(([id,t])=>t.ms===1000)[0];assert.equal(sampler().ms,2000);const oldStatus=statusCount();timers.get(clockHandle).fn();assert.equal(statusCount(),oldStatus)
 assert.equal(preferences.size,0)
 assert.equal(q('.ip-sample-select').value,'2')
 assert.deepEqual(q('.ip-sample-select').querySelectorAll('option').map(n=>n.value),['1','2','5','10','30'])
 assert.match(q('.ip-end').textContent,/2\.2\.3-r1/)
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
 await click('运行正常 · 打开 iProxy 总开关设置');assert(field('enabled'));assert(field('auto_exitip'));await click('分流与 DNS')
 assert.equal(field('dns_quality_mode').value,'balanced');change('dns_quality_mode','speed');await run('update()');assert.equal(field('dns_quality_mode').value,'speed')
 assert.equal(field('dns_consistency').getAttribute('aria-checked'),'true');await field('dns_consistency').click();assert.equal(field('dns_consistency').getAttribute('aria-checked'),'false')
 await field('dns_optimize').click();assert(!field('dns_quality_mode'));await field('dns_optimize').click();assert.equal(field('dns_quality_mode').value,'speed')
 change('region','CN');change('region_mode','fast');change('bootstrap_dns','192.168.0.1')
 await run('update()');assert.equal(field('bootstrap_dns').value,'192.168.0.1')
 await click('代理链路');change('main_switch_policy','custom');change('main_switch_ping','180');change('post_switch_policy','custom')
 assert.equal(field('post_switch_cooldown').value,'120');await run('update()');assert.equal(field('main_switch_ping').value,'180')
 await click('取消')
 assert(hasScore());assert.equal(probeCalls().length,3)
 await click('节点选择');await click('后置落地');await click('大阪 · 住宅 02');await click('保存并应用')
 assert(run("committed.main.post_id===nodes[17].id"));assert(run("writes.length && writes.every(w=>w.config==='iproxy')"))
 await run('update()');assert(!hasScore(),'landing change retained score')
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
 assert.deepEqual([...preferences.keys()].sort(),["iproxy.hide.ip","iproxy.sample.seconds"])
 console.log('PASS switchable offline examples: 6 passed, partial, no site, multiple addresses, OS and timing warnings.')
 console.log('PASS generated preview under Node with simulated DOM: dashboard, privacy score + tooltip + details, 3 shared mini windows, IP masking, 5 sample intervals + single poll, topology + timing states, DNS/chain settings, drafts, landing selection and UCI commit, score reset on route change, stop/recover, restart during RPC and expiration, logs.')
 process.exit(0)
})().catch(e=>{console.error(e);process.exit(1)})
