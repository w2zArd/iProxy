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
const timers=new Map(),preferences=new Map()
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
// Independent authenticated-view fixture. No real session or router is simulated as verified.
const kind=process.argv[3]||'exit';
const opened=[];const handlers={};
globalThis.location=new URL('https://router.example.test/cgi-bin/luci/admin/services/iproxy?iproxy-mini='+kind);
globalThis.opener=null;
globalThis.open=(url,...args)=>{opened.push(url);return {closed:false}};
globalThis.addEventListener=(k,fn)=>(handlers[k]??=[]).push(fn);
globalThis.removeEventListener=(k,fn)=>handlers[k]=(handlers[k]||[]).filter(x=>x!==fn);
;(async()=>{
 await run(src);await flush();
 assert(q('.ip-standalone'));assert(q('.ip-mini-'+kind));assert(!q('.ip-root'));
 assert.match(q('.ip-standalone-footer').textContent,/已连接/);
 assert.equal(timers.size,2);const clockHandle=[...timers].find(([id,t])=>t.ms===1000)[0];const sampler=()=>[...timers].find(([id])=>id!==clockHandle)[1];const start=statusCount();timers.get(clockHandle).fn();assert.equal(statusCount(),start);
 assert(run("calls.every(c=>(c.object==='iproxy'&&c.method==='status')||(c.object==='session'&&c.method==='access'))"),'standalone requested config or a mutating RPC');
 if(kind==='exit'||kind==='all')assert(q('.ip-mini-'+kind).textContent.includes(run('geo.ip')));
 const before=statusCount();await sampler().fn();await flush();assert.equal(statusCount(),before+1);
 document.hidden=true;await sampler().fn();await flush();assert.equal(statusCount(),before+1,'hidden standalone polled');document.hidden=false;
 await click('运行正常 · 打开 iProxy 总开关设置');
 assert.equal(opened[0],'https://router.example.test/cgi-bin/luci/admin/services/iproxy?iproxy-settings=basic');
 const footer=q('.ip-standalone-footer'), dash=footer.querySelector('.ip-mini-dashboard');
 assert(dash&&dash.textContent==='打开主面板','visible footer dashboard link missing');
 assert(!q('.ip-mini-head').querySelector('[aria-label="打开主面板"]'),'duplicate title dashboard link');
 if(kind==='exit'||kind==='all'){
  const heading=q('.ip-mini-exit-head');assert(heading);
  assert(heading.children[0].classList.contains('ip-mini-address'));
  const detect=heading.children[1];assert.equal(detect.getAttribute('aria-label'),'检测 IP');
  assert(detect.classList.contains('ip-on'));assert.equal(q('.ip-mini-body').querySelectorAll('.ip-mini-detect').length,1);
 }
 if(['flow','conn','all'].includes(kind))assert.equal(q('.ip-mini-body').querySelectorAll('.ip-mini-total').length,kind==='all'?4:2);
 await click('打开主面板');assert.equal(opened[1],'https://router.example.test/cgi-bin/luci/admin/services/iproxy');
 if(kind==='all'||kind==='exit'){const n=run("calls.filter(c=>c.method==='exitip').length");await click('检测 IP');assert.equal(run("calls.filter(c=>c.method==='exitip').length"),n+1);assert.match(q('.ip-mini-body').textContent,/检测完成/);}
 // No opener exists: the independent view continues its own timer.
 assert.equal(globalThis.opener,null);
 run('window.goodMock=mocked;mocked=(s,a)=>{if(s.method==="status")throw new Error("expired");return goodMock(s,a)}');
 await sampler().fn();await flush();
 assert.match(q('.ip-standalone-footer').textContent,/登录已失效/);assert.match(q('.ip-mini-body').textContent,/状态未知/);
 assert(!q('.ip-mini-body').textContent.includes(run('geo.ip')));
 run('mocked=goodMock');await sampler().fn();await flush();assert.match(q('.ip-standalone-footer').textContent,/已连接/);
 const input=q('.ip-sample-select');input.value='5';input.fire('change');await flush();assert.equal(sampler().ms,5000);
 (handlers.storage||[]).forEach(f=>f({key:'iproxy.sample.seconds',newValue:'10'}));await flush();assert.equal(sampler().ms,10000);
 (handlers.pagehide||[]).forEach(f=>f({persisted:false}));assert.equal(timers.size,0);
 console.log('PASS independent document '+kind+': no opener, status and permission check, manual exit check, setting/dashboard URL, disconnect/recover, sample interval sync, cleanup');process.exit(0);
})().catch(e=>{console.error(e);process.exit(1)})
