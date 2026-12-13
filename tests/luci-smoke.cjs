// Verify the distributable interactive offline preview and the plugin ACL.
const fs=require('node:fs'), path=require('node:path'), assert=require('node:assert/strict');
const {pathToFileURL}=require('node:url');
const root=path.resolve(__dirname,'../root');
const {execFileSync}=require('node:child_process');
const exposed=JSON.parse(execFileSync('sh',[root+'/usr/libexec/rpcd/iproxy','list'],{encoding:'utf8'}));
const acl=JSON.parse(fs.readFileSync(root+'/usr/share/rpcd/acl.d/luci-app-iproxy.json'))['luci-app-iproxy'];
const menu=JSON.parse(fs.readFileSync(root+'/usr/share/luci/menu.d/luci-app-iproxy.json'))['admin/services/iproxy'];
assert.deepEqual(menu.action,{type:'view',path:'iproxy'});assert.equal(menu.title,'iProxy');
assert.deepEqual(menu.depends.acl,['luci-app-iproxy']);
assert.deepEqual(acl.read.uci,['iproxy']);
assert.ok(fs.existsSync(root+'/www/luci-static/resources/view/'+menu.action.path+'.js'));
assert.deepEqual(acl.read.ubus.iproxy.sort(),['catalog','interfaces','logs','status']);
assert.deepEqual(acl.write.ubus.iproxy.sort(),['connections','dnscheck','dnsclear','exitconfirm','exitip','install','probe','refresh','reload','restart','selfreport','stack','standalone_probe','stop','sync','timing']);
assert.deepEqual(acl.write.ubus.uci,['commit','revert']);
assert.deepEqual(Object.keys(exposed).sort(),acl.read.ubus.iproxy.concat(acl.write.ubus.iproxy).sort());
assert.deepEqual(acl.write.uci,['iproxy']);assert(!acl.write.ubus.file);
// Check the shipped LuCI modules without a browser. This path exercises real
// config.load/save code and the timing render function with a text-only DOM.
async function contract(){
 const assets=path.join(root,'www/luci-static/resources');
 const read=name=>fs.readFileSync(path.join(assets,name+'.js'),'utf8');
 const source=read('view/'+menu.action.path);
 assert.match(source,/iProxy 2\.2\.9-r1/);
 const required=Array.from(source.matchAll(/'require (iproxy\.\w+) as (\w+)'/g),m=>[m[1].replace('.','/'),m[2]]);
 assert.deepEqual(required,[['iproxy/configuration','config'],['iproxy/settings','settings'],['iproxy/theme','theme'],['iproxy/privacy','privacy']]);
 for(const [file] of required)assert.ok(read(file).length);
 const stored={main:{'.index':0,'.name':'main','.type':'main',enabled:'0'}};
 const calls=[],methods=[];
 const rpc={declare:spec=>{
   if(spec.object==='iproxy')methods.push(spec.method);
   else assert.ok(['uci','session'].includes(spec.object),spec.object);
   return async (...args)=>{
     calls.push(spec.method);
     if(spec.object==='session'){assert.deepEqual(args,['uci','iproxy','write']);return true;}
     if(spec.object==='iproxy'){assert.equal(spec.method,'status');return {running:true};}
     assert.equal(args[0],'iproxy');
     if(spec.method==='get')return structuredClone(stored);
     if(spec.method==='changes')return {changes:{}};
     if(spec.method==='set'){assert.equal(args[1],'main');Object.assign(stored.main,args[2]);return {};}
     assert.equal(spec.method,'commit');return {};
   };
 }};
 const extend={extend:v=>v};
 const config=new Function('baseclass','rpc',read(required[0][0]))(extend,rpc);
 class TextNode{
   constructor(text=''){this.text=text;this.children=[];}
   append(child){this.children.push(child);}
   setAttribute(){}
   get textContent(){return this.text+this.children.map(n=>n.textContent).join(' ');}
 }
 const document={createElement:()=>new TextNode(),createElementNS:()=>new TextNode(),createTextNode:t=>new TextNode(t)};
 const hooks={};
 const view=new Function('rpc','view','config','document','Node','hooks',
   source.replace('return view.extend({','hooks.timingPanel=timingPanel;return view.extend({'))(rpc,extend,config,document,TextNode,hooks);
 assert.deepEqual(methods.sort(),Object.keys(exposed).sort());
 const [base,allowed,st]=await view.load();assert.ok(allowed&&st.running);
 const draft=config.draft(base);draft.main.enabled='1';assert(await config.save(base,draft));
 assert.equal(stored.main.enabled,'1');assert.deepEqual(calls.slice(-2),['set','commit']);
 const timing=(window,running=true)=>hooks.timingPanel({running,metrics:{window}}).textContent;
 const sample={count:5,p50_ms:123.4,p95_ms:165.6,spread_ms:42.2,wait_ms:33.1,fallback:false};
 const panel=timing(sample);
 for(const token of ['出口链路实测','主检测站','最近 5 次成功','123.4 ms','165.6 ms','42.2 ms','33.1 ms'])assert.ok(panel.includes(token),token);
 assert.match(timing({...sample,fallback:true}),/备用检测站/);
 assert.match(timing({...sample,wait_ms:0}),/ 0 ms/);
 assert.match(timing({...sample,wait_ms:undefined}),/—/);
 for(const inactive of [timing(null),timing({count:0}),timing(sample,false)])assert.doesNotMatch(inactive,/ ms/);
 console.log('PASS Node contract: LuCI URI, menu/view/modules, rpcd list, ACL, runtime RPC + UCI read/write/commit, timing values/main/fallback/zero/absent/stopped.');
}
async function run(){
 await contract();
 if(process.argv[2]==='--contract')return;
 const {chromium}=require('playwright');
 const browser=await chromium.launch({executablePath:process.env.CHROME});
 const page=await browser.newPage({viewport:{width:1220,height:1200}});
 page.setDefaultTimeout(4000);
 const errors=[],remote=[];
 page.on('pageerror',e=>{console.log(e);errors.push(String(e));});
 page.on('request',r=>{if(!r.url().startsWith('file:'))remote.push(r.url());});
 const click=name=>page.getByRole('button',{name,exact:true}).click();
 try{
   await page.goto(pathToFileURL(path.resolve(process.argv[2])).href);
   await page.locator('.ip-addr').last().waitFor();
   assert.match(await page.locator('.ip-end').innerText(),/iProxy 2\.2\.9-r1/);
   assert.deepEqual(await page.evaluate(()=>declared.filter(d=>d.object==='iproxy').map(d=>d.method).sort()),Object.keys(exposed).sort());
   assert.deepEqual(await page.evaluate(()=>Array.from(new Set(declared.map(d=>d.object))).sort()),['iproxy','session','uci']);
   assert(await page.evaluate(()=>calls.some(c=>c.object==='session' && c.method==='access' && c.scope==='uci' && c.target==='iproxy')));
   await click('模拟 DNS 超时');await click('查看诊断');
   assert.equal(await page.locator('.ip-check-dns .ip-bad').count(),1);
   assert.equal(await page.locator('.ip-check-https .ip-green').count(),1);
   await click('关闭');await click('恢复 DNS');
   await click('网络拓扑');assert.equal(await page.locator('.ip-load').count(),2);
   await click('线路限额');await page.getByRole('button',{name:'编辑',exact:true}).first().click();
   await page.locator('[data-option=sessions]').fill('72');await click('保存并应用');
   await click('网络拓扑');assert((await page.locator('.ip-loads').innerText()).includes('38 / 72'));await click('关闭');
   await click('节点选择');await click('后置落地');await click('大阪 · 住宅 02');
   await click('保存并应用');
   await click('网络拓扑');
   assert((await page.locator('.ip-graph').innerText()).includes('大阪 · 住宅 02'));
   await click('关闭');await click('模拟核心退出');
   await page.locator('.ip-head').getByText('保护已锁定').waitFor();
   await click('模拟核心恢复');await page.locator('.ip-head').getByText('运行正常').waitFor();
   for(const width of [1024,768,414,360,325]){
     await page.setViewportSize({width,height:800});
     await click('设置');await click('代理链路');
     await page.locator('select[data-option=post_id]').waitFor();
     for(const selector of ['.ip-root','.ip-modalbody','.ips-pane']){
       const [w,v]=await page.locator(selector).evaluate(x=>[x.scrollWidth,x.clientWidth]);
       assert.ok(w<=v+2,selector+' overflows at '+width+'px: '+w+' > '+v);
     }
     await click('线路限额');await page.getByRole('button',{name:'编辑',exact:true}).first().click();
     await page.locator('[data-option=node_id]').waitFor();
     assert(await page.locator('.ips-pane').evaluate(x=>x.scrollWidth<=x.clientWidth+2),'limits overflow at '+width);
     await click('取消');await click('网络拓扑');
     assert(await page.locator('.ip-modalbody').evaluate(x=>x.scrollWidth<=x.clientWidth+2),'topology overflow at '+width);
     await click('关闭');
   }
   assert(await page.evaluate(()=>calls.some(c=>c.object==='uci' && c.method==='commit') &&
       calls.filter(c=>c.object==='uci').every(c=>c.config==='iproxy') &&
       writes.length>0 && writes.every(w=>w.config==='iproxy')));
   assert.deepEqual(errors,[]);assert.deepEqual(remote,[]);
   console.log('PASS menu, ACL, packaged preview, no network requests, fixed landing change, topology refresh, DNS failure/recovery, interactive capacity controls, stopped/recovered, 5 viewport widths');
 }finally{await browser.close();}
}
run().catch(e=>{console.error(e);process.exitCode=1});
