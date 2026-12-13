'use strict';
'require baseclass';

/* Render inside the iProxy dialog. Only the owner of the dialog commits a draft. */
var css = [
'.ips{display:grid;grid-template-columns:156px minmax(0,1fr);gap:18px;color:var(--fg);font:inherit;font-size:14px;line-height:1.55;color-scheme:dark;min-width:0}',
'.ips *{box-sizing:border-box;min-width:0}',
'.ips .ips-nav{display:flex;flex-direction:column;gap:3px;padding:0 14px 0 0;border-right:1px solid var(--line)}',
'.ips .ips-nav button,.ips .ips-mode button,.ips .ips-eye{appearance:none;display:flex;align-items:center;justify-content:flex-start;box-shadow:none;text-shadow:none;color:var(--muted);background:none;outline-offset:-2px;border:1px solid transparent;border-radius:8px;font:inherit;line-height:1.4;white-space:nowrap;padding:9px 10px;margin:0;cursor:pointer;gap:10px}',
'.ips .ips-nav button[aria-pressed=true]{color:var(--green);background:#44d9ae16;border-color:#44d9ae24;font-weight:600}',
'.ips .ips-nav button:hover,.ips .ips-mode button:hover,.ips .ips-eye:hover{background:#ffffff0a;color:var(--fg)}',
'.ips button:disabled{cursor:default;opacity:.55}',
'.ips .ips-nav svg{flex:0 0 16px;width:16px;height:16px;fill:none;stroke:currentColor;stroke-linejoin:round;stroke-linecap:round;stroke-width:1.7}',
'.ips .ips-pane{min-height:0;max-height:min(500px,56vh);overflow:auto;padding:0 7px 4px 1px;scrollbar-color:#3d5163 transparent;scrollbar-width:thin;overscroll-behavior:contain}',
'.ips .ips-top,.ips .ips-line,.ips .ips-tools,.ips .ips-move,.ips .ips-name{display:flex;align-items:center;gap:9px;flex-wrap:wrap}',
'.ips .ips-top{justify-content:space-between;margin:0 0 12px}',
'.ips .ips-title{font-size:17px;font-weight:650;line-height:1.4;color:var(--fg)}',
'.ips .ips-sub{color:var(--muted);font-size:12px;line-height:1.6;overflow-wrap:anywhere;margin:3px 0 0;font-weight:400}',
'.ips .ips-section{padding:0 15px;margin:10px 0;background:var(--panel);border:1px solid var(--line);border-radius:12px}',
'.ips .ips-section:last-child{margin-bottom:0}',
'.ips .ips-section.ips-open{border-color:#44d9ae75}',
'.ips .ips-line{padding:13px 0;justify-content:space-between;flex-wrap:nowrap;gap:16px}',
'.ips .ips-line+.ips-line,.ips .ips-form,.ips .ips-expand{border-top:1px solid var(--line)}',
'.ips .ips-line .ips-label{flex:1 1 auto;overflow-wrap:anywhere;font-size:14px;font-weight:500}',
'.ips .ips-line>.ips-control{flex:0 1 49%;min-width:145px}',
'.ips .ips-form{padding:12px 0 14px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 16px}',
'.ips .ips-form:first-child{border-top:0}',
'.ips .ips-field{display:block;line-height:1.6;font-size:13px;color:var(--fg);margin:0;padding:0;text-align:left}',
'.ips .ips-field>.ips-control{margin-top:5px}',
'.ips .ips-wide{grid-column:1/-1}',
'.ips .ips-control{position:relative;display:flex;gap:7px;align-items:center}',
'.ips .ips-control input.ips-input,.ips .ips-control select.ips-input,.ips .ips-control textarea.ips-input{box-sizing:border-box;width:100%;min-width:0;max-width:100%;margin:0;padding:8px 10px;line-height:1.5;height:auto;min-height:37px;font:inherit;font-size:13px;border-radius:7px;background:#101b24;color:var(--fg);border:1px solid #3b4d5e;box-shadow:none;outline:0;text-overflow:ellipsis}',
'.ips .ips-control select.ips-input{appearance:auto;cursor:pointer;background-image:none;padding:0 3px 0 10px;height:38px;font-family:"PingFang SC","Microsoft YaHei",Arial,sans-serif}',
'.ips .ips-control input.ips-secret{padding-right:54px}',
'.ips .ips-control .ips-input:focus{border-color:var(--green);box-shadow:0 0 0 2px #44d9ae1f}',
'.ips .ips-control .ips-input:disabled{opacity:.65;cursor:default}',
'.ips .ips-control .ips-input::placeholder{color:#8195a7;opacity:1}',
'.ips .ips-control textarea.ips-input{resize:vertical;line-height:1.55;min-height:78px;white-space:pre-wrap;overflow-wrap:anywhere}',
'.ips .ips-control .ips-eye{position:absolute;right:3px;top:50%;transform:translateY(-50%);font-size:12px;color:var(--green);padding:6px 8px}',
'.ips button.ips-switch{border:1px solid #536477;background:#344455;width:38px;height:22px;min-width:38px;flex:none;padding:3px;border-radius:14px;box-shadow:none;cursor:pointer;margin:0}',
'.ips .ips-switch:before{content:"";display:block;width:14px;height:14px;border-radius:50%;background:#d0dbe4;transition:transform .17s}',
'.ips .ips-switch[aria-checked=true]{border-color:var(--green);background:var(--green)}',
'.ips .ips-switch[aria-checked=true]:before{background:#0b322b;transform:translateX(16px)}',
'.ips .ips-switch:disabled{cursor:default}',
'.ips .ips-badge{font-size:11px;font-weight:550;border-radius:5px;padding:2px 7px;background:#44d9ae15;color:var(--green);white-space:nowrap;flex:none}',
'.ips .ips-dim{background:#ffffff09;color:var(--muted)}',
'.ips .ips-info,.ips .ips-bad{font-size:12px;padding:10px 12px;margin:9px 0;color:#b1c6d8;background:#729ac310;border:1px solid #729ac326;border-radius:8px;overflow-wrap:anywhere}',
'.ips .ips-bad{color:#ffb799;border-color:#ff956f50;background:#ff956f13}',
'.ips .ips-mode{display:flex;flex:none;border:1px solid var(--line);background:#101b24;border-radius:8px;padding:3px}',
'.ips .ips-mode button{padding:5px 12px;font-size:12px;border-radius:5px}',
'.ips .ips-mode button[aria-pressed=true]{color:#ffb190;background:#ff956f20;border-color:#ff956f48;font-weight:600}',
'.ips .ips-tools{justify-content:flex-end;gap:6px}',
'.ips .ips-tools .ip-btn,.ips .ips-control .ip-btn,.ips .ips-top .ip-btn{flex:none;font-size:12px;line-height:1.5;margin:0;padding:6px 10px;white-space:nowrap}',
'.ips .ips-empty{padding:30px 12px;text-align:center;border:1px dashed #3b4d5e;border-radius:10px;color:var(--muted)}',
'.ips .ips-empty .ip-btn{margin:12px 0 0}',
'.ips .ips-chain .ips-line{padding:11px 0}',
'.ips .ips-chain .ips-tools{gap:9px;align-items:center}',
'.ips .ips-chain .ips-tools>.ips-switch{margin-left:4px}',
'.ips .ips-select{padding:0 0 12px}',
'.ips .ips-select .ips-field{display:grid;grid-template-columns:auto minmax(0,1fr);gap:5px 12px;align-items:center}',
'.ips .ips-select .ips-field>.ips-control{margin-top:0}',
'.ips .ips-select .ips-field>.ips-sub,.ips .ips-select .ips-field>.ips-bad{grid-column:1/-1}',
'@media(max-width:600px){.ips .ips-select .ips-field{display:block}.ips .ips-select .ips-field>.ips-control{margin-top:5px}.ips .ips-chain .ips-line{flex-wrap:wrap}.ips .ips-chain .ips-tools{margin-left:auto}}',
'.ips .ips-index{color:var(--muted);font-variant-numeric:tabular-nums;font-size:12px}',
'.ips .ips-row .ips-name{font-size:14px;gap:6px}',
'.ips .ips-row .ips-tools{flex:none}',
'.ips .ips-limits .ips-section.ips-open .ips-form{gap:10px 14px}',
'.ips .ips-limits .ips-form .ips-sub{margin:0}',
'.ips .ips-limits .ips-section.ips-open .ips-row{padding:10px 0}',
'.ips .ips-rate{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}',
'.ips .ips-caption{margin:18px 0 6px;font-size:15px;font-weight:600}',
'@media(max-width:600px){.ips .ips-rate{grid-template-columns:minmax(0,1fr);gap:10px}}',
'.ips .ips-input[aria-invalid=true]{border-color:var(--orange)!important}',
'@media(max-width:840px),(max-height:730px){.ips{display:block}.ips .ips-nav{overflow-x:auto;flex-direction:row;border-right:none;border-bottom:1px solid var(--line);padding:0 0 7px;margin-bottom:14px;scrollbar-width:thin;scrollbar-color:#3d5163 transparent}.ips .ips-nav button{padding:7px 9px;font-size:13px;gap:6px;flex:none}.ips .ips-pane{max-height:51vh}}',
'@media(max-width:600px){.ips .ips-form{grid-template-columns:minmax(0,1fr)}.ips .ips-section{padding:0 11px}.ips .ips-line{gap:8px}.ips .ips-pane{padding-right:2px}.ips .ips-line.ips-with-input,.ips .ips-line.ips-row{flex-wrap:wrap}.ips .ips-line.ips-with-input>.ips-control,.ips .ips-row>.ips-label{flex-basis:100%}.ips .ips-row .ips-tools{justify-content:flex-start;flex:1 1 auto}.ips .ips-mode button{padding:5px 8px}.ips .ips-top{gap:6px}}'
].join('\n');

var tabs = {
	basic: ['常规', 'M4 6h8m4 0h4M4 12h3m4 0h9M4 18h9m4 0h3M16 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0M11 12a2 2 0 1 1-4 0 2 2 0 1 1 4 0M17 18a2 2 0 1 1-4 0 2 2 0 1 1 4 0'],
	sources: ['订阅管理', 'M5 4a15 15 0 0 1 15 15M5 10a9 9 0 0 1 9 9M7 18a1.5 1.5 0 1 1-3 0 1.5 1.5 0 1 1 3 0'],
	socks: ['SOCKS5', 'M3 7l9-4 9 4-9 4zM3 12l9 4 9-4M3 17l9 4 9-4'],
	chain: ['代理链路', 'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2'],
	limits: ['线路限额', 'M3 18a10 10 0 1 1 18 0H3zM12 15l5-6M6 12l1 1M12 7v2M18 13h1'],
	clients: ['设备规则', 'M3 4h18v12H3zM12 16v4M7 20h10'],
	domains: ['域名名单', 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3q-8 9 0 18 8-9 0-18'],
	policy: ['分流与 DNS', 'M5 5h14v5H5zM5 14h14v5H5zM8 7.5h1M8 16.5h1'],
	protection: ['连接保护', 'M12 3l8 3v5q0 6-8 10Q4 17 4 11V6zM8 12l3 3 5-6'],
	media: ['流媒体', 'M4 5h16v14H4zM10 9l5 3-5 3z'],
	checks: ['更新与检测', 'M2 12h5l3-8 4 16 3-8h5']
};
var roles = {pre:'前置',main:'主线路',post:'后置（落地出口）'};
var actions = {global:'按全局分流',proxy:'强制中转',direct:'直连',block:'禁止外网'};
var defaults = {
	enabled:'0',auto_exitip:'1',ipinfo_enabled:'1',strict_exit:'0',strict_interval:'0',confirm_retry:'1',exit_retry:'1',exit_retry_seconds:'60',lan:'br-lan',transparent:'1',kill_switch:'1',kill_mode:'global',exit_strategy:'adaptive',exit_workers:'3',exit_timeout:'10',exit_hourly_limit:'60',dns_fallback_auto:'0',lan_access:'1',lan_auto:'1',lan_lock_access:'1',device_default:'global',
	pre:'0',post:'0',pre_mode:'auto',main_mode:'auto',post_mode:'fixed',
	dns_optimize:'1',dns_consistency:'1',dns_quality_mode:'balanced',dns_cache_size:'auto',
	socks_lan:'0',socks_port:'1080',dns:'https://1.1.1.1/dns-query',region:'none',region_mode:'combined',region_update:'1',region_hours:'24',
	domain_whitelist:'0',sniff:'1',block_stun:'1',block_dot:'1',block_quic:'0',
	stream:'0',stream_check:'0',unified_delay:'1',tcp_concurrent:'1',auto_update:'1',
	capacity_auto:'1',capacity_quiet:'1',capacity_threshold:'85',capacity_cooldown:'60',capacity_reserve:'0',
	test_fallback_auto:'1',log_level:'warning',dns_test_host:'example.org',probe_workers:'8',probe_timeout:'15',test_timeout:'6',update_hours:'12',test_url:'https://www.gstatic.com/generate_204',interval:'300',tolerance:'50'
};

var exitSources={ipify:'IPify',aws:'AWS CheckIP',ipsb:'IP.SB',icanhazip:'icanhazip',ifconfig:'ifconfig.me',ipinfo:'IPinfo'};
Object.keys(exitSources).forEach(function(k){defaults['exit_source_'+k]='1';});
['pre','main','post'].forEach(function(r){
    var post=r==='post', d={policy:'inherit',timed:post?'0':'1',latency:post?'0':'1',fault:post?'0':'1',capacity:post?'0':'1',
        interval:post?'600':'300',ping:post?'300':'200',failures:post?'3':'2',cooldown:post?'120':'60',tolerance:post?'50':'30',probe:'15',strikes:'2'};
    Object.keys(d).forEach(function(k){defaults[r+'_switch_'+k]=d[k];});
});

function tag(name, cls, content) {
	var el = E(name, cls ? {'class':cls} : {});
	if (content != null) el.textContent = String(content);
	return el;
}
function box(cls) {
	var el = tag('div', cls);
	for (var i=1;i<arguments.length;i++) if (arguments[i]) el.appendChild(arguments[i]);
	return el;
}
function icon(path) {
	var ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), p = document.createElementNS(ns, 'path');
	svg.setAttribute('viewBox','0 0 24 24');
	svg.setAttribute('aria-hidden','true');
	p.setAttribute('d',path);
	svg.appendChild(p);
	return svg;
}
function hint(s) { return s ? tag('div','ips-sub',s) : null; }
function notice(s) { return tag('div','ips-info',s); }
function card() {
	var a = ['ips-section'].concat(Array.prototype.slice.call(arguments));
	return box.apply(null,a);
}
function badge(s, dim) { return tag('span','ips-badge'+(dim?' ips-dim':''),s); }
function entries(v) { return Array.isArray(v) ? v : v ? [v] : []; }
function domain(v) {
	var name=v.toLowerCase().replace(/^\.+|\.+$/g,'');
	return name && name.length<=253 && name.split('.').every(function(p){
		return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(p);
	});
}
function ipv4(v) {
	var parts=String(v).split('.');
	return parts.length===4 && parts.every(function(s){ return /^(0|[1-9]\d{0,2})$/.test(s) && +s<=255; });
}
function host(v) {
	if (!v || v.length>253) return false;
	if (v.indexOf(':')===-1) return /^[0-9.]+$/.test(v) ? ipv4(v) : domain(v);
	try { return /^[a-fA-F0-9:.]+$/.test(v) && !!new URL('https://['+v+']/').hostname; }
	catch (e) { return false; }
}
function https(v,dns) {
	try {
		var u=new URL(v), literal=/^https:\/\/([0-9.]+)(?::\d+)?\//i.exec(v);
		return /^https:\/\/[^/?#@]+(?:[/?]|$)/i.test(v) && !/[\s#\\]/.test(v) && !u.username && !u.password && u.hostname && u.port!=='0' && v.length<=4096 && (!dns || (literal && ipv4(literal[1])));
	} catch(e) {return false;}
}
function bootstrapDNS(v) {
    if(!v)return true;
    if(/\s|#|@/.test(v)||v.length>1024)return false;
    try {
        var u=new URL(v.includes('://')?v:'udp://'+v),scheme=u.protocol;
        return ['udp:','tcp:','tls:','https:'].includes(scheme)&&ipv4(u.hostname)&&!u.username&&!u.password&&u.port!=='0'&&
            (scheme==='https:'?u.pathname!=='/'&&u.pathname!==''&&!u.search:(!u.pathname||u.pathname==='/')&&!u.search);
    }catch(_){return false;}
}
function number(v,min,max) {return /^\d+$/.test(v) && +v>=min && +v<=max;}
function bytes(v) {return new TextEncoder().encode(v).length;}

// The catalog is shared across roles. Leave ambiguous nested groups to the
// policy compiler, which also validates the actual pool after synchronization.
function strictIssue(main,catalog){
    if(main.enabled==='0'||main.strict_exit!=='1')return null;
    if(main.transparent==='0'||main.kill_switch==='0'||main.stream==='1')
        return {tab:'basic',key:'strict_exit',message:'严格出口确认需要开启透明代理和断网保护，并在「流媒体」中关闭独立流媒体出口。'};
    var nodes=catalog.filter(function(n){return !n.kind||n.kind==='node';});
    for(var role of Object.keys(roles)){
        if(role!=='main'&&main[role]!=='1'||main[role+'_switch_policy']==='custom')continue;
        var mode=main[role+'_mode']||defaults[role+'_mode'],item=catalog.find(function(n){return n.id===main[role+'_id'];});
        if(mode==='auto'?nodes.length>1:item&&item.kind!=='node'&&(item.type==='load-balance'||item.count>1&&['url-test','fallback'].includes(item.type)))
            return {tab:'chain',key:role+'_switch_policy',message:'严格出口确认无法跟踪'+roles[role]+'的核心自动切换。请在「代理链路」中指定单个节点，或将这一路的「自动切换控制」改为「iProxy 自定义」。'};
    }
    return null;
}
return baseclass.extend({
    strictIssue:strictIssue,
	render:function(ctx) {
		var main=ctx.main, rows=ctx.rows, readonly=!!ctx.readonly;
		var root=box('ips',tag('style','',css)), nav=box('ips-nav'), pane=box('ips-pane');
		var current=tabs[ctx.tab] ? ctx.tab : 'basic', opened={}, error=null;
		var kindTab={source:'sources',node:'socks',client:'clients',limit:'limits'};
		var kindLabel={source:'订阅',node:'SOCKS5 节点',client:'设备规则',limit:'限额'};
		var navButtons={}, fieldMap=[], legacyFixed=main.post==='1' && !main.post_id && (main.post_mode||'fixed')==='fixed';
		root.appendChild(nav);
		root.appendChild(pane);
		nav.setAttribute('role','navigation');
		nav.setAttribute('aria-label','设置分类');

		function get(row,key) {
			if (row[key]!=null) return String(row[key]);
			return row===main ? (defaults[key]||'') : ({role:'main',action:'global',port:'1080',enabled:'1'}[key]||'');
		}
		function on(row,key) {return get(row,key)==='1';}
		function set(row,key,value) {
			if (readonly) return;
			if (row['.type']==='source') ctx.sourcesChanged=true;
			if (value==='' || (Array.isArray(value) && !value.length)) delete row[key];
			else row[key]=value;
			clearError();
		}
		function clearError() {
			error=null;
			var msg=pane.querySelector('.ips-bad'), invalid=pane.querySelector('[aria-invalid=true]');
			if (msg) msg.remove();
			if (invalid) invalid.removeAttribute('aria-invalid');
		}
		function button(title,fn,cls,disabled) {
			var b=tag('button',cls || 'ip-btn',title);
			b.type='button';
			b.disabled=!!disabled;
			b.addEventListener('click',function(e){e.preventDefault();if (!b.disabled) fn(b);});
			return b;
		}
		function bind(el,row,key,title) {
			el.setAttribute('aria-label',title);
			el.setAttribute('data-option',key);
			el.disabled=readonly;
			fieldMap.push({el:el,row:row,key:key});
			return el;
		}
		function line(title,detail,ctrl,extra) {
			return box('ips-line'+(extra?' '+extra:''),box('ips-label',tag('div','',title),hint(detail)),ctrl);
		}
		function switchControl(row,key,title,redraw) {
			var sw=button('',function(b){
				set(row,key,on(row,key)?'0':'1');
				b.setAttribute('aria-checked',String(on(row,key)));
				if (redraw) {
					draw();
					var next=pane.querySelector('[data-option="'+key+'"]');
					if (next) next.focus({preventScroll:true});
				}
			},'ips-switch',readonly);
			sw.setAttribute('role','switch');
			sw.setAttribute('aria-checked',String(on(row,key)));
			return bind(sw,row,key,title);
		}
		function flag(row,key,title,detail,redraw) {
			return line(title,detail,switchControl(row,key,title,redraw));
		}
		function input(row,key,title,kind,placeholder,limits) {
			var list=kind==='list', pass=kind==='password', numeric=kind==='number';
			var el=bind(tag(list?'textarea':'input','ips-input'+(pass?' ips-secret':'')),row,key,title);
			if (!list) el.type=kind||'text';
			if (numeric) {el.inputMode='numeric';el.min=limits[0];el.max=limits[1];el.step='1';}
			if (list) el.rows=3;
			el.value=list ? entries(row[key]).join('\n') : get(row,key);
			el.placeholder=placeholder||'';
			el.autocomplete=pass?'new-password':'off';
			el.spellcheck=false;
			el.setAttribute('autocapitalize','off');
			function update() {
				var v=el.value;
				if (list) v=Array.from(new Set(v.trim().toLowerCase().split(/[\s,，]+/).filter(Boolean)));
				else if (['password','username','socks_user','socks_pass','filter','stream_filter'].indexOf(key)<0) v=v.trim();
				/* A cleared required setting must not silently restore its default. */
				if (!v && (numeric || key==='lan'||key==='test_url'||key==='dns_test_host'||key==='dns')) {
					if (!readonly) {row[key]='';clearError();}
				} else set(row,key,v);
			}
			el.addEventListener('input',update);
			el.addEventListener('change',update);
			var ctrl=box('ips-control',el);
			if (pass && !readonly) {
				var reveal=button('显示',function(b){
					el.type=el.type==='password'?'text':'password';
					b.textContent=el.type==='password'?'显示':'隐藏';
					b.setAttribute('aria-label',b.textContent+title);
				},'ips-eye');
				reveal.setAttribute('aria-label','显示'+title);
				ctrl.appendChild(reveal);
			}
			return ctrl;
		}
		function select(row,key,title,options,callback) {
			var el=bind(tag('select','ips-input'),row,key,title);
			var list=Array.isArray(options)?options:Object.keys(options).map(function(k){return [k,options[k]];});
			list.forEach(function(item){
				var opt=tag('option','',item[1]);
				opt.value=item[0];
				opt.disabled=!!item[2];
				el.appendChild(opt);
			});
			el.value=get(row,key);
			el.addEventListener('change',function(){
				set(row,key,el.value);
				if (callback) callback(el.value);
			});
			return box('ips-control',el);
		}
		function field(title,ctrl,detail,wide) {
			return box('ips-field'+(wide?' ips-wide':''),tag('div','',title),ctrl,hint(detail));
		}
		function textField(row,key,title,placeholder,detail,wide,secret) {
			return field(title,input(row,key,title,secret?'password':'text',placeholder),detail,wide);
		}
		function integer(row,key,title,min,max) {
			return input(row,key,title,'number',min+'–'+max,[min,max]);
		}
		function header(title,extra) {return box('ips-top',tag('div','ips-title',title),extra);}
		function addRow(kind) {
			if (readonly || !kindTab[kind]) return;
			var row={'.type':kind,enabled:'1'};
			if (kind==='client') row.action='global';
			if (kind==='node') row.port='1080';
			if (kind==='source') ctx.sourcesChanged=true;
			rows.push(row);
			opened[kind]=row;
			current=kindTab[kind];
		}
		function focusEditor() {
			var el=pane.querySelector('.ips-open [data-option]');
			if (el) {el.focus({preventScroll:true}); reveal(el);}
		}
		function reveal(el) {
			var area=pane.getBoundingClientRect(), rect=el.getBoundingClientRect();
			if (rect.top<area.top || rect.bottom>area.bottom)
				pane.scrollTop+=rect.top-area.top-60;
		}
		function editor(row,kind) {
			if (kind==='limit') return limitEditor(row);
			var form=box('ips-form');
			form.appendChild(textField(row,'label',kind==='client'?'设备名称':'名称',kind==='client'?'客厅电视':kind==='node'?'家庭宽带':'订阅名称'));
			if (kind==='client') {
				form.appendChild(field('策略',select(row,'action','策略',actions)));
				form.appendChild(textField(row,'id','IPv4 或 MAC 地址','192.168.1.8 或 02:00:00:00:00:08','建议绑定静态 DHCP 地址或使用稳定的 MAC 地址。',true));
			} else {
				if (kind==='source') {
					form.appendChild(textField(row,'url','订阅地址','https://…','仅支持 HTTPS。链接可能包含令牌，请勿分享。',true,true));
					form.appendChild(textField(row,'filter','节点筛选（可选）','JP|日本|东京','按名称匹配正则表达式，留空保留全部节点。',true));
				} else {
					form.appendChild(textField(row,'server','服务器','IP 地址或域名'));
					form.appendChild(field('端口',integer(row,'port','节点端口',1,65535)));
					form.appendChild(textField(row,'username','用户名','无认证可留空'));
					form.appendChild(textField(row,'password','密码','无认证可留空','',false,true));
				}
			}
			if (kind!=='client' && row['.name']) {
				var note=hint('更改名称或地址后，所选资源可能需要重新选择。');
				note.classList.add('ips-wide');
				form.appendChild(note);
			}
			return form;
		}
		function collection(kind,help) {
			var list=rows.filter(function(row){return row['.type']===kind;});
			var limits=kind==='limit';
			function add() {clearError();addRow(kind);draw();focusEditor();}
			var ctrl=button('＋ 添加'+kindLabel[kind],add,'ip-btn ip-primary',readonly);
			if (limits) ctrl.disabled=readonly||list.length>=128||!ctx.catalog.length;
			var group=box('ips-group',header(limits?'线路限额':kind==='source'?'订阅管理':kind==='node'?'独立 SOCKS5 节点':'设备规则',limits?box('ips-tools',button('同步节点',function(){ctx.sync();},'ip-btn',readonly),ctrl):list.length?ctrl:null),hint(help));
			if (limits && !ctx.catalog.length) group.appendChild(notice('请先保存订阅或 SOCKS5 节点并同步。目录恢复前，已保存的限额会保留。'));
			if (!list.length) {
				group.appendChild(box('ips-empty',tag('div','',limits?'暂无限额 · 可为单个节点或共用同一落地 IP 的多个节点添加限额。':'暂未添加'+kindLabel[kind]),limits?null:ctrl));
				return group;
			}
			list.forEach(function(row,i) {
				var client=kind==='client', expanded=opened[kind]===row;
				var text=get(row,'label') || (client?get(row,'id'):kind==='node'?get(row,'server'):'') || kindLabel[kind]+' '+(i+1);
				var desc;
				var tools=box('ips-tools');
				function move(delta) {
					var a=rows.indexOf(row), b=rows.indexOf(list[i+delta]);
					if (a<0||b<0) return;
					rows[a]=rows[b];rows[b]=row;
					draw();
					reveal(pane.querySelectorAll('.ips-row')[i+delta]);
				}
				if (client && list.length>1 && !readonly) {
					var up=button('↑',function(){move(-1);},'ip-btn',i===0);
					var down=button('↓',function(){move(1);},'ip-btn',i===list.length-1);
					up.setAttribute('aria-label','上移 '+text);down.setAttribute('aria-label','下移 '+text);
					up.title='上移';down.title='下移';tools.appendChild(up);tools.appendChild(down);
				}
				var edit=button(expanded?'收起':readonly?'查看':'编辑',function(){
					opened[kind]=expanded?null:row;clearError();draw();
					if (!expanded) focusEditor();
				});
				edit.setAttribute('aria-expanded',String(expanded));
				tools.appendChild(edit);
				if (!readonly) tools.appendChild(button('删除',function(btn){
					if (btn.getAttribute('data-confirm')!=='1') {
						btn.setAttribute('data-confirm','1');btn.textContent='确认删除';
						btn.addEventListener('blur',function(){btn.removeAttribute('data-confirm');btn.textContent='删除';},{once:true});
						return;
					}
					var index=rows.indexOf(row);
					if (kind==='source') ctx.sourcesChanged=true;
					if (index!==-1) rows.splice(index,1);
					if (expanded) opened[kind]=null;
					clearError();draw();
				},'ip-btn ip-danger'));
				var heading=box('ips-label');
				function updateHeading() {
					if (limits) return limitHeading(row,heading);
					text=get(row,'label') || (client?get(row,'id'):kind==='node'?get(row,'server'):'') || kindLabel[kind]+' '+(i+1);
					desc=client?get(row,'id'):kind==='node'?get(row,'server'):'';
					var name=box('ips-name',client?tag('span','ips-index',String(i+1).padStart(2,'0')):null,tag('span','',text),
						badge(client?actions[get(row,'action')]:'公共资源',!on(row,'enabled')),on(row,'enabled')?null:badge('停用',true));
					heading.textContent='';
					heading.appendChild(name);
					if (desc && desc!==text) heading.appendChild(hint(desc));
				}
				updateHeading();
				var rowBox=box('ips-section'+(expanded?' ips-open':''),box('ips-line ips-row',heading,tools));
				if (expanded) {
					rowBox.appendChild(editor(row,kind));
					rowBox.appendChild(flag(row,'enabled','启用'+kindLabel[kind],null));
					rowBox.addEventListener('change',updateHeading);
					rowBox.querySelector('[role=switch]').addEventListener('click',updateHeading);
				}
				group.appendChild(rowBox);
			});
			return group;
		}

		function candidates(role) {
			return ctx.catalog.filter(function(n){return !!n.id;});
		}
        function switchCard(role) {
            var k=role+'_switch_',custom=get(main,k+'policy')==='custom';
            var c=box('ips-editor',line('自动切换控制','继承保留订阅策略；自定义只管理当前候选组，不扩大范围。',
                select(main,k+'policy','自动切换控制',{inherit:'继承订阅 / 核心策略',custom:'iProxy 自定义'},function(){draw();}),'ips-with-input'));
            if(!custom){c.appendChild(hint('继承模式使用「更新与检测」中的核心测速周期和容差。'));return c;}
            c.appendChild(flag(main,k+'timed','定时优选','定期选择更优且已测可用的节点。',true));
            if(on(main,k+'timed'))c.appendChild(box('ips-form',field('定时优选周期（秒）',integer(main,k+'interval','定时优选周期（秒）',30,3600),'仅在候选更优时切换。')));
            c.appendChild(flag(main,k+'latency','延迟超标切换','连续检测超过阈值后，寻找满足最小改善条件的候选。',true));
            if(on(main,k+'latency'))c.appendChild(box('ips-form',field('延迟阈值（ms）',integer(main,k+'ping','延迟阈值（ms）',1,5000)),field('连续超标次数',integer(main,k+'strikes','连续超标次数',1,10))));
            c.appendChild(flag(main,k+'fault','故障自动转移','连续实际 HTTPS 检测失败，才允许切换已测可用节点。',true));
            if(on(main,k+'fault'))c.appendChild(box('ips-form',field('连续失败次数',integer(main,k+'failures','连续失败次数',1,10),'故障可跳过普通冷却，但实际转移间隔至少 10 秒。')));
            c.appendChild(flag(main,k+'capacity','限额触发切换','需同时启用线路限额自动分流；仅在占用可归属时调度。'));
            c.appendChild(box('ips-form',field('当前线路检测间隔（秒）',integer(main,k+'probe','当前线路检测间隔（秒）',10,120)),
                field('切换冷却（秒）',integer(main,k+'cooldown','切换冷却（秒）',10,1800)),field('最小延迟改善（ms）',integer(main,k+'tolerance','最小延迟改善（ms）',0,1000))));
            c.appendChild(notice('具体单节点始终固定。自定义模式将指定策略组的有效叶节点作为候选，不再运行该组原生负载均衡或自动切换。延迟使用实际代理 HTTPS 请求，不是 ICMP Ping。'));
            return c;
        }
		function roleCard(role) {
			var enabled=role==='main'||on(main,role), title=roles[role], modeKey=role+'_mode', idKey=role+'_id';
			var fixed=get(main,modeKey)==='fixed', items=candidates(role);
			var sw=role==='main'?null:switchControl(main,role,'启用'+title,true);
			if (!enabled) return card(line(title,role==='pre'?'先连接前置节点，再由其连接主线路。':'主线路经此节点访问目标，可使用住宅 SOCKS5。',sw));
			var modes=box('ips-mode');
			['auto','fixed'].forEach(function(mode){
				var b=button(mode==='fixed'?'指定方案':'全局自动',function(){
					if (get(main,modeKey)===mode) return;
					if (role==='post') {delete main.post_match;legacyFixed=false;}
					set(main,modeKey,mode);draw();
				},'ips-choice',readonly);
				b.setAttribute('aria-pressed',String(get(main,modeKey)===mode));
				b.setAttribute('aria-label',title+' · '+b.textContent);
				modes.appendChild(b);
			});
			var tools=box('ips-tools',modes);
			var pick=button('选择节点',function(){ctx.pick(role);},'ip-btn',readonly);
			pick.setAttribute('aria-label','选择'+title+'节点');
			if (!fixed) tools.appendChild(pick);
			if (sw) tools.appendChild(sw);
			var section=card(line(title,(role==='post'?'落地策略 · ':'')+items.length+' 个候选节点',tools));
			if (fixed) {
				var id=get(main,idKey), old=role==='post' && !id && get(main,'post_match');
				var label=role==='post'?'落地方案':title+'方案';
				var placeholder=old?'名称匹配 · '+old:!items.length?'请先同步节点':role==='post'&&legacyFixed&&items.length===1?'沿用唯一节点 · '+items[0].name:'请选择'+label;
				var opts=[['',placeholder,true]];
				var missing=id && !items.some(function(n){return n.id===id;});
				if (missing) opts.push([id,'当前节点不在列表中，请重新同步',true]);
				var dupe=new Set(), seen=new Set(), ids=new Set(), repeated=new Set();
				function caption(n) {
					return [n.kind==='subscription'?'[订阅]':n.kind==='group'?'[策略组]':'[节点]',n.name,n.source!==n.name?n.source:'',(n.type||'').toUpperCase()].filter(Boolean).join(' · ');
				}
				items.forEach(function(n){
					var label=caption(n);
					if (seen.has(label)) dupe.add(label);
					if (ids.has(n.id)) repeated.add(n.id);
					seen.add(label);ids.add(n.id);
				});
				items.forEach(function(n){
					var info=caption(n);
					if (dupe.has(info)) info+=' · '+n.id.slice(0,6);
					if (repeated.has(n.id)) info+='（重复节点）';
					opts.push([n.id,info,repeated.has(n.id)]);
				});
				var ctrl=select(main,idKey,label,opts,function(){
					if (role==='post') {delete main.post_match;legacyFixed=false;}
					draw();
				});
				ctrl.appendChild(pick);
				var help=missing?'当前固定节点不在已同步的目录中。若节点已变更，请重新选择。':old?'当前按名称匹配。选择具体节点后会按节点标识精确匹配。':
					!items.length?'刚添加的订阅或节点需先保存，再同步节点。':'选择单节点时不会切换到其他资源；策略组按组内规则选路。';
				section.appendChild(box('ips-select',field(label,ctrl,help)));
			}
			section.appendChild(switchCard(role));
			return section;
		}
		function chain() {
			return box('ips-chain',header('代理链路',button('同步节点',function(){ctx.sync();},'ip-btn',readonly)),
				hint('客户端 → 前置（可选）→ 主线路 → 后置（可选）→ 目标。同步只读取已保存的订阅和独立节点。'),
				roleCard('pre'),roleCard('main'),roleCard('post'),
				notice('指定单节点可保持落地节点不变；指定策略组可能在组内切换出口。公网 IP 由服务商分配。'));
		}
		function limitRows() {
			return rows.filter(function(row){return row['.type']==='limit';});
		}
		function limitNode(row) {
			var matches=ctx.catalog.filter(function(n){return n.id===row.node_id&&(!n.kind||n.kind==='node');});
			return matches.length===1?matches[0]:null;
		}
		function limitHeading(row,heading) {
			var node=limitNode(row), active=on(row,'enabled'), desc=[];
			var title=node?node.name:row.label||(row.node_id?'节点 '+row.node_id.slice(0,8):'新限额');
			var inactive=false;
			var otherPin=false;
			var name=box('ips-name',tag('span','',title),
				node?badge('公共节点',!active):row.node_id?badge('未匹配',true):null,
				!active?badge('已停用',true):inactive?badge('该位置未启用',true):otherPin?badge('当前固定其他节点',true):null);
			if (node&&node.name!==node.source) desc.push(node.source);
			if (row.pool) desc.push('共享组 '+row.pool);
			if (+row.down_mbps>0) desc.push('↓ '+row.down_mbps+' Mbps');
			if (+row.up_mbps>0) desc.push('↑ '+row.up_mbps+' Mbps');
			if (+row.sessions>0) desc.push(row.sessions+' 会话');
			if (row.pool && !(+row.up_mbps>0||+row.down_mbps>0||+row.sessions>0)) desc.push('沿用组限额');
			heading.replaceChildren(name);
			if (desc.length) heading.appendChild(hint(desc.join('  ·  ')));
			if (!node && row.node_id) heading.appendChild(hint('目录中找不到唯一节点。请检查来源是否启用或重新选择节点。'));
		}
		function limitEditor(row) {
			var node=limitNode(row);
			// Filter fields remain in this dialog and are never written to UCI.
			if (row._source==null) row._source=node?node.source:'';
			function resetTarget(all) {
				if (all) delete row._source;
				delete row.node_id;delete row.label;draw();
			}
			var available=ctx.catalog.filter(function(n){return !n.kind||n.kind==='node';});
			var sources=Array.from(new Set(available.map(function(n){return n.source;}).filter(Boolean)));
			if (!sources.includes(row._source)) row._source='';
			var sourceOptions=[['','所有来源']].concat(sources.map(function(s){return [s,s];}));
			var matches=available.filter(function(n){return !row._source||n.source===row._source;});
			var opts=[['',matches.length?'选择节点或落地出口':'当前没有可选节点',true]];
			if (row.node_id&&!node) opts.push([row.node_id,(row.label||'已保存节点')+' · 未匹配',true]);
			var others=new Set(limitRows().filter(function(r){return row!==r;}).map(function(r){return r.node_id;}));
			var count=new Map(), names=new Map();
			ctx.catalog.forEach(function(n){count.set(n.id,(count.get(n.id)||0)+1);});
			function caption(n) {return [n.name,n.name===n.source?'':n.source,(n.type||'').toUpperCase()].filter(Boolean).join(' · ');}
			matches.forEach(function(n){var name=caption(n);names.set(name,(names.get(name)||0)+1);});
			matches.forEach(function(n){
				if (row.node_id===n.id&&!node) return;
				var name=caption(n), reason=count.get(n.id)>1?'重复节点':others.has(n.id)?'已有设置':'';
				if (names.get(name)>1) name+=' · '+n.id.slice(0,7);
				opts.push([n.id,name+(reason?'（'+reason+'）':''),!!reason]);
			});
			var pick=select(row,'node_id','限额节点',opts,function(){
				var selected=limitNode(row);
				if (selected) {
					var safe=selected.name.replace(/[\x00-\x1f\x7f-\x9f]/g,' ').trim();
					set(row,'label',/:\/\/|(?:password|token|key)=|:[^ ]+@/i.test(safe)?'':Array.from(safe).slice(0,64).join(''));
				}
				draw();
			});
			function amount(key,label,decimal) {
				var ctrl=input(row,key,label,'text','不限');
				ctrl.firstChild.inputMode=decimal?'decimal':'numeric';
				return field(label,ctrl);
			}
			return box('ips-form',
				field('订阅或独立节点',select(row,'_source','限额来源',sourceOptions,function(){resetTarget(false);})),
				field('限额节点',pick,'',true),
				box('ips-wide ips-rate',amount('down_mbps','下载上限（Mbps）',true),amount('up_mbps','上传上限（Mbps）',true),amount('sessions','并发会话上限')),
				box('ips-wide',hint('填 0 或留空表示不限。速率最多三位小数，会话数填整数。只统计经过对应代理节点的客户端逻辑连接，直连和系统旁路不计入节点限额。')),
				textField(row,'pool','共享组（可选）','例如 东京住宅 A','多个节点共用同一份额度时，为共用额度的成员填写相同组名。各项上限取组内最小正值。',true));
		}
		function limits() {
			return box('ips-limits',collection('limit','按服务商给出的上限填写，最多添加 128 条。在「网络拓扑」查看实际占用。'),
				tag('div','ips-caption','接近上限时的处理'),
				card(flag(main,'capacity_auto','自动分配新连接','自动优选时，优先使用有空余容量的可用节点。指定单节点保持原出口，已建立的会话不迁移。'),
					box('ips-form',
						field('触发阈值（%）',integer(main,'capacity_threshold','触发阈值',50,100),'50–100。会话数达到阈值，或速率连续两次达到阈值时判为繁忙。'),
						field('切换冷却（秒）',integer(main,'capacity_cooldown','切换冷却',10,1800),'10–1800，减少短时间内来回切换。'),
						field('预留会话数',integer(main,'capacity_reserve','预留会话数',0,1000),'0–1000，估算可用容量时扣除，至少保留 1 个可用会话。',true)),
					flag(main,'capacity_quiet','繁忙时减少额外探测','繁忙时减少 iProxy 的批量测速和流媒体检测，保留必要检测。启用本项且运行节点有会话上限时，核心会关闭 TCP 并发拨号。')),
				notice('限额用于调度和提醒，无法强制限速或限制连接总数。会话按核心可见连接估算，服务商的统计方式可能不同。'));
		}
		function validateLimits() {
			var list=limitRows(), seen=new Set(), pools=new Map();
			if (list.length>128) return fail('limits','node_id','最多添加 128 条限额。',list[128]);
			for (var row of list) {
				var node=limitNode(row), id=row.node_id, group=row.pool||'';
				if (row['.name']&&!on(row,'enabled')&&!id) continue;
				if (!/^[a-f0-9]{32}$/.test(id||'') || (!node&&!row['.name'])) return fail('limits','node_id','请选择已同步的唯一节点。',row);
				if (seen.has(id)) return fail('limits','node_id','这个节点已有设置，请编辑原有的限额。',row);
				seen.add(id);
				if (Array.from(group).length>32 || /[\x00-\x1f\x7f-\x9f]|:\/\//.test(group)) return fail('limits','pool','组名最长 32 个字符，请勿填写链接或控制字符。',row);
				for (var k of ['down_mbps','up_mbps']) {
					var v=get(row,k);
					if (v && (!/^\d{1,7}(?:\.\d{1,3})?$/.test(v)||+v>1000000)) return fail('limits',k,'速率应在 0–1000000 Mbps 之间，最多三位小数。',row);
				}
				if (row.sessions&&!number(row.sessions,0,1000000)) return fail('limits','sessions','会话上限须为 0–1000000 的整数。',row);
				if (!on(row,'enabled')) continue;
				var key=group?'g:'+group:'n:'+id;
				var p=pools.get(key)||{first:row,role:null,defined:false};
				if (+row.down_mbps>0 || +row.up_mbps>0 || +row.sessions>0) p.defined=true;
				pools.set(key,p);
			}
			for (var p of pools.values()) if (!p.defined) return fail('limits','down_mbps',p.first.pool?'共享组内至少有一个启用的成员需要填写正数上限。':'请至少填写一项大于 0 的限额。',p.first);
			return true;
		}
		function protection() {
			return flag(main,'kill_switch','无法连接时自动断网',on(main,'transparent')?
				'保护已接管的局域网设备，限制 IPv6 外网转发。指定直连的设备除外。':
				'当前关闭了透明代理，此项不会生效。');
		}
        function lanSelect(){
            var choices=Array.isArray(ctx.interfaces)?ctx.interfaces:[],current=get(main,'lan');
            if(!choices.length||ctx.manualLan)return box('ips-lan-picker',input(main,'lan','局域网入口设备','text','br-lan'),
                choices.length?button('使用接口列表',function(){ctx.manualLan=false;draw();},'ip-btn',readonly):hint('接口列表暂不可用，可手动输入。'));
            var search=tag('input','ips-input');search.type='search';search.placeholder='搜索设备名 / 类型 / IP';search.setAttribute('aria-label','搜索局域网接口');search.disabled=readonly;
            var sel=bind(tag('select','ips-input'),main,'lan','局域网入口设备');
            function refreshList(){
                var value=get(main,'lan'),q=String(search.value||'').toLowerCase().trim();
                sel.replaceChildren();
                var visible=choices.filter(function(x){return x.name===value||[x.name,x.kind,(x.ipv4||[]).join(' ')].join(' ').toLowerCase().includes(q);});
                if(value&&!visible.some(function(x){return x.name===value;})){var old=tag('option','',value+' · 当前设备未枚举');old.value=value;sel.appendChild(old);}
                visible.forEach(function(x){var opt=tag('option','',[x.name,x.kind,x.up?'UP':'DOWN',(x.ipv4||[]).join(' / ')].filter(Boolean).join(' · '));opt.value=x.name;sel.appendChild(opt);});
                sel.value=value;
            }
            search.addEventListener('input',refreshList);sel.addEventListener('change',function(){if(sel.value)set(main,'lan',sel.value);});refreshList();
            return box('ips-lan-picker',box('ips-control',search),box('ips-control',sel),button('手动输入',function(){ctx.manualLan=true;draw();},'ip-btn',readonly));
        }
		function basic() {
			return box('',header('常规设置'),
				card(flag(main,'enabled','iProxy 总开关','关闭总开关将解除断网保护。需要保留保护时，请只停止核心。'),
                    flag(main,'auto_exitip','连接成功后自动检测公网出口',on(main,'strict_exit')?'严格模式始终复检出口。此开关只影响普通模式。':'连接或换线后经代理查询多个公网 IP 服务。普通模式查到地址后停止定时查询，查询失败不会锁网。',true),
                    flag(main,'ipinfo_enabled','IPinfo.io 归属地信息','路由器经代理查询 IPinfo.io。若查询失败，显示同一地址的 IP.SB 信息。定位不影响放行，地图需手动加载。'),
                    flag(main,'strict_exit','严格出口确认','首次使用、出口变化或无法核实地址时暂停受管设备联网。在首页「公网出口」核对新旧地址，点击「确认本次放行」。地址不明时请点「检测 IP / DNS」重试。',true),
                    on(main,'strict_exit')?line('严格出口复检间隔','已确认后仍按此周期核对公网出口。间隔越长，发现出口变化可能越晚。',select(main,'strict_interval','严格出口复检间隔',[[0,'沿用失败重试间隔（兼容旧配置）'],[60,'1 分钟'],[120,'2 分钟'],[300,'5 分钟'],[600,'10 分钟'],[900,'15 分钟']]),'ips-with-input'):null,
                    flag(main,'confirm_retry','短暂故障时再检测一次','仅当线路已放行时，健康检查或严格出口复检失败可短暂保留连接并复试一次。检测到地址变化立即锁定。关闭后首次失败即按保护策略处理。'),
                    on(main,'auto_exitip')&&!on(main,'strict_exit')?flag(main,'exit_retry','公网出口检测失败自动重试','仅在查询失败后重试。成功、停止或换线后结束本轮重试。',true):null,
                    (on(main,'auto_exitip')&&on(main,'exit_retry')||on(main,'strict_exit'))?line('公网出口失败重试间隔',on(main,'strict_exit')?'无法确认时保持锁定并重试，重新查到已确认地址且链路正常后自动放行。':'查询成功后不再重试。',select(main,'exit_retry_seconds','公网出口失败重试间隔',[[15,'15 秒'],[30,'30 秒'],[60,'60 秒'],[120,'2 分钟'],[300,'5 分钟']]),'ips-with-input'):null,
					flag(main,'transparent','透明代理','接管下方局域网入口的 IPv4 流量。关闭后仅提供已启用的 SOCKS5 入口。',true),
					protection(),
                    line('断网方式','选择性模式仅保留原有设备直连例外和已启用且满足条件的 IPv4 防火墙快速路径；核心直连、未知流量和普通 DNS 仍锁定。',select(main,'kill_mode','断网方式',[['global','全局断网（兼容原行为）'],['selective','选择性断网（内核快速路径）']]),'ips-with-input'),
					line('局域网入口设备','从系统设备中选择；请确认该设备实际接收客户端流量。',lanSelect(),'ips-with-input')),
                card(line('最终出口检测策略','所有服务通过当前代理，首个有效公网 IP 获胜；已返回的不同地址触发冲突。',select(main,'exit_strategy','最终出口检测策略',[['adaptive','智能竞速'],['parallel','并行竞速'],['serial','顺序检测']]),'ips-with-input'),
                    line('最大并发检测数','单会话或容量受限线路自动降级。',integer(main,'exit_workers','最大并发检测数',1,6),'ips-with-input'),
                    line('单次超时（秒）','整轮最多 20 秒，严格出口有效期不延长。',integer(main,'exit_timeout','单次超时',3,20),'ips-with-input'),
                    line('每服务每小时请求上限','进程内滚动计数；不代表第三方官方配额。',integer(main,'exit_hourly_limit','每服务每小时请求上限',1,3600),'ips-with-input'),
                    ...Object.keys(exitSources).map(function(k){return flag(main,'exit_source_'+k,exitSources[k],'允许作为公网 IP 检测服务。');})),
                card(flag(main,'lan_access','允许局域网 IPv4 访问','仅放行已确认的内部网段，仍遵循系统防火墙及设备禁止规则。',true),
                    on(main,'lan_access')?flag(main,'lan_auto','自动识别本地网段','仅使用所选 LAN 设备实际直连的 RFC1918 IPv4 路由。'):null,
                    on(main,'lan_access')?flag(main,'lan_lock_access','断网锁定时保留局域网访问','锁定期间仍允许已确认内部 IPv4 服务，普通 DNS 不回退直连。'):null,
                    on(main,'lan_access')?field('自定义允许的内部网段',input(main,'lan_networks','自定义内部网段','list','192.168.10.0/24'),'每行一个规范 IPv4 CIDR，仅当系统存在对应非默认路由时生效；不接受公网网段。',true):null,
                    notice('不修改原有路由或防火墙区域权限；未接管流量、同网段二层通信不受控制。此版只增加 IPv4 地址访问，不放开内部递归 DNS。')),
				ctx.status?.lan_suggestion&&ctx.status.lan_suggestion!==get(main,'lan')?notice('系统报告的 LAN 设备为 '+ctx.status.lan_suggestion+'。请核对当前接管入口，确认后再修改。'):null,
				notice('请确认客户端实际经过此入口。其他 VLAN 和未接管的网段不受保护。启用前请停用其他透明代理，并关闭软硬件流量分载（网络加速）。'),
				!on(main,'transparent')&&!on(main,'socks_lan')?notice('当前没有可用入口，请在 SOCKS5 中开启局域网接入或启用透明代理。'):null);
		}
		function socks() {
			var lan=on(main,'socks_lan');
			return box('',collection('node','可用作前置、主线路或后置。若服务器无需认证，请将用户名与密码都留空。'),
				card(flag(main,'socks_lan','局域网 SOCKS5 入口','仅支持 TCP。请使用路由器局域网地址，建议选择远端解析（socks5h）。',true),
					lan?box('ips-form',
						field('入口端口',integer(main,'socks_port','入口端口',1024,65535),'1024–65535，保留端口 17530–17535。',true),
						textField(main,'socks_user','入口用户名','必填'),
						textField(main,'socks_pass','入口密码','至少 8 个字符',null,false,true)):null),
				lan?notice('SOCKS5 本身不加密认证信息。透明代理开启时，仅“按全局分流”的设备可使用此入口。'):null);
		}
		function clients() {
			return box('',header('设备分流'),
				card(line('未匹配设备的策略','按顺序匹配设备，首条命中即生效。',select(main,'device_default','未匹配设备的策略',actions),'ips-with-input')),
				!on(main,'transparent')?notice('当前关闭了透明代理，设备规则暂不生效。'):null,
				collection('client','最多启用 128 条规则。使用 ↑ ↓ 调整顺序。强制中转忽略区域绕过和直连域名，仍受域名黑白名单约束。'),
				notice('直连设备绕过代理、域名规则和断网保护。只有按 MAC 指定直连才允许 IPv6 外网转发。禁止外网仍可访问路由器管理界面。'));
		}
		function domainField(key,label,help,wide) {
			return field(label,input(main,key,label,'list','example.com'),help,wide);
		}
		function domains() {
			return box('',header('域名黑白名单'),
				hint('每行一个域名，包含其子域名。请省略协议、通配符、端口和路径。中文域名请先转为 Punycode。'),
				card(flag(main,'domain_whitelist','仅允许白名单域名','仅允许下方中转域名与直连域名，拒绝其余连接。指定整机直连时不生效。'),
					box('ips-form',domainField('block_domains','域名黑名单','优先拒绝命中的域名。',true),
						domainField('proxy_domains','中转域名','优先于流媒体专线、直连与区域绕过。'),
						domainField('bypass_domains','直连域名','强制中转设备仍通过代理链路访问。'))),
				notice('只让登记域名直连时，请填写直连域名，关闭“仅允许白名单域名”和“区域绕过”，并将设备策略设为“按全局分流”。其他未被拒绝的域名将走中转。'));
		}
		function policy() {
			var dns=input(main,'dns','出口 DNS（DoH）','text',defaults.dns);
			return box('',header('分流与 DNS'),
                card(box('ips-form',
                    textField(main,'bootstrap_dns','引导 DNS（留空自动）','192.168.0.1','读取系统上游 DNS；没有记录时尝试默认网关候选。支持 IPv4、TCP、DoH、DoT。',true),
                    textField(main,'bootstrap_fallback','备用引导 DNS','可选','不回退到客户端的出口 DNS。',true),
                    textField(main,'node_dns','节点 DNS（留空继承引导）','192.168.0.1','仅解析代理节点服务器域名，独立于客户端查询。',true),
                    textField(main,'node_dns_fallback','备用节点 DNS','可选','支持 IPv4、tcp://IPv4、https://IPv4/dns-query、tls://IPv4。',true)),
                    notice('自动引导不会使用本机或回环 DNS；加密 DNS 必须通过证书校验。自动检测不一定能识别所有环境，旁路由可手动指定上级网关。')),
				card(box('ips-form',field('出口 DNS（DoH）',dns,'普通 DNS 请求通过最终出口。请填写使用 IPv4 地址的 HTTPS DoH 链接。',true),
					textField(main,'dns_fallback','备用出口 DNS（可选）','https://9.9.9.9/dns-query','同样通过最终出口，请使用 IPv4 地址的 HTTPS DoH 链接。',true),
                    flag(main,'dns_fallback_auto','自动备用出口 DNS','仅未配置备用时使用另一独立 DoH 服务，仍经最终代理。')),
                    notice('受管客户端 DNS 不允许因解析失败自动回退到直连；此约束不受优化策略控制。引导与节点解析独立，直连设备与应用内 DNS 另有边界。')),
                card(
                    line('防止 DNS 回退直连','受管普通 DNS 始终绑定最终代理组。',badge('始终开启')),
                    flag(main,'dns_optimize','解析速度优化','启用原生 Mihomo DNS 缓存配置；连接复用由内核管理。',true),
                    on(main,'dns_optimize')?line('优化倾向','平衡：LRU / 4096；速度：ARC / 8192；稳定：LRU / 8192（较大缓存、内核原生过期刷新）。不保证所有负载均提速。',select(main,'dns_quality_mode','优化倾向',{balanced:'综合平衡',speed:'解析速度优先',stable:'解析稳定性优先'}),'ips-with-input'):null,
                    line('DNS 缓存容量','使用核心原生 TTL 与缓存算法。自动值随优化倾向变化；手动容量仅覆盖大小。',select(main,'dns_cache_size','DNS 缓存容量',{auto:'自动（按优化倾向）',1024:'1,024',2048:'2,048',4096:'4,096',8192:'8,192',16384:'16,384',32768:'32,768'}),'ips-with-input'),
                    flag(main,'dns_consistency','DNS 行为一致性检测','核对出口 DNS 配置绑定，展示真实延迟和外部递归解析器观测。不会改变 DNS 路径或伪造时序。'),
                    notice('质量统计复用健康探测，不代表全部客户端请求。缓存命中率没有可靠计数时显示未知。检测不能证明所有应用均无 DNS 泄漏，也不预测第三方代理识别结果。')),
                card(
					flag(main,'sniff','域名嗅探','从可见的 HTTP、TLS 和 QUIC 握手中提取域名，辅助规则匹配。'),
					line('区域绕过','匹配区域的目标将看到本地公网地址。',select(main,'region','区域绕过',
						{none:'关闭',CN:'中国大陆',HK:'香港',TW:'台湾',JP:'日本',SG:'新加坡',US:'美国'}),'ips-with-input'),
                    line('区域匹配方式','大陆域名及 IP 联合分流，或选择防火墙快速路径。',select(main,'region_mode','区域匹配方式',
                        {combined:'域名 + IP（大陆）',ip:'仅 GeoIP',fast:'大陆 IPv4 防火墙快速路径'}),'ips-with-input'),
                    flag(main,'region_update','自动更新区域规则','通过当前最终出口获取 MetaCubeX 官方 MRS，失败继续使用缓存或内置种子。',true),
                    on(main,'region_update')?field('区域更新周期（小时）',integer(main,'region_hours','区域更新周期（小时）',6,168)):null,
                    notice('防火墙快速路径仅支持中国大陆 IPv4，使用固定 IP 快照。存在强制中转域名、阻断域名、仅白名单或流媒体专线时自动回退核心分流，避免覆盖优先规则。普通客户端 DNS 仍经代理出口。')),
				notice('订阅更新和代理节点域名的引导解析需要单独联网。应用内自定义的加密 DNS 可能不受此设置控制。'));
		}
		function protect() {
			return box('',header('连接保护'),card(protection(),
				flag(main,'block_stun','阻止常见 STUN 端口','限制 3478–3481、5349、19302–19309，可能影响视频会议、语音和游戏。'),
				flag(main,'block_dot','阻止标准 DoT / DoQ 端口','限制 TCP 和 UDP 853。通过 HTTPS 的加密 DNS 仍可能生效。'),
				flag(main,'block_quic','阻止 UDP 443','部分客户端将回落至 TCP，可能影响依赖 QUIC 的应用。')),
				notice('关闭总开关会解除断网保护。请确认透明代理处于启用状态，且设备使用受管入口。端口限制无法保证代理不会被识别。'));
		}
		function media() {
			var enabled=on(main,'stream');
			return box('',header('流媒体专线'),card(
				flag(main,'stream','启用流媒体专线','为匹配的域名优先分配指定出口。',true),
				enabled?box('ips-form',
					textField(main,'stream_filter','最终出口筛选（可选）','JP|日本|东京','按正则表达式筛选最后一段节点。固定出口时请留空或确保能匹配该节点。',true),
					domainField('stream_domains','流媒体域名','每行一个域名后缀。填写后替换内置列表，留空使用 Netflix、Disney+、YouTube、Hulu、Max 和 Prime Video 等内置域名。',true)):null,
				enabled?flag(main,'stream_check','Netflix 解锁检测','根据检测结果优先使用可用出口。'):null),
				notice('平台限制、账号和出口 IP 都会影响实际播放权限。检测结果仅供参考。'));
		}
		function checks() {
			return box('',header('更新与线路检测'),
				card(flag(main,'auto_update','自动更新订阅','按下方周期同步所有已启用的订阅。',true),
					(on(main,'auto_update')||!number(get(main,'update_hours'),1,720))?line('更新周期（小时）','1–720 小时。',integer(main,'update_hours','更新周期（小时）',1,720),'ips-with-input'):null,
					box('ips-form',textField(main,'test_url','检测地址',defaults.test_url,'请使用预期返回 HTTP 204 的 HTTPS 地址。',true),
						textField(main,'test_fallback','自定义备用检测地址（可选）','https://…','主检测失败时经同一出口检测。留空使用下方自动备用策略。',true),
                        flag(main,'test_fallback_auto','自动备用检测站','未填写自定义备用时，默认使用 Cloudflare HTTPS 204（主站为该地址时使用 Google）。两个站均失败仍按断网保护处理；证书错误不回退。'),
						textField(main,'dns_test_host','DNS 检测域名',defaults.dns_test_host,'只填域名，不含协议和路径。'),
                        field('核心日志级别',select(main,'log_level','核心日志级别',{error:'错误',warning:'警告',info:'信息',debug:'调试'}),'仅影响核心诊断日志；调试日志较多。',true),
						field('检测超时（秒）',integer(main,'test_timeout','检测超时（秒）',3,12),'3–12 秒。'),
                        field('手动测速并发数',integer(main,'probe_workers','手动测速并发数',1,16),'默认 8，1–16 个运行实例并发。会话限额可能降低并发。'),
                        field('节点测速超时（秒）',integer(main,'probe_timeout','节点测速超时（秒）',5,30),'默认 15 秒；与出口检测超时独立。'),
						field('线路检测周期（秒）',integer(main,'interval','线路检测周期（秒）',30,3600),'30–3600 秒。节点较多时建议至少 300 秒。'),
						field('切换容差（毫秒）',integer(main,'tolerance','切换容差（毫秒）',0,1000),'0–1000 毫秒。增大容差可减少频繁切换。'))),
				card(flag(main,'unified_delay','统一延迟','统一不同协议的测速口径，便于比较。实际握手耗时不变。'),
					flag(main,'tcp_concurrent','TCP 并发连接','并发尝试多个地址。启用「繁忙时减少额外探测」且运行节点有会话上限时，此项暂停生效。')));
		}
		var pages={basic:basic,sources:function(){
			return collection('source','支持多份 Clash YAML 节点及显式策略组、URI 订阅。资源不绑定位置；在代理链路中选择。');
		},socks:socks,chain:chain,limits:limits,clients:clients,domains:domains,policy:policy,protection:protect,media:media,checks:checks};

		function draw(reset) {
			var offset=reset?0:pane.scrollTop;
			navButtons[current].setAttribute('aria-pressed','true');
			Object.keys(navButtons).forEach(function(t){
				if (t!==current) navButtons[t].setAttribute('aria-pressed','false');
			});
			fieldMap=[];
			pane.textContent='';
			pane.appendChild(pages[current]());
			pane.scrollTop=offset;
			if (error) {
				var el=null;
				for (var j=0;j<fieldMap.length;j++)
					if (fieldMap[j].row===error.row && fieldMap[j].key===error.key) el=fieldMap[j].el;
				var msg=tag('div','ips-bad',error.message);
				msg.setAttribute('role','alert');
				if (el) {
					el.setAttribute('aria-invalid','true');
					var parent=el.closest('.ips-field, .ips-line');
					if (parent && parent.classList.contains('ips-line')) parent.parentNode.insertBefore(msg,parent.nextSibling);
					else if (parent) parent.appendChild(msg);
					else pane.insertBefore(msg,pane.firstChild);
					el.focus({preventScroll:true});
					reveal(el);
				} else {
					pane.insertBefore(msg,pane.firstChild);
					pane.scrollTop=0;
				}
			}
		}
		function activate(tab) {
			current=tab;ctx.tab=tab;
			clearError();
			draw(true);
			if (nav.scrollWidth>nav.clientWidth)
				nav.scrollLeft=navButtons[tab].offsetLeft-nav.firstChild.offsetLeft-12;
		}
		function fail(tab,key,message,row) {
			row=row||main;
			if (row!==main) opened[row['.type']]=row;
			activate(tab);
			error={key:key,row:row,message:message};
			draw(true);
			return false;
		}
		function validate() {
			if (readonly) return false;
			clearError();
			function m(key) {return get(main,key);}
            var issue=strictIssue(main,ctx.catalog);
            if(issue)return fail(issue.tab,issue.key,issue.message);
			if (!['global','selective'].includes(m('kill_mode')))return fail('basic','kill_mode','请选择断网方式。');
            if (!['adaptive','parallel','serial'].includes(m('exit_strategy')))return fail('basic','exit_strategy','请选择检测策略。');
            for(var [k,lo,hi] of [['exit_workers',1,6],['exit_timeout',3,20],['exit_hourly_limit',1,3600]])if(!number(m(k),lo,hi))return fail('basic',k,'检测参数超出范围。');
            if(!Object.keys(exitSources).some(k=>m('exit_source_'+k)==='1'))return fail('basic','exit_source_ipify','至少启用一个检测服务。');
            if (!['15','30','60','120','300'].includes(m('exit_retry_seconds')))return fail('basic','exit_retry_seconds','请选择有效的公网出口重试间隔。');
            if (!['0','60','120','300','600','900'].includes(m('strict_interval')))return fail('basic','strict_interval','请选择有效的严格出口复检间隔。');
            var lanNetworks=entries(main.lan_networks);
            if(lanNetworks.length>64||lanNetworks.some(function(v){
                var q=String(v).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
                if(!q)return true;var a=q.slice(1,5).map(Number),n=Number(q[5]);
                if(a.some(function(x){return x>255;})||n>32)return true;
                var min=a[0]===10?8:a[0]===172&&a[1]>=16&&a[1]<=31?12:a[0]===192&&a[1]===168?16:33;
                var value=a.reduce(function(x,y){return x*256+y;},0);
                return n<min||value%Math.pow(2,32-n)!==0;
            }))return fail('basic','lan_networks','请输入最多 64 个规范的 RFC1918 IPv4 网段。');
			if (!/^[A-Za-z0-9_.-]{1,15}$/.test(m('lan')) || ['lo','.','..'].indexOf(m('lan'))!==-1)
				return fail('basic','lan','请填写有效的局域网设备名，最多 15 个字符。');
            for(var key of ['bootstrap_dns','bootstrap_fallback','node_dns','node_dns_fallback'])if(!bootstrapDNS(m(key)))return fail('policy',key,'请填写 IPv4 DNS 地址或 IPv4 形式的 TCP / DoH / DoT 端点，或留空。');
			if (!https(m('dns'),true)) return fail('policy','dns','请使用 IPv4 地址指定 HTTPS DoH 服务器，并包含路径。');
			if (m('dns_fallback')&&!https(m('dns_fallback'),true)) return fail('policy','dns_fallback','备用 DNS 应为 IPv4 地址的 HTTPS DoH 链接，或留空。');
            if (!['auto','1024','2048','4096','8192','16384','32768'].includes(m('dns_cache_size')))return fail('policy','dns_cache_size','请选择有效的 DNS 缓存容量。');
            if (!['balanced','speed','stable'].includes(m('dns_quality_mode'))) return fail('policy','dns_quality_mode','请选择有效的 DNS 优化倾向。');
			if (!https(m('test_url'))) return fail('checks','test_url','请填写完整 HTTPS 地址，不含用户信息、空格或 # 片段。');
			if (m('test_fallback')&&!https(m('test_fallback'))) return fail('checks','test_fallback','请填写有效的 HTTPS 地址，或留空。');
			if (!domain(m('dns_test_host')) || !m('dns_test_host').includes('.') || /^[.0-9]+$|^\.|\.$/.test(m('dns_test_host'))) return fail('checks','dns_test_host','请填写有效的 DNS 检测域名。');
			if (!number(m('probe_timeout'),5,30)) return fail('checks','probe_timeout','节点测速超时须为 5–30 秒。');
            if (!number(m('probe_workers'),1,16)) return fail('checks','probe_workers','并发数须为 1–16 的整数。');
            if (!number(m('test_timeout'),3,12)) return fail('checks','test_timeout','超时须为 3–12 的整数。');
			if (!number(m('capacity_threshold'),50,100)) return fail('limits','capacity_threshold','触发阈值须为 50–100 的整数。');
			if (!number(m('capacity_cooldown'),10,1800)) return fail('limits','capacity_cooldown','切换冷却须为 10–1800 的整数。');
			if (!number(m('capacity_reserve'),0,1000)) return fail('limits','capacity_reserve','预留会话须为 0–1000 的整数。');
			if (!validateLimits()) return false;
            if(!number(m('region_hours'),6,168))return fail('policy','region_hours','区域更新周期须为 6–168 小时。');
            for(var r of ['pre','main','post'])if(m(r+'_switch_policy')==='custom'){
                var ranges={interval:[30,3600],ping:[1,5000],failures:[1,10],cooldown:[10,1800],tolerance:[0,1000],probe:[10,120],strikes:[1,10]};
                for(var k of Object.keys(ranges))if(!number(m(r+'_switch_'+k),ranges[k][0],ranges[k][1]))return fail('chain',r+'_switch_'+k,'请检查 '+roles[r]+' 自动切换参数范围。');
            }
			if (!number(m('interval'),30,3600)) return fail('checks','interval','检测周期须为 30–3600 的整数。');
			if (!number(m('tolerance'),0,1000)) return fail('checks','tolerance','切换容差须为 0–1000 的整数。');
			if (!number(m('update_hours'),1,720)) return fail('checks','update_hours','更新周期须为 1–720 的整数。');
			if (on(main,'socks_lan')) {
				if (!number(m('socks_port'),1024,65535)||number(m('socks_port'),17530,17535))
					return fail('socks','socks_port','端口须为 1024–65535，且不能使用 17530–17535。');
				if (!m('socks_user') || bytes(m('socks_user'))>255)
					return fail('socks','socks_user','请填写用户名，最长 255 字节。');
				if (Array.from(m('socks_pass')).length<8 || bytes(m('socks_pass'))>255)
					return fail('socks','socks_pass','密码至少 8 个字符，最长 255 字节。');
			}
			var ids=new Set(), domainsToCheck=['bypass_domains','proxy_domains','block_domains'];
			if (on(main,'stream')) {
				domainsToCheck.push('stream_domains');
				if (Array.from(m('stream_filter')).length>255) return fail('media','stream_filter','筛选表达式最长 255 个字符。');
			}
			for (var j=0;j<domainsToCheck.length;j++) {
				var k=domainsToCheck[j];
				if (!entries(main[k]).every(domain))
					return fail(k==='stream_domains'?'media':'domains',k,'只能填写域名后缀，不含协议、通配符、端口或路径。');
			}
			var n=entries(main.bypass_domains).length+entries(main.proxy_domains).length;
			if (n>256) return fail('domains','proxy_domains','中转域名和直连域名合计最多 256 个。');
			if (on(main,'domain_whitelist') && !n) return fail('domains','proxy_domains','启用白名单前，请至少添加一个中转或直连域名。');
			for (var i=0;i<rows.length;i++) {
				var row=rows[i], kind=row['.type'], id=get(row,'id').toLowerCase();
				if (!on(row,'enabled')) continue;
				if (kind==='client') {
					if (!ipv4(id) && !/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(id))
						return fail('clients','id','请填写单个 IPv4 地址或以冒号分隔的 MAC 地址。',row);
					if (ids.has(id)) return fail('clients','id','此设备已有启用的规则。',row);
					ids.add(id);
					if (ids.size>128) return fail('clients','id','最多可同时启用 128 条设备规则。',row);
				} else if (kind==='source') {
					if (!https(get(row,'url'))) return fail('sources','url','请输入完整 HTTPS 地址，不含用户信息、空格或 # 片段。',row);
					if (Array.from(get(row,'filter')).length>255) return fail('sources','filter','筛选表达式最长 255 个字符。',row);
				} else if (kind==='node') {
					if (!host(get(row,'server'))) return fail('socks','server','请输入有效的 IP 地址或域名。',row);
					if (!number(get(row,'port'),1,65535)) return fail('socks','port','端口须为 1–65535 的整数。',row);
					if (!!row.username!==!!row.password) return fail('socks',row.username?'password':'username','用户名和密码必须成对填写，或同时留空。',row);
				}
			}
			for (var r=0;r<3;r++) {
				var role=['pre','main','post'][r], key=role+'_id';
				if ((role!=='main'&&!on(main,role)) || m(role+'_mode')!=='fixed') continue;
				if (role==='post' && (m('post_match') || (legacyFixed && candidates(role).length<=1))) continue;
				if (!m(key)) return fail('chain',key,'请在列表中选择'+roles[role]+'方案。新订阅请先保存并同步。');
			}
			return true;
		}

		Object.keys(tabs).forEach(function(t) {
			var b=button(tabs[t][0],function(){activate(t);},'ips-tab');
			b.insertBefore(icon(tabs[t][1]),b.firstChild);
			navButtons[t]=b;nav.appendChild(b);
		});
		if (ctx.add && !readonly) addRow(ctx.add);
		else if (rows[ctx.editIndex] && kindTab[rows[ctx.editIndex]['.type']]) {
			var row=rows[ctx.editIndex];
			opened[row['.type']]=row;
			current=kindTab[row['.type']];
		}
		activate(current);
		window.requestAnimationFrame(function(){
			if (!root.isConnected) return;
			if (nav.scrollWidth>nav.clientWidth)
				nav.scrollLeft=navButtons[current].offsetLeft-nav.firstChild.offsetLeft-12;
			if (ctx.add || rows[ctx.editIndex]) focusEditor();
		});
		return {node:root,validate:validate,refresh:function(){
			clearError();draw();
		}};
	}
});
