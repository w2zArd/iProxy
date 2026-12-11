'use strict';
'require baseclass';

/* No requests here. Inputs belong to a single manual observation of our own path. */
function clientHints(){
    var os='',zone='';
    try{
        var n=navigator,platform=(n.userAgentData?.platform||'')+' '+(n.platform||'')+' '+(n.userAgent||'');
        if(/iPhone|iPod|iPad/i.test(platform)||(/MacIntel/.test(platform)&&n.maxTouchPoints>1))os='iOS';
        else if(/Android/i.test(platform))os='Android';
        else if(/Win32|Win64|Windows/i.test(platform))os='Windows';
        else if(/Macintosh|macOS|MacIntel|Mac OS/i.test(platform))os='macOS';
        else if(/Linux|CrOS|Chrome OS/i.test(platform))os='Linux';
        else if(/FreeBSD/i.test(platform))os='FreeBSD';
        else if(/OpenBSD/i.test(platform))os='OpenBSD';
        else if(/NetBSD/i.test(platform))os='NetBSD';
    }catch(_){}
    try{zone=Intl.DateTimeFormat().resolvedOptions().timeZone||'';}catch(_){}
    return {os:os,zone:zone};
}
function family(os){
    if(['macOS','iOS'].includes(os))return 'Darwin';
    if(['Android','Linux','ChromeOS'].includes(os))return 'Linux';
    return ['Windows','FreeBSD','OpenBSD','NetBSD'].includes(os)?os:'';
}
function wallTime(zone,instant){
    if(typeof zone!=='string'||!zone||zone.length>64)return null;
    try{
        return new Intl.DateTimeFormat('en-GB',{timeZone:zone,year:'numeric',month:'2-digit',
            day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(instant);
    }catch(_){return null;}
}
function address(s){
    if(typeof s!=='string'||s.length>45)return '';
    if(s.indexOf(':')>=0&&/^[a-f0-9:.]+$/i.test(s)){
        try{return new URL('https://['+s+']/').hostname.slice(1,-1);}catch(_){return '';}
    }
    var a=s.split('.');
    return a.length===4&&a.every(function(v){return /^(0|[1-9]\d{0,2})$/.test(v)&&+v<256;})?s:'';
}
function observed(v){return v?.ok===true?address(v.ip):'';}
function validTime(n){return Number.isFinite(n)&&n>0&&n<=120000;}
function ms(n){return Math.round(n*100)/100+' ms';}
function mss(n){return Number.isInteger(n)&&n>0&&n<=65535?n+' B':'';}
function evaluate(input,now){
    var ip=input.report||{},tcp=input.stack||{},tm=input.timing||{},local=input.client||{};
    var ip1=observed(ip),ip2=observed(tcp),ip3=observed(tm),browser=address(input.browser);
    var anchor=ip1||ip2||ip3,stackOK=!!ip2&&ip2===anchor,timeOK=!!ip3&&ip3===anchor;
    var mismatch=!!((ip2&&!stackOK)||(ip3&&!timeOK)),same=!!anchor&&browser===anchor;
    var rows=[],pass=0,warn=0;
    function add(id,title,weight,ok,detail,help,source){
        if(ok===true)pass+=weight;
        if(ok===false)warn+=weight;
        rows.push({id:id,title:title,weight:weight,state:ok===true?'pass':ok===false?'warn':'unknown',
            detail:detail,help:help,source:source});
    }
    var flags=['vpn','proxy','tor'],labels=['VPN','Proxy','Tor'];
    var hits=labels.filter(function(s,i){return !!ip1&&ip[flags[i]]===true;});
    var clean=!!ip1&&flags.every(function(k){return ip[k]===false;});
    add('risk','IP 标签',30,hits.length?false:clean?true:null,
        hits.length?'数据库标记为 '+hits.join('、'):clean?'三项均未标记 VPN、Proxy 或 Tor':'查询失败或分类字段不完整',
        hits.length?'向运营商核实地址用途与共享情况。若标签有误，可向数据提供方申请更正。':
        clean?'不同数据库的更新周期不同。遇到误判时，可对照 IPinfo 的记录。':'稍后重试，或手动核对 IPinfo 的隐私分类。','IPQuery');
    var hosted=ip1&&typeof ip.hosting==='boolean'?!ip.hosting:null;
    add('hosting','机房网段',10,hosted,
        hosted===null?'未取得网络类型':hosted?'未标记为数据中心':'出口被标记为数据中心',
        '网络类型只是线索。向服务商核对实际用途，不能据此认定为家庭宽带或代理。','IPQuery');
    var comparable=!!(ip1&&browser&&browser.includes(':')===ip1.includes(':'));
    add('exit','出口一致性',15,comparable?same:null,
        !ip1?'未取得核心侧地址':!browser?'浏览器侧查询失败':!comparable?'IPv4 与 IPv6 无法直接比较':
        same?'两端访问同一查询站时的公网地址相同':'浏览器和核心访问同一查询站时的公网地址不同',
        !browser?'检查浏览器网络和跨域限制。无法读取结果时请稍后重试。':
        '核对当前设备的网关、IPv6 和分流规则。直连例外、多出口和轮换地址都可能产生差异。','IPQuery · 两端');
    var evidence=stackOK&&family(tcp.os)?'出口推测 '+tcp.os:'出口系统未知';
    var diff='查询站看到另一公网地址，已排除该样本';
    var pair=!!(stackOK&&same&&family(local.os)&&family(tcp.os));
    add('os','操作系统',20,pair?family(local.os)===family(tcp.os):null,
        ip2&&!stackOK?diff:'浏览器 '+(local.os||'未知')+' · '+evidence+(pair?'':!same?' · 未确认同一出口':' · 无法比较系统族'),
        '核对当前浏览器所在设备与落地机的实际系统。中转可能由落地机建立 TCP 连接，网络栈推测不能确认远端系统版本。','incolumitas · 本机');
    var measured=timeOK&&validTime(tm.tcp)&&validTime(tm.tls),timed=measured&&typeof tm.suspected==='boolean';
    var delta=measured?'TCP '+ms(tm.tcp)+' · TLS '+ms(tm.tls)+' · 相差 '+ms(Math.abs(tm.tls-tm.tcp)):'握手数据不完整';
    add('time','握手时延',20,timed?!tm.suspected:null,
        ip3&&!timeOK?diff:delta+(timed?tm.suspected?' · 站点提示疑似中转':' · 站点未提示中转':' · 缺少有效判定'),
        '这是路由器发起的 HTTPS 样本。暂停 P2P 或大流量下载后复测，在「网络拓扑」对照多次延迟。拥塞也会造成差异。','tls.peet.ws');
    var t=now||new Date(),a=wallTime(local.zone,t),b=ip1?wallTime(ip.zone,t):null;
    add('zone','时区',5,same&&a&&b?a===b:null,
        !same?'未确认浏览器与检测出口一致':!a||!b?'缺少有效时区':local.zone+' / '+ip.zone+' · 当前偏移'+(a===b?'相同':'不同'),
        '检查设备的自动时区与位置设置。出差、夏令时和 IP 定位误差均可能影响结果。','IPQuery · 本机');
    var sizes=[];
    if(stackOK&&mss(tcp.mss))sizes.push('incolumitas '+mss(tcp.mss));
    if(timeOK&&mss(tm.mss))sizes.push('tls.peet.ws '+mss(tm.mss));
    var ranks={warn:0,unknown:1,pass:2};
    rows.sort(function(a,b){return ranks[a.state]-ranks[b.state]||b.weight-a.weight;});
    return {score:pass+warn?pass:null,coverage:pass+warn,unknown:100-pass-warn,risk:warn,rows:rows,
        mismatch:mismatch,mss:sizes.join(' · ')||'未取得同一出口的有效样本'};
}
return baseclass.extend({clientHints:clientHints,evaluate:evaluate,address:address});
