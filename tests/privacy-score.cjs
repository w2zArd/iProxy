/* Exercise the actual LuCI calculation module with synthetic observations.
 * No DOM, network, online accounts or browser permissions are used. */
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const code = require('node:fs').readFileSync(
  path.join(__dirname, '../root/www/luci-static/resources/iproxy/privacy.js'), 'utf8');
const base = {extend: x => x};
const privacy = new Function('baseclass', code)(base);
const v4 = '192.0.2.10', other = '198.51.100.20', v6 = '2001:db8::11';
const winter = new Date('2026-01-10T08:30:00Z'), summer = new Date('2026-07-10T08:30:00Z');
const weights = {risk:30, hosting:10, exit:15, os:20, time:20, zone:5};
let observations = 0;

function sample(ip = v4) {
  return {
    browser: ip, client: {os:'macOS', zone:'Asia/Shanghai'},
    report: {ok:true, ip, vpn:false, proxy:false, tor:false, hosting:false, zone:'Asia/Singapore'},
    stack: {ok:true, ip, os:'macOS', mss:1340},
    timing: {ok:true, ip, tcp:15, tls:17, suspected:false, mss:1460}
  };
}
function check(input, pass, risk, date=winter) {
  const original = structuredClone(input);
  const result = privacy.evaluate(input, date);
  assert.deepEqual(original, input, 'evaluation must not change probe data');
  const rows = Object.fromEntries(result.rows.map(row => [row.id, row]));
  assert.deepEqual(Object.fromEntries(result.rows.map(r=>[r.id,r.weight])), weights);
  assert.equal(result.rows.length, Object.keys(weights).length);
  const sums = {pass:0, warn:0, unknown:0};
  const rank = {warn:0, unknown:1, pass:2};
  let last = -1;
  for (const row of result.rows) {
    assert.ok(Object.hasOwn(rank, row.state));
    assert.ok(rank[row.state] >= last, 'warnings must be visible before unknown and passed checks');
    last = rank[row.state];
    assert.ok(row.help && row.detail && row.source && row.title, row.id);
    assert.doesNotMatch(row.detail, /NaN|Infinity|undefined/);
    sums[row.state] += row.weight;
  }
  assert.deepEqual(sums, {pass, warn:risk, unknown:100-pass-risk});
  assert.equal(result.coverage, pass+risk);
  assert.equal(result.risk, risk);
  assert.equal(result.unknown, 100-pass-risk);
  assert.equal(result.score, pass+risk ? pass : null, 'never normalize partial evidence to 100');
  observations++;
  return {result, rows};
}

// A perfect score needs every positive point. Missing all probes is unscored.
assert.ok(check(sample(), 100, 0).result.mss.includes('1340'));
check({},0,0);
check({browser:v4,client:{os:'macOS',zone:'UTC'}},0,0);
for (const field of ['report','stack','timing']) {
  const x=sample(); x[field].ok=false;
  const {rows}=check(x, {report:40,stack:80,timing:80}[field],0);
  if(field==='report')assert.equal(rows.risk.state,'unknown');
}
const blank = sample();
for (const name of ['report','stack','timing']) blank[name].ok=false;
check(blank,0,0);
const only = {report:{ok:true,ip:v4,vpn:true}};
assert.equal(check(only,0,30).result.score,0);

// Independent flag combinations, strict bool types and no multiple penalty for one IP.
for (const vpn of [true,false,null])
for (const proxy of [true,false,null])
for (const tor of [true,false,null]) {
  const flags=[vpn,proxy,tor], x=sample();
  Object.assign(x.report,{vpn,proxy,tor});
  const status=flags.includes(true)?'warn':flags.includes(null)?'unknown':'pass';
  assert.equal(check(x,status==='pass'?100:70,status==='warn'?30:0).rows.risk.state,status);
}
const tags=sample();
Object.assign(tags.report,{vpn:true,proxy:true,tor:true,hosting:true});
tags.stack.os='Linux';tags.timing.suspected=true;tags.timing.tls=221;tags.report.zone='Europe/London';
const flagged=check(tags,15,85);
assert.equal(flagged.rows.os.state,'warn');
assert.match(flagged.rows.time.detail,/206 ms/);
for(const name of ['VPN','Proxy','Tor'])assert.ok(flagged.rows.risk.detail.includes(name));
for(const invalid of [0,1,'false','true',{},[],undefined]) {
  const x=sample();
  Object.assign(x.report,{vpn:invalid,hosting:invalid});
  x.timing.suspected=invalid;
  check(x,40,0);
}

// Do not mix stack/timing from a different egress. Browser/data-family separation
// also withholds client-specific checks, even when both IP strings are valid.
for (const key of ['stack','timing']) {
  const x=sample();x[key].ip=other;
  const {result,rows}=check(x,80,0);
  assert.equal(result.mismatch,true);
  assert.equal(rows[key==='stack'?'os':'time'].state,'unknown');
  assert.ok(!result.mss.includes(String(x[key].mss)));
}
const split=sample();split.stack.ip=split.timing.ip=other;
assert.equal(check(split,60,0).result.mismatch,true);
const rotated=sample();rotated.browser=other;
const rotatedRows=check(rotated,60,15).rows;
assert.equal(rotatedRows.exit.state,'warn');
assert.equal(rotatedRows.os.state,'unknown');
assert.equal(rotatedRows.zone.state,'unknown');
for (const [ip,browser] of [[v4,v6],[v6,v4],[v4,''],[v6,undefined]]) {
  const x=sample(ip);x.browser=browser;
  assert.equal(check(x,60,0).rows.exit.state,'unknown');
}
const expanded=sample(v6);
expanded.browser='2001:0DB8:0000:0000:0000:0000:0000:0011';
expanded.stack.ip='2001:db8:0::11';
assert.equal(check(expanded,100,0).result.mismatch,false);
for (const value of ['127.1','1.2.3.4:443','01.2.3.4','256.2.3.4','::z','::3:4::','2::3%eth0','192.0.2.2/',null,3]) {
  assert.equal(privacy.address(value),'');
}

// Time zones compare current offsets including DST and date-line transitions.
const zones=sample(); zones.report.zone='America/Phoenix';zones.client.zone='America/Denver';
assert.equal(check(zones,100,0,winter).rows.zone.state,'pass');
assert.equal(check(zones,95,5,summer).rows.zone.state,'warn');
zones.report.zone='Pacific/Kiritimati'; zones.client.zone='Pacific/Honolulu';
check(zones,95,5);
for(const zone of ['','Unknown/Invalid',undefined,true,'x'.repeat(65)]) {
  const x=sample();x.client.zone=zone;
  assert.equal(check(x,95,0).rows.zone.state,'unknown');
}

// Require measured data and a separate boolean decision. MSS is informational.
for(const key of ['tcp','tls'])
for(const bad of [NaN, Infinity, -Infinity, -1, 0, 120001, '15', true, null, undefined]) {
  const x=sample();x.timing[key]=bad; x.timing.suspected=true;
  assert.equal(check(x,80,0).rows.time.state,'unknown');
}
for(const value of [0, -5, 3.5, 65536, NaN, '1340', undefined, true]) {
  const x=sample();x.stack.mss=value;x.timing.mss=value;
  assert.doesNotMatch(check(x,100,0).result.mss,/\d+ B/);
}
const high=sample();high.timing.tls=900;high.timing.suspected=null;
assert.equal(check(high,80,0).rows.time.state,'unknown');

for(const [local,remote,expected] of [
  ['Linux','ChromeOS','pass'],['NetBSD','NetBSD','pass'],['iOS','macOS','pass'],['macOS','iOS','pass'],['Android','Linux','pass'],
  ['Linux','Android','pass'],['Windows','Windows','pass'],['macOS','Linux','warn'],
  ['Linux','Windows','warn'],['Windows','FreeBSD','warn'],['Windows','OpenBSD','warn'],
  ['','Windows','unknown'],['Windows','Unknown','unknown'],['iOS',null,'unknown']
]) {
  const x=sample();x.client.os=local;x.stack.os=remote;
  const {rows}=check(x,expected==='pass'?100:80,expected==='warn'?20:0);
  assert.equal(rows.os.state,expected);
}

// Shadow the global navigator per isolated module instance, not the host Node runtime.
const hints = new Function('baseclass','navigator',code);
const agents=[
  [{userAgentData:{platform:'Windows'},platform:'Win32'},'Windows'],
  [{userAgent:'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'},'Windows'],
  [{platform:'MacIntel',maxTouchPoints:0,userAgent:'Macintosh'},'macOS'],
  [{platform:'MacIntel',maxTouchPoints:5,userAgent:'Macintosh'},'iOS'],
  [{userAgent:'iPhone; CPU iPhone OS 16_0 like Mac OS X'},'iOS'],
  [{platform:'Linux armv8l',userAgentData:{platform:'Android'}},'Android'],
  [{platform:'NetBSD'},'NetBSD'],[{platform:'OpenBSD'},'OpenBSD'],[{platform:'FreeBSD'},'FreeBSD'],
  [{platform:'Linux x86_64'},'Linux'],[{userAgent:'CrOS'},'Linux'],[{},''],[null,'']
];
for (const [nav,expected] of agents) assert.equal(hints(base,nav).clientHints().os,expected);
console.log('PASS privacy score:',observations,'offline observations,',agents.length,'client hints, IP families, partial and mixed evidence, DST, malformed values, help and ordering.');
