'use strict';
// No network, browser, actor credentials, session or filesystem state from a site.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const a = require('../runners/guest_mas_account.cjs'), e = require('../runners/guest_mas_enrollment.cjs');
const site={id:'00000000-0000-4000-8000-000000000000',releaseSha256:'a'.repeat(64),policySha256:'b'.repeat(64)};
const roles=['member-a','member-b','nonmember'];
const actors=Object.fromEntries(roles.map((r,i)=>[r,{login:'person'+i,sub:site.id.slice(0,-1)+(i+1),firstUsePin:String(i).repeat(64),
  ...(i!==2 && {device:'Device'+i,keyPin:String(i+4).repeat(64),client:'01J00000000000000000000001'})}]));
const rows=roles.slice(0,2).map((r,i)=>({login:actors[r].login,sub:actors[r].sub,provider:'018bf6bf-045a-a575-ed2f-68e2441a15ea',masId:site.id.slice(0,-1)+(i+6),admin:false}));
const sessions={'member-a':'00000000000000000000000001','member-b':'00000000000000000000000002'};
const origin='https://matrix-auth.p0.home.arpa';
function ui(role='member-a') {
  let loc=origin+'/account/'; const item = (href)=>({waitFor:async()=>{},getAttribute:async()=>href,click:async()=>{loc=origin+href;}});
  const text = (label) => {assert.ok(['@'+actors[role].login+':matrix.p0.home.arpa',actors[role].device].includes(label));return item();};
  return {url:()=>loc,getByText:text,
    getByRole:(r,opts)=>{assert.equal(r,'link');return opts?item('/account/#/sessions'):{filter:()=>item('/account/#/sessions/'+sessions[role])};}};
}
test('own account and original visible session, not a successful identity/chat page', async()=>{
  assert.equal(await a.accountRecord(ui(),actors['member-a']),sessions['member-a']);
  for(const other of ['https://chat.p0.home.arpa/','https://auth.p0.home.arpa/realms/p0v3/account/','https://matrix-auth.p0.home.arpa/login']) {
    const page=ui();page.url=()=>other;await assert.rejects(a.accountRecord(page,actors['member-a']));
  }
});
test('bind two distinct non-admin native links, separate upstream-only person, original session and key custody',()=>{
  const pin=a.originalPin(site,actors,rows), original=a.compareOriginal('install',pin,sessions,null);
  assert.equal(a.compareOriginal('restore',a.originalPin(site,actors,[...rows].reverse()),sessions,original),original);
  assert.throws(()=>a.originalPin(site,actors,[...rows,{login:actors.nonmember.login}]));
  for(const change of [{admin:true},{provider:site.id},{sub:actors.nonmember.sub},{masId:rows[1].masId}])
    assert.throws(()=>a.originalPin(site,actors,[{...rows[0],...change},rows[1]]));
  for(const change of [{device:'Replacement'},{keyPin:'f'.repeat(64)},{firstUsePin:'9'.repeat(64)}]) {
    const changed={...actors,'member-a':{...actors['member-a'],...change}};
    assert.throws(()=>a.compareOriginal('reboot',a.originalPin(site,changed,rows),sessions,original));
  }
  assert.throws(()=>a.compareOriginal('restore',pin,{...sessions,'member-b':'00000000000000000000000003'},original));
});
test('verify v2 binding and native links on both sides of original account UI reads',async()=>{
  const b={case:'matrix-authentication-service--workflow--web--browser',manifestSha256:'1'.repeat(64),
    sourceClosureSha256:'2'.repeat(64),imageSha256:site.releaseSha256,chromiumSha256:'3'.repeat(64)};
  let checked=0;const verify=()=>{checked++;}, read=async sql=>{assert.match(sql,/LEFT JOIN upstream_oauth_links/);return rows;};
  const visit=(r,run)=>run(ui(r));
  const pin=await a.memberProjection(b,verify,'install',site,actors,read,visit,null);
  assert.equal(await a.memberProjection(b,verify,'restore',site,actors,read,visit,pin),pin);
  assert.equal(checked,4);
  await assert.rejects(a.memberProjection({...b,case:'element--workflow--web--browser'},verify,'install',site,actors,read,visit,null));
  await assert.rejects(a.memberProjection(b,verify,'reboot',site,actors,read,visit,null));assert.equal(checked,4);
  await assert.rejects(a.memberProjection(b,verify,'restore',site,actors,read,(r,f)=>f(ui('member-a')),pin));
});
test('MAS refusal must follow a navigation callback for this issuer transaction, not an upstream redirect',async()=>{
  const cb=origin+'/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA';
  const request='https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({
    client_id:'matrix-mas',redirect_uri:cb,response_type:'code',state:'example-flow',code_challenge_method:'S256',code_challenge:'Z'.repeat(43)});
  const page={mainFrame:()=>42,url:()=>origin+'/login',getByText:()=>({waitFor:async()=>{}})};
  function navigation(state, redirect=true) {const r={url:()=>cb+'?state='+state+'&code=example',method:()=>'GET',frame:()=>42,isNavigationRequest:()=>true};
    r.redirectedFrom=()=>redirect && {url:()=>request,frame:()=>42,isNavigationRequest:()=>true,
      response:async()=>({status:()=>302,headerValue:async()=>r.url()})};
    page.waitForRequest=async pred=>{assert.ok(pred(r));return r;};}
  navigation('example-flow'); await a.observeReturn(page,a.upstreamState(request),async()=>{});await a.denialPage(page);
  navigation('example-flow',false);await assert.rejects(a.observeReturn(page,a.upstreamState(request),async()=>{}));
  navigation('different');await assert.rejects(a.observeReturn(page,a.upstreamState(request),async()=>{}));
  assert.throws(()=>a.upstreamState(request.replace('client_id=matrix-mas','client_id=wikijs')));
  page.url=()=>'https://auth.p0.home.arpa/';await assert.rejects(a.denialPage(page));
});
test('MAS mail return requires the original direct link and exact callback state',async()=>{
  const cb=origin+'/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA?state=exact&code=fixture';
  const link='https://auth.p0.home.arpa/realms/p0v3/login-actions/action-token?client_id=matrix-mas&key=fixture';
  const page={mainFrame:()=>42};
  const req={url:()=>cb,method:()=>'GET',frame:()=>42,isNavigationRequest:()=>true};
  const hop=(source=link, from=null, frame=42)=>({url:()=>source,frame:()=>frame,isNavigationRequest:()=>true,
    method:()=>'GET',redirectedFrom:()=>from,response:async()=>({status:()=>302,headerValue:async()=>cb})});
  page.waitForRequest=async pred=>{assert.ok(pred(req));return req;};
  req.redirectedFrom=()=>hop();await a.observeReturn(page,'exact',async()=>{},link);
  for(const rejected of [hop(link+'x'),hop(link,hop()),hop(link,null,43),hop(link.replace('action-token','required-action'))]){
    req.redirectedFrom=()=>rejected;await assert.rejects(a.observeReturn(page,'exact',async()=>{},link));
  }
  req.redirectedFrom=()=>hop();await assert.rejects(a.observeReturn(page,'other',async()=>{},link));
});
test('interrupted enrollment cannot be repeated; reboot and restore cannot arm writes',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'mas-intent-'));try {
    const claim=a.reserveEnrollment(dir,'install','member-a',site.policySha256);
    claim('redeem-mail');assert.throws(()=>claim('redeem-mail'));assert.throws(()=>claim('accept-terms'));
    assert.throws(()=>a.reserveEnrollment(dir,'install','member-a',site.policySha256));
    for(const phase of ['reboot','restore']) {
      assert.throws(()=>a.reserveEnrollment(dir,phase,'member-b',site.policySha256));
      await assert.rejects(e.firstUse(null,phase,'member-b',null,null,dir,site.policySha256));
    }
    assert.deepEqual(fs.readdirSync(dir).sort(),['mas-member-a-redeem-mail.intent','mas-member-a.intent']);
  }finally{fs.rmSync(dir,{recursive:true});}
});
