'use strict';
// Offline only: fabricated symbols exercise harness predicates, not product records or sessions.
const test=require('node:test'), A=require('node:assert/strict');
const fs=require('node:fs'), os=require('node:os'), path=require('node:path');
const C=require('./guest_homeassistant_contract.cjs');
const {socketGate,socketURL,triggerFrame}=require('./guest_homeassistant_socket.cjs');
const {appGate}=require('./guest_homeassistant_login.cjs');
const {spend}=require('./guest_homeassistant_intent.cjs');
const {runHome}=require('./guest_homeassistant_browser.cjs');
const uuid=d=>`00000000-0000-4000-8000-00000000000${d}`;
const actors={owner:{login:'first',subject:uuid(1),haLogin:'firstha',haId:'1'.repeat(32)},
  regular:{login:'second',subject:uuid(2),haLogin:'secondha',haId:'2'.repeat(32)}};
const site=uuid(3),binding=C.binding(site,actors);
const t={entity_id:C.trigger,state:'on',last_changed:'2026-01-01T00:00:00.123456+00:00',context:{id:'0'.repeat(26),user_id:actors.regular.haId}};
const r={entity_id:C.result,state:'on',last_changed:'2026-01-01T00:00:00.234567Z',context:{id:'1'.repeat(26),parent_id:t.context.id}};
const rule={entity_id:C.automation,name:'Complete reading check',ruleId:'p0_reading_check_v1',state:'on',lastTriggered:'2026-01-01T00:00:00.200001Z'};
const event=C.transition(t,r,actors.regular.haId,rule),original={binding,event};
const transition={id:10,type:'call_service',domain:'input_boolean',service:'turn_on',target:{entity_id:C.trigger},service_data:{}};
function transport(g,url=socketURL) {
  const trace={sent:0,closed:0};let input,output;
  g.connect({url:()=>url,onMessage:f=>{input=f;},send:()=>{},close:()=>trace.closed++,
    connectToServer:()=>({onMessage:f=>{output=f;},send:()=>trace.sent++,close:()=>trace.closed++})});
  return {trace,send:f=>input(JSON.stringify(f)),reply:f=>output(JSON.stringify(f))};
}
function authenticate(s) {
  s.reply({type:'auth_required',ha_version:'2026.10.4'});s.send({type:'auth',access_token:'offline-marker'});
  s.reply({type:'auth_ok',ha_version:'2026.10.4'});
}
test('INSTALL causal witness: regular user actually triggered the separate automated result',()=>{
  A.equal(event.resultTime,r.last_changed);
  for(const [a,b] of [[{...t,context:{...t.context,user_id:actors.owner.haId}},r],[t,{...r,context:t.context}],
    [t,{...r,last_changed:'2025-12-31T23:59:59Z'}],[t,{...r,last_changed:'2026-01-01T00:01:59Z'}],
    [t,{...r,entity_id:C.trigger}],[t,{...r,context:{...r.context,parent_id:r.context.id}}]])
    A.throws(()=>C.transition(a,b,actors.regular.haId,rule));
  for(const d of [{ruleId:'replacement'}, {lastTriggered:t.last_changed.replace('01T','02T')}, {state:'off'}])
    A.throws(()=>C.transition(t,r,actors.regular.haId,{...rule,...d}));
});
test('bounded recorder query requires both original transitions, not a current state or near timestamp',()=>{
  const rows={[C.trigger]:[{s:'on',lu:1767225600.123456}],[C.result]:[{s:'on',lu:1767225600.234567}]};
  C.recorded(rows,event);const q=C.period(event);
  A.deepEqual(q.entity_ids,[C.trigger,C.result]);A.equal(q.include_start_time_state,false);
  A.equal(q.start_time,'2025-12-31T23:59:59.123Z');A.equal(q.end_time,'2026-01-01T00:00:01.234Z');
  for(const replacement of [[],[{s:'on',lu:1767225600.234568}],[{s:'on',lu:1767225600.234567,lc:1767225500}],
    [{s:'off',lu:1767225600.234567}],rows[C.result].concat(rows[C.result])])
    A.throws(()=>C.recorded({...rows,[C.result]:replacement},event));
});
test('no recovery commissioning: require original site, principals, event and no journal',()=>{
  A.equal(C.phaseInput({phase:'install',site,actors,journal:()=>{},original:null}),binding);
  for(const phase of ['restore','reboot']){
    const args={phase,site,actors,original,journal:null};A.equal(C.phaseInput(args),binding);
    for(const change of [{original:null},{site:uuid(4)},{journal:()=>{}},{phase:'install'},
      {actors:{...actors,regular:{...actors.regular,haId:'3'.repeat(32)}}},{original:{binding,event:{}}}])
      A.throws(()=>C.phaseInput({...args,...change}));
  }
});
test('original same-context gateway and native permissions, not merely non-owner',()=>{
  const a=actors.regular,h={user:[a.subject],'preferred-username':[a.login],email:[a.login+'@p0.home.arpa'],groups:['home-web']};
  C.edge('regular',a,202,h);
  for(const delta of [{user:[actors.owner.subject]},{groups:['home-web,users']},{groups:['home-web','home-web']},{email:[]}])
    A.throws(()=>C.edge('regular',a,202,{...h,...delta}));
  A.throws(()=>C.edge('regular',a,401,h));const u={id:a.haId,is_owner:false,is_admin:false};C.identity('regular',a.haId,u);
  for(const d of [{is_admin:true},{id:actors.owner.haId},{is_owner:0}])A.throws(()=>C.identity('regular',a.haId,{...u,...d}));
});
test('one fenced UI frame, only for the regular user and only for the intended helper',async()=>{
  const g=socketGate('install','regular');A.throws(()=>g.arm());g.afterGateway();const s=transport(g);
  authenticate(s);s.send({type:'auth/current_user',id:1});g.arm();s.send(transition);
  A.equal(s.trace.sent,3);A.throws(()=>g.done());
  s.reply([{type:'result',id:10,success:true,result:{context:t.context}}]);
  await g.confirm(t.context.id,actors.regular.haId);g.done();A.throws(()=>g.arm());s.send(transition);A.equal(s.trace.sent,3);A.throws(()=>g.done());
  for(const f of [{...transition,domain:'light'},{...transition,target:{area_id:'other'}},{...transition,target:{entity_id:[C.trigger,C.result]}},
    {...transition,service_data:{entity_id:C.trigger}},{...transition,target:{entity_id:C.result}},{...transition,service:'turn_off'}])A.equal(triggerFrame(f),false);
  for(const phase of ['reboot','restore'])for(const role of C.roles){
    const x=socketGate(phase,role);x.afterGateway();A.throws(()=>x.arm());const m=transport(x);authenticate(m);
    m.send({id:1,...x.historyRead(event)});x.done();m.send(transition);A.equal(m.trace.sent,2);A.throws(()=>x.done());
  }
  const x=socketGate('install','owner');x.afterGateway();A.throws(()=>x.arm());A.equal(transport(x,socketURL+'?other').trace.closed,1);
});
test('an acknowledgement for the wrong state context is terminal',async()=>{
  const g=socketGate('install','regular');g.afterGateway();const s=transport(g);
  authenticate(s);g.arm();s.send(transition);
  s.reply({type:'result',id:10,success:true,result:{context:t.context}});
  await A.rejects(g.confirm(r.context.id,actors.regular.haId));A.throws(()=>g.done());A.throws(()=>g.arm());
});
test('native login gate never allows onboarding, consent, REST bearer injection or notification creation',()=>{
  const a=actors.regular,g=appGate('install','regular',a), base=C.HOME+'/';
  const req=(p,method,body,type='Fetch')=>g.policy(new URL(base+p),method,type,true,body);
  const start=JSON.stringify({client_id:base,redirect_uri:base,handler:['homeassistant',null]});
  A.equal(req('auth/login_flow','POST',start),false);g.verified();
  for(const p of ['api/onboarding/users','api/onboarding/analytics','api/services/persistent_notification/create'])A.equal(req(p,'POST','{}'),false);
  A.equal(req('api/history/period','GET'),false);A.equal(req('auth/login_flow','POST',start),true);const flow='a'.repeat(32);
  g.form({type:'form',flow_id:flow});const submit=JSON.stringify({client_id:base,username:a.haLogin,password:'unused-placeholder'});
  A.equal(req('auth/login_flow/'+flow,'POST',submit),false);g.submit();A.equal(req('auth/login_flow/wrong','POST',submit),false);
  A.equal(req('auth/login_flow/'+flow,'POST',submit),true);A.equal(req('auth/login_flow/'+flow,'POST',submit),false);
});
test('fsynced O_EXCL intent survives loss; neither recovery phase may issue it',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'ha-intent-control-'));
  try {spend(root,'install','reading-check');A.equal(fs.readFileSync(path.join(root,'ha-reading-check.intent'),'utf8'),'ha-install-v1\nreading-check\n');
    A.throws(()=>spend(root,'install','reading-check'));for(const phase of ['reboot','restore'])A.throws(()=>spend(root,phase,'analytics-choice'));
    A.throws(()=>spend(root,'install','new-notification'));A.equal(fs.readdirSync(root).length,1);
  }finally{fs.rmSync(root,{force:true,recursive:true});}
});
test('manual setup only observes intents; cannot choose analytics or grant an admin',()=>{
  const {manualSetup}=require('./guest_homeassistant_human.cjs');
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'ha-human-control-'));
  try {
    const a=actors.owner,b=actors.regular,url=C.HOME+'/config/users',owner={id:a.haId,is_owner:true,is_admin:true};
    A.throws(()=>manualSetup(root,'restore',b.haLogin));const h=manualSetup(root,'install',b.haLogin);
    A.throws(()=>h.beforeWizardPost(url,C.HOME+'/api/onboarding/analytics'));
    // No request/body or yes/no value: only records a literal write-ahead label.
    h.beforeWizardPost(C.HOME+'/onboarding.html',C.HOME+'/api/onboarding/analytics');
    A.throws(()=>h.beforeWizardPost(C.HOME+'/onboarding.html',C.HOME+'/api/onboarding/analytics'));
    const create={type:'config/auth/create',id:1,name:'control',group_ids:['system-users']};
    A.throws(()=>h.beforeUserFrame(url,a.haId,owner,{...create,group_ids:['system-admin']}));
    A.throws(()=>h.beforeUserFrame(url,a.haId,{...owner,is_owner:false},create));
    h.beforeUserFrame(url,a.haId,owner,create);A.throws(()=>h.beforeUserFrame(url,a.haId,owner,create));
    h.afterUserReply({type:'result',success:true,id:1,result:{user:{id:b.haId,is_owner:false,group_ids:['system-users']}}});
    const attach={type:'config/auth_provider/homeassistant/create',id:2,username:b.haLogin,password:'unused-placeholder',user_id:b.haId};
    A.throws(()=>h.beforeUserFrame(url,a.haId,owner,{...attach,user_id:a.haId}));A.throws(()=>h.regularId());
    h.beforeUserFrame(url,a.haId,owner,attach);h.afterUserReply({type:'result',success:true,id:2});A.equal(h.regularId(),b.haId);
    A.throws(()=>h.beforeUserFrame(url,a.haId,owner,create));A.equal(fs.readdirSync(root).length,3);
  }finally{fs.rmSync(root,{force:true,recursive:true});}
});
test('unintegrated shared v2 socket capability refuses before browser/custody use',async()=>{
  if(require('./guest_multi_origin.cjs').freshHome)return; // control against the unmodified baseline only
  let effects=0;await A.rejects(runHome({browser:{contexts(){effects++;return [];}},custody(){effects++;}}));A.equal(effects,0);
});
