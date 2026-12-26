'use strict';
const assert = require('node:assert/strict');
const {launch,credential,origin,issuer:auth,gateway}=require('../../journey_core/browser.cjs');
const {login,returningLogin} = require('../../journey_core/gateway.cjs');
const fs=require('node:fs'),path=require('node:path');
const key='crowdsec.decide-address',local=name=>path.join(process.env.PW_SITE,name);
function save(name,data){fs.writeFileSync(local(name),data,{flag:'wx',mode:0o600});}
async function witness(label,short,long){
  const name='guard-'+label;save(name,short+'\n'+long+'\n');const end=require('../../journey_core/progress.cjs').until(performance.now(),9000);
  while(fs.existsSync(local(name))){if(performance.now()>=end)throw Error('missing guard witness');await new Promise(r=>setTimeout(r,100));}
}
async function submit(p,action,fields,name){
  const seen=[];const capture=req=>{if(req.url()===app+action&&req.method()==='POST')seen.push(req)};
  p.on('request',capture);
  try{
    const [res]=await Promise.all([p.waitForResponse(r=>seen.includes(r.request())),p.getByRole('button',{name,exact:true}).click()]);
    assert.equal(seen.length,1);const req=seen[0];assert(req.frame()===p.mainFrame()&&req.isNavigationRequest());
    assert.deepEqual([...new URLSearchParams(req.postData())].sort(),Object.entries(fields).sort());assert.equal(res.status(),303);
  }finally{p.off('request',capture);}
}
const {accountPage, logout, operatorProfile} = require('../keycloak/web.cjs');
const app=origin('decisions');
const ip1='192.0.2.81', ip2='198.51.100.82';
let stage='cold operator entry';
async function add(p, ip, duration) {
  await p.getByLabel('Ban IP').fill(ip); await p.getByLabel('Duration').selectOption(duration);
  await submit(p,'/ban',{ip,duration},'Add ban');
  const field=p.locator('form[action="/remove"] input[name=id]'); const id=await field.inputValue(); assert.match(id,/^[1-9]\d*$/); return id;
}
async function inspect(p,ip,id) {
  const r=await p.goto(app+'/?ip='+ip); assert.equal(r.status(),200);
  if(id)assert.equal(await p.locator('form[action="/remove"] input[name=id]').inputValue(),id);
  else await p.getByText('No active ban',{exact:true}).waitFor();
}
async function run(){
  const mode=process.argv[2],commission=mode==='commission';let grant=null;
  if(commission||mode==='returning'){
    assert.equal(process.env.PW_CASE_ROSTER,'op-guard');assert.equal(process.argv.length,3);
    if(commission)assert.equal(process.env.PW_CA_FRESH,'1');
    else{
      assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
      grant=JSON.parse(fs.readFileSync(local('grant.json'),'utf8'));
      assert.equal(grant.binding.journey,key);assert.equal(grant.operation,'synthetic-console-once');
      assert.equal(grant.owner.user,'guardoperator');assert.equal(grant.outsider.user,'guarddenied');
    }
  }else assert(!mode&&!fs.existsSync(local('grant.json')));
  const signin=grant?returningLogin({...grant,journey:key}):login;
  const b=await launch(app);try{
  const state={}; const cold=await signin(b,app+'/','owner',false,state); const subject=await cold.locator('#subject').innerText();
  if(commission){
    await inspect(cold,ip1,null);await inspect(cold,ip2,null);const denied={};
    const page=await signin(b,app+'/?ip='+ip2,'outsider',true,denied);
    await page.getByText('CrowdSec operator membership required.',{exact:true}).waitFor();
    const roles={};for(const [role,value] of [['owner',state],['outsider',denied]]){
      const {user}=credential(role,'issuer');assert.equal(user,role==='owner'?'guardoperator':'guarddenied');
      roles[role]={user,password:value.password,secret:value.secret.replace(/\s/g,'').toUpperCase()};
    }
    roles.owner.subject=subject;save('enrolled.json',JSON.stringify(roles));return;
  }
  if(grant)assert.equal(subject,grant.owner.subject);await cold.context().close();
  stage='fresh account-console login';const c=await b.newContext({serviceWorkers:'block'});
  await c.route('**/*',r=>[app,auth,gateway].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const id=grant?grant.owner:credential('owner','issuer');
  const next=grant?{password:state.password,secret:state.secret,lastCode:state.lastCode,singleLogin:true}:state;
  const owner=await accountPage(c,id,next,false,operatorProfile('guard',id));assert.equal(owner.subject,subject); assert(!(await c.cookies(app)).some(x=>x.name==='_p0v3_edge'));
  stage='warm issuer to cold console';const p=await c.newPage();let code=false,callback=false;
  p.on('request',r=>{const u=new URL(r.url());if(u.origin===auth&&u.pathname.endsWith('/protocol/openid-connect/auth')&&u.searchParams.get('client_id')==='p0v3-edge')code=true;});
  p.on('response',r=>{const u=new URL(r.url());if(code&&u.origin===gateway&&u.pathname==='/oauth2/callback'&&[302,303].includes(r.status()))callback=true;});
  await p.goto(app+'/');assert.equal(await p.locator('#subject').innerText(),subject);assert(code&&callback);
  const step=require('../../journey_core/progress.cjs').journey('crowdsec.decide-address');
  stage='check initial state';await step('absent',async()=>{await inspect(p,ip1,null);await inspect(p,ip2,null);});
  stage='create bans';const long=await step('long-ban',()=>add(p,ip2,'30m')),short=await step('short-ban',()=>add(p,ip1,'18s'));assert.notEqual(short,long);await inspect(p,ip1,short);await inspect(p,ip2,long);
  if(grant)await witness('active',short,long);
  await require('../../journey_core/review.cjs')(p,app);
  stage='nonoperator denied same decision';const denied=await step('outsider',()=>signin(b,app+'/?ip='+ip2,'outsider',true));
  await denied.getByText('CrowdSec operator membership required.',{exact:true}).waitFor();assert.equal(new URL(denied.url()).origin,app);
  const blocked=await denied.evaluate(async ([ip,id])=>{const r=await fetch('/remove',{method:'POST',body:new URLSearchParams({ip,id}),redirect:'error'});return [r.status,(await r.text()).trim()];},[ip2,long]);
  assert.deepEqual(blocked,[403,'CrowdSec operator membership required.']);await denied.context().close();
  stage='expiry and explicit removal';const limit=require('../../journey_core/progress.cjs').polls(35);for(let i=0;i<limit;i++){await p.goto(app+'/?ip='+ip1);if(await p.getByText('No active ban',{exact:true}).isVisible())break;await p.waitForTimeout(1000);}
  await inspect(p,ip1,null);await inspect(p,ip2,long);if(grant)await witness('expired',short,long);await step('remove',()=>submit(p,'/remove',{ip:ip2,id:long},'Remove'));await step('removed',()=>inspect(p,ip2,null));step.finish();
  stage='separate issuer and gateway sign-out';await logout(owner.page);await p.goto(gateway+'/oauth2/sign_out');assert(!(await c.cookies(app)).some(x=>x.name==='_p0v3_edge'));await p.goto(app+'/?ip='+ip2);await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,auth);
  if(grant){save('observed',key+'\n');return;}
  console.log(JSON.stringify({journey:'crowdsec-sso',subject,short,long,warmCallback:true,deniedRead:403,deniedRemove:403,expired:true,removed:true,reprompt:true}));
}finally{await b.close();}}
run().catch(e=>{console.error('CrowdSec SSO failed:',stage,e.name,String(e.stack).match(/(?:sso|gateway|browser|web)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
