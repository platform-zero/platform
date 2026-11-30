'use strict';
// Test-only external I/O model. No Playwright dependency, browser, network, native
// token or installed site. This file is NOT in the closure. The driver sees CDP
// HTTP, stock form elements, WebSocket messages and hass state, NOT oracle packets.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const file=process.env.HA_OFFLINE_WORLD;const load=()=>JSON.parse(fs.readFileSync(file));const put=d=>fs.writeFileSync(file,JSON.stringify(d));
const HOME='https://home.p0.home.arpa',AUTH='https://auth.p0.home.arpa',EDGE='https://keycloak-auth.p0.home.arpa',entry=HOME+'/',session=EDGE+'/oauth2/auth',cb=EDGE+'/oauth2/callback';
const realm=AUTH+'/realms/p0v3',start=realm+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:cb,response_type:'code',state:'unit',code_challenge_method:'S256',code_challenge:'a'.repeat(43),scope:'openid email profile groups'});
const action=realm+'/login-actions/authenticate?client_id=p0v3-edge&execution=unit&tab_id=unit&session_code=unit';
const reqAct=step=>realm+'/login-actions/required-action?client_id=p0v3-edge&tab_id=unit&session_code=unit&execution='+step;
const trigger='input_boolean.reading_check',result='input_boolean.reading_complete',rule='automation.complete_reading_check';
const owner='labowner',reader='homereader',id=n=>n===owner?'1'.repeat(32):'2'.repeat(32);
const tick=s=>new Promise(r=>setImmediate(r));
class Page{
 constructor(ctx){this.ctx=ctx;this.events={};this.pending=[];this.loc='about:blank';this.screen='empty';this.fields={};this.counter=0;this.keyboard={press:async k=>{if(k==='e'){assert(this.authed);this.screen='quick';}else {this.screen='dashboard';this.item=null;}}};this.frame={page:()=>this};}
 mainFrame(){return this.frame;} context(){return this.ctx;} url(){return this.loc;} on(k,f){this.events[k]=f;} routeWebSocket(_,cb){this.open=cb;}
 locator(s){return new Locator(this,s);}getByRole(r,o){return this.locator(o?.name||r);} getByText(t){return this.locator(t);}
 async http(url,{method='GET',type='Document',body,status=200,from=null,json=null,headers={}}={}){
  if(this.fetch){this.routed=null;await this.fetch({requestId:'r',request:{url,method,postData:body,headers:{}},resourceType:type,frameId:'root'});assert.equal(this.routed,true,'control per-hop rejected '+new URL(url).pathname);}
  const req={url:()=>url,method:()=>method,frame:()=>this.frame,isNavigationRequest:()=>type==='Document',redirectedFrom:()=>from?.request()||null,response:async()=>r};
  const r={url:()=>url,status:()=>status,ok:()=>status>=200&&status<300,request:()=>req,frame:()=>this.frame,json:async()=>json,fromServiceWorker:()=>false,headerValue:async k=>headers[k]||null,headerValues:async k=>headers[k]?[headers[k]]:[]};
  if(type==='Document')this.loc=url;
  this.events.response?.(r);for(const w of this.pending.slice())if(w.match(r)){this.pending.splice(this.pending.indexOf(w),1);w.done(r);}return r;
 }
 waitForResponse(match){return new Promise(done=>this.pending.push({match,done}));}
 async waitForURL(match){if(typeof match==='string' && this.loc!==match)return new Promise(()=>{});assert(typeof match==='string'||match(new URL(this.loc)));}
 async back(from=null){const b=await this.http(cb+'?state=unit&code=unit',{from,status:302,headers:{location:entry}});this.edgeUser=this.fields.username;return this.http(entry,{from:b});}
 async goto(url){
  if(!this.ctx)throw Error('net::ERR_CERT_AUTHORITY_INVALID');
  if(url.startsWith(realm+'/login-actions/action-token')){const d=load();d.enrolled[this.fields.username]=this.replacement;put(d);return this.back(await this.http(url,{status:302}));}
  if(url===session){const d=load(),n=this.edgeUser;assert(d.enrolled[n]);const r=await this.http(url,{status:202,headers:{'x-auth-request-user':d.subjects[n],'x-auth-request-preferred-username':n,'x-auth-request-email':n+(n===owner?'@p0.invalid':'@p0.home.arpa'),'x-auth-request-groups':n===owner?'operators,users':'home-web'}});this.verified=true;return r;}
  if(url===entry && !this.edgeUser){this.screen='issuer';return this.http(start,{from:await this.http(url,{status:302,headers:{location:start}})});}
  if(url===entry && this.verified && !this.authed){
    const r=await this.http(entry);if(this.ctx.attended){await this.human();return r;}
    this.screen='login';await this.http(HOME+'/auth/authorize?client_id='+encodeURIComponent(entry)+'&redirect_uri='+encodeURIComponent(entry+'?auth_callback=1')+'&state=local');
    const d={client_id:entry,handler:['homeassistant',null],redirect_uri:entry+'?auth_callback=1'};
    await this.http(HOME+'/auth/login_flow',{method:'POST',type:'Fetch',body:JSON.stringify(d),json:{type:'form',flow_id:'a'.repeat(32)}});return r;
  }
  assert(this.authed);this.screen=url.endsWith('/config/users')?(this.edgeUser===owner?'users':'denied'):'dashboard';this.item=null;return this.http(url);
 }
 async login(){const n=this.fields['input[name=username]'],p=this.fields['input[name=password]'];assert.equal(n,this.edgeUser);assert.equal(p,load().native[n]);
  await this.http(HOME+'/auth/login_flow/'+'a'.repeat(32),{method:'POST',type:'Fetch',body:JSON.stringify({username:n,password:p,client_id:entry})});
  await this.http(entry+'?auth_callback=1&state=local&code=sample');await this.http(HOME+'/auth/token',{method:'POST',type:'Fetch',body:new URLSearchParams({client_id:entry,grant_type:'authorization_code',code:'sample'}).toString()});
  this.authed=true;this.screen='dashboard';this.ws();}
 user(){const isOwner=this.edgeUser===owner;return {id:id(this.edgeUser),is_owner:isOwner,is_admin:isOwner || (load().fault==='promoted'&&!isOwner)};}
 states(){const d=load(),out={};for(const [k,name] of [[trigger,'Reading checklist'],[result,'Reading checklist complete'],[rule,'Complete reading check']])out[k]={entity_id:k,state:k===rule?'on':d.states[k]?.state||'off',last_changed:d.states[k]?.time,context:d.states[k]?.ctx,attributes:{friendly_name:name,id:k===rule?'p0_reading_check_v1':undefined,last_triggered:d.fired||null}};return out;}
 ws(){const s=this;this.msg=0;this.open({url:()=>HOME.replace('https:','wss:')+'/api/websocket',onMessage:f=>s.outgoing=f,send:()=>{},close:()=>{s.bad=true;},connectToServer:()=>({onMessage:f=>s.incoming=f,close:()=>{s.bad=true;},send:b=>s.applied(JSON.parse(b))})});
  this.incoming(JSON.stringify({type:'auth_required',ha_version:'2026.10.4'}));this.outgoing(JSON.stringify({type:'auth',access_token:'offline control'}));}
 reply(f,value){this.incoming(JSON.stringify({id:f.id,type:'result',success:true,result:value}));}
 applied(f){if(f.type==='auth'){this.incoming(JSON.stringify({type:'auth_ok',ha_version:'2026.10.4'}));return;}
  const d=load();if(f.type==='config/auth/create'){assert(!d.regular);d.regular=true;put(d);this.reply(f,{user:{id:id(reader),is_owner:false,group_ids:f.group_ids}});}
  if(f.type==='config/auth_provider/homeassistant/create')this.reply(f,{});
  if(f.type==='call_service'){assert.equal(this.edgeUser,reader);assert.equal(f.target.entity_id,trigger);assert(!d.fired);const t='2026-01-01T00:00:00.123456Z',r='2026-01-01T00:00:00.456789Z';const ctx={id:'0'.repeat(26),user_id:id(reader)};
   d.fired='2026-01-01T00:00:00.200001Z';d.states={[trigger]:{state:'on',ctx,time:t},[result]:{state:'on',ctx:{id:'1'.repeat(26),parent_id:ctx.id},time:r}};d.rows={[trigger]:[{s:'on',lu:1767225600.123456}],[result]:[{s:'on',lu:1767225600.456789}]};put(d);this.reply(f,{context:ctx});}
 }
 async human(){assert.equal(this.edgeUser,owner);assert(this.ctx.attended);await this.http(HOME+'/onboarding.html');
  for(const step of ['users','core_config','integration','analytics'])await this.http(HOME+'/api/onboarding/'+step,{method:'POST',type:'Fetch',body:JSON.stringify(step==='users'?{username:owner}:{} )});
  this.authed=true;await this.http(HOME+'/config/users');this.ws();await tick();this.outgoing(JSON.stringify({id:1,type:'config/auth/create',name:'Unit',group_ids:['system-users']}));await tick();
  this.outgoing(JSON.stringify({id:2,type:'config/auth_provider/homeassistant/create',user_id:id(reader),username:reader,password:load().native[reader]}));await tick();assert(!this.bad);}
 async callWS(q){const f={...q,id:++this.msg};this.outgoing(JSON.stringify(f));await tick();assert(!this.bad);
  if(q.type==='config/auth/list'){if(this.edgeUser!==owner)throw {code:'unauthorized'};return [owner,reader].map(n=>({id:id(n),username:n,is_active:true,system_generated:false,is_owner:n===owner,group_ids:[n===owner?'system-admin':'system-users']}));}
  assert.equal(q.type,'history/history_during_period');const d=load();if(d.fault==='recovery-write'){this.outgoing(JSON.stringify({id:++this.msg,type:'call_service',domain:'input_boolean',service:'turn_on',target:{entity_id:trigger}}));assert(this.bad);}
  if(d.fault==='wrong-row')d.rows[result][0].lu+=1;return d.rows;
 }
 async evaluate(fn,arg){const document={querySelector:s=>{assert.equal(s,'home-assistant');return this.authed?{hass:{user:this.user(),states:this.states(),callWS:q=>this.callWS(q)}}:null;}};
  return vm.runInNewContext('('+fn.toString()+')(arg)',{document,arg,setTimeout,clearTimeout});}
 async waitForFunction(f,arg){assert(await this.evaluate(f,arg));}async close(){} }
class Locator{
 constructor(page,sel){this.p=page;this.s=String(sel);}locator(s){return new Locator(this.p,s);}getByRole(r,o){return this.locator(o?.name||r);}getByText(s){return this.locator(s);}
 async waitFor(opts){const p=this.p,s=this.s;if(opts?.state==='hidden'){assert.equal(p.item,null);return;}if(s==='ha-config-users')assert.equal(p.screen,'users');
  if(s.includes('Unauthorized'))assert.equal(p.screen,'denied');if(s.includes('History')||s==='state-history-charts')assert.equal(p.item,result);
  if(s===reader)assert.equal(p.screen,'users');if(s.includes('Private'))throw Error('foreign fixture');}
 async count(){return this.s==='switch' && !this.p.item?0:1;}async isVisible(){return this.p.screen==='users';}
 async fill(v){this.p.fields[this.s]=v;}
 async allInnerTexts(){assert.equal(this.s,'p.instruction');const n=this.p.fields.username;return ['A verification message has been sent to your address '+n+(n===owner?'@p0.invalid.':'@p0.home.arpa.')];}
 async innerText(){assert.equal(this.s,'#kc-totp-secret-key:visible');return this.p.fields.username===owner?'A'.repeat(32):'B'.repeat(32);}
 async getAttribute(k){const p=this.p;if(k==='aria-checked')return String(p.states()[p.item].state==='on');if(k==='id')return p.screen==='change'?'kc-passwd-update-form':'kc-totp-settings-form';if(k==='href')return reqAct('CONFIGURE_TOTP')+'&mode=manual';throw Error('unsupported attribute');}
 async evaluate(fn,arg){const p=this.p,s=this.s;let a=action;if(s.includes('passwd-update'))a=reqAct('UPDATE_PASSWORD');if(s.includes('totp-settings'))a=reqAct('CONFIGURE_TOTP');
  if(s.includes('visible,'))a=reqAct(p.screen==='change'?'UPDATE_PASSWORD':'CONFIGURE_TOTP');
  const fields=p.fields,form={action:a,method:'post',target:'',ownerDocument:{URL:p.loc},hasAttribute:()=>false,
   querySelectorAll(q){const n=q.match(/name="(.*?)"/)[1];return [{name:n,form,getClientRects:()=>[1],set value(v){fields[n]=v;}}];}};
  return fn(form,arg);}
 async click(){const p=this.p,s=this.s;
  if(s.includes('type=submit')){const scr=p.screen;const url=scr==='change'?reqAct('UPDATE_PASSWORD'):scr==='totp'?reqAct('CONFIGURE_TOTP'):action;
    await p.http(url,{method:'POST'});if(scr==='issuer'){const d=load();if(d.enrolled[p.fields.username]){assert.equal(p.fields.password,d.enrolled[p.fields.username]);p.screen='otp';}else{p.screen='change';await p.http(reqAct('UPDATE_PASSWORD'));}}
    else if(scr==='change'){p.replacement=p.fields['password-new'];p.screen='totp';await p.http(reqAct('CONFIGURE_TOTP'));}
    else if(scr==='totp'){p.screen='verify';await p.http(reqAct('VERIFY_EMAIL'));}else {assert.equal(scr,'otp');await p.back();}return;}
  if(s==='a#mode-manual'){await p.http(reqAct('CONFIGURE_TOTP')+'&mode=manual');return;}
  if(s.includes('Log in')){await p.login();return;}if(s==='switch'){assert.equal(p.item,trigger);p.outgoing(JSON.stringify({id:++p.msg,type:'call_service',domain:'input_boolean',service:'turn_on',target:{entity_id:trigger}}));return;}
  assert.equal(p.screen,'quick');p.item=p.fields.textbox;assert.equal(p.states()[p.item].attributes.friendly_name,s);p.screen='detail';}
}
class Browser{
 constructor(attended){this.attended=attended;this.all=[];}contexts(){return this.all;}async newPage(){return new Page(null);}async close(){assert.equal(this.all.length,0);}
 async newContext(opts){assert(!opts.ignoreHTTPSErrors);const b=this,ctx={attended:this.attended,cookies:async()=>[],setDefaultTimeout(){},setDefaultNavigationTimeout(){},routeWebSocket(){},route(){},on(){},pages:()=>[ctx.p],newPage:async()=>ctx.p=new Page(ctx),close(){b.all=b.all.filter(v=>v!==ctx);},
 newCDPSession:async p=>({on:(name,cb)=>{p.fetch=cb;},send:async cmd=>{if(cmd==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};if(cmd==='Fetch.continueRequest')p.routed=true;if(cmd==='Fetch.failRequest')p.routed=false;}})};this.all.push(ctx);return ctx;}}
module.exports={chromium:{launch:async opts=>new Browser(!opts.headless)}};
