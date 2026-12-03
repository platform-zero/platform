'use strict';
// External Playwright/guest I/O model for the source control ONLY. Not a runner input.
// The real driver, CDP policy, DOM actions, grant protocol and output oracle stay on stack.
const fs=require('node:fs'), path=require('node:path'), {EventEmitter}=require('node:events'), A=require('node:assert/strict');
const C=require('./guest_grafana_contract.cjs');
const read=fs.readFileSync;
fs.readFileSync=function(p,...args){return p==='/proc/net/dev'?'interfaces\nheader\nlo: 0\n':read.call(this,p,...args);};
const file=path.join(path.dirname(process.argv[2]),'io.json');
const data=()=>JSON.parse(fs.readFileSync(file,'utf8'));
function update(d){A.equal(d.readOnly,false);fs.writeFileSync(file,JSON.stringify(d),{mode:0o600});}
const issuer=C.AUTH+'/realms/p0v3/', action=issuer+'login-actions/authenticate?client_id=p0v3-edge&execution=e&session_code=c&tab_id=t';
const required=e=>issuer+'login-actions/required-action?client_id=p0v3-edge&execution='+e+'&session_code=c&tab_id=t';
class Page extends EventEmitter {
 constructor(ctx){super();this.ctx=ctx;this.now='about:blank';this.fields={};this.pending=[];}
 mainFrame(){return this;}url(){return this.now;}
 async io(url,method='GET',type='Document',postData){const id=String(++this.ctx.seq);await this.ctx.cdp.listeners('Fetch.requestPaused')[0]({requestId:id,request:{url,method,headers:{},postData},resourceType:type,frameId:'frame'});A.equal(this.ctx.decision,'Fetch.continueRequest');}
 async response(url,{method='GET',type='Document',code=200,from=null,location=null,headers={},body}={}){await this.io(url,method,type,body);if(type==='Document')this.now=url;
  const req={url:()=>url,method:()=>method,frame:()=>this,redirectedFrom:()=>from?.request()||null,isNavigationRequest:()=>type==='Document',response:async()=>res};
  const res={url:()=>url,status:()=>code,frame:()=>this,request:()=>req,fromServiceWorker:()=>false,headerValue:k=>k==='location'?location:null,headerValues:k=>headers[k]||[]};
  for(const w of [...this.pending])if(w.pred(res)){this.pending.splice(this.pending.indexOf(w),1);w.resolve(res);}return res;}
 waitForResponse(pred){return new Promise(resolve=>this.pending.push({pred,resolve}));}
 async waitForURL(w){A.ok(typeof w==='string'?w===this.now:w(new URL(this.now)));}
 async returned(from){const cb=await this.response(C.CALLBACK+'?code=c&state=s',{from,code:302,location:C.LOGIN});this.edge=true;return this.response(C.LOGIN,{from:cb});}
 async goto(url){const d=data();if(process.argv[4]==='untrusted'){await this.io(url);throw Error('net::ERR_CERT_AUTHORITY_INVALID');}
  if(url.startsWith(issuer+'login-actions/action-token?')){const r=await this.response(url,{code:302,location:C.CALLBACK+'?code=c&state=s'});A.ok(this.person && this.now===url);return this.returned(r);}
  if(url.startsWith(required('CONFIGURE_TOTP'))){return this.response(url);}
  if(url===C.SESSION){const a=this.edge?this.person:null;return this.response(url,{code:a?202:401,headers:a?{'x-auth-request-user':[a.subject],'x-auth-request-preferred-username':[a.login],'x-auth-request-email':[a.email],'x-auth-request-groups':['grafana-web']}:{} });}
  if(!this.edge){const auth=issuer+'protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:C.CALLBACK,response_type:'code',state:'s',scope:'openid profile email groups',code_challenge_method:'S256',code_challenge:'a'.repeat(43)});
   return this.response(auth,{from:await this.response(url,{code:302,location:auth})});}
  const res=await this.response(url);if(url.includes('/d/')){const u=new URL(url);A.ok(this.native && d.dashboard && u.pathname.includes(d.dashboard.uid));await this.io(C.APP+'/api/ds/query','POST','XHR',JSON.stringify({from:u.searchParams.get('from'),to:u.searchParams.get('to'),queries:d.dashboard.panels[0].targets}));}return res;}
 locator(s){return new Locator(this,s);} getByText(t){return this.locator(t);}getByRole(r,o){return this.locator(o?.name||r);}
 async evaluate(_,{p,body}){const d=data(),a=this.person;A.ok(this.native);await this.io(C.APP+p,body===null?'GET':'POST','Fetch',body);
  if(p==='/api/user')return {id:a.id,orgId:1,login:a.login,email:a.email,isGrafanaAdmin:false};
  if(p==='/api/user/orgs')return [{orgId:1,role:a.role}];
  if(p==='/api/datasources/uid/p0-prometheus')return {...C.ds,id:5,orgId:1,access:'proxy',readOnly:true,url:'http://prometheus:9090'};
  const h=d.sample;if(p===C.queries(h.at)[0])return {status:'success',data:{resultType:'vector',result:[{metric:{__name__:'process_start_time_seconds',instance:'prometheus:9090',job:'prometheus'},value:[h.at,h.value]}]}};
  if(p===C.queries(h.at)[1])return {status:'success',data:{resultType:'scalar',result:[h.at,h.scrape]}};
  if(p==='/api/dashboards/db'){A.equal(a.role,'Editor');A.ok(!d.dashboard);const payload=JSON.parse(body);A.equal(payload.overwrite,false);d.creator=a.login;d.dashboard={...payload.dashboard,id:8,version:1};update(d);return {status:'success',uid:d.dashboard.uid,id:8,version:1};}
  A.equal(p,'/api/dashboards/uid/'+d.dashboard.uid);return {dashboard:d.dashboard,meta:{createdBy:d.creator,url:C.pathFor(d.dashboard),canSave:a.role==='Editor',canEdit:a.role==='Editor'}};}
 async submit(form){const d=data(),a=this.person;const src=await this.response(this.formAction(form),{method:'POST'});
  if(form==='#kc-form-login'){this.person=d.people.find(a=>a.login===this.fields.username);A.ok(this.person);A.equal(this.fields.password,this.person.password||this.person.temporary);
   if(!this.person.password)await this.response(required('UPDATE_PASSWORD'));}
  else if(form==='#kc-passwd-update-form'){A.equal(this.fields['password-new'],this.fields['password-confirm']);d.people.find(x=>x.id===a.id).password=this.fields['password-new'];update(d);await this.response(required('CONFIGURE_TOTP'));}
  else if(form==='#kc-totp-settings-form'){A.match(this.fields.totp,/^\d{6}$/);await this.response(required('VERIFY_EMAIL'));}
  else {A.equal(form,'#kc-otp-login-form');A.match(this.fields.otp,/^\d{6}$/);await this.returned(src);}}
 formAction(s){return s==='#kc-passwd-update-form'?required('UPDATE_PASSWORD'):s==='#kc-totp-settings-form'?required('CONFIGURE_TOTP'):action;}
}
class Locator {
 constructor(p,s,parent){this.p=p;this.s=s;this.parent=parent;}locator(s){return new Locator(this.p,s,this.s);}getByText(s){return this.locator(s);}getByRole(s,o){return this.locator(o?.name||s);}first(){return this;}filter(){return this;}
 async waitFor(){if(this.s instanceof RegExp){A.equal(this.p.now,C.APP+'/dashboard/new');A.equal(this.p.person.role,'Viewer');A.ok(this.s.test('Access denied'));}}
 async count(){return /save dashboard/i.test(String(this.s))?0:1;}async isVisible(){return true;}
 async getAttribute(k){if(k==='href')return required('CONFIGURE_TOTP')+'&mode=manual';if(k==='id')return this.p.now.includes('UPDATE_PASSWORD')?'kc-passwd-update-form':'kc-totp-settings-form';}
 async innerText(){if(this.s==='#kc-totp-secret-key:visible')return this.p.person.seed;A.equal(this.s,'body');return 'Sign in';}
 async allInnerTexts(){const d=data();if(this.s==='p.instruction')return ['Verify '+this.p.person.email];if(this.s==='columnheader')return ['Time','instance','job','Value'];const h=d.sample;return [new Date(h.at*1000).toISOString().replace('T',' ').replace('.000Z',''),'prometheus:9090','prometheus',h.value];}
 async inputValue(){return this.s==='Username'?this.p.person.login:'';} async fill(v){this.p.fields[this.s]=v;}
 async evaluate(fn,arg){const p=this.p;let s=this.s;if(s.includes('#kc-passwd-update-form:visible'))s='#'+await this.getAttribute('id');if(s.includes('type=submit'))return fn({hasAttribute:()=>false});
  const form={ownerDocument:{URL:p.now},action:p.formAction(s),target:'',method:'post',querySelectorAll:sel=>[{form,name:sel.match(/name="([^"]+)"/)[1],getClientRects:()=>[1],set value(v){p.fields[sel.match(/name="([^"]+)"/)[1]]=v;}}]};return fn(form,arg);}
 async click(){const p=this.p;
  // The model has a usable API but no working Editor Create or Save control.
  if(p.native && /create|save dashboard/i.test(String(this.s)))throw Error('broken dashboard creation control');
  if(this.s==='a#mode-manual')return p.goto(await this.getAttribute('href'));if(this.parent)return p.submit(this.parent);
  const user=p.fields['input[name=user]'],password=p.fields['input[name=password]'];A.equal(user,p.person.login);A.equal(password,p.person.native);p.native=true;await p.response(C.LOGIN,{method:'POST',type:'XHR',body:JSON.stringify({user,password})});}
}
class Context extends EventEmitter {constructor(b){super();this.b=b;this.seq=0;this.cdp=new EventEmitter();this.cdp.send=async(cmd)=>{this.decision=cmd;return {frameTree:{frame:{id:'frame'}}};};}
 setDefaultTimeout(){} setDefaultNavigationTimeout(){} async cookies(){return [];}async routeWebSocket(){}async route(){} async newPage(){return this.page=new Page(this);} async newCDPSession(){return this.cdp;}pages(){return [this.page];}async close(){this.b.ctx=null;}}
module.exports.chromium={launch:async()=>({ctx:null,contexts(){return this.ctx?[this.ctx]:[];},async newContext(){A.ok(!this.ctx);return this.ctx=new Context(this);},async close(){A.ok(!this.ctx);}})};
