'use strict';
// External Playwright / product I/O double ONLY for the source-copy test. Not
// in the runner closure. No network, startable browser, grants or receipts. The
// real CDP gate, nativeSubmit, sign-in, Desk selectors and driver protocol run.
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),crypto=require('node:crypto');
const app='https://erp.p0.home.arpa', auth='https://auth.p0.home.arpa', edge='https://keycloak-auth.p0.home.arpa';
const login=app+'/login', base=auth+'/realms/p0v3', cb=edge+'/oauth2/callback';
const file=path.join(__dirname,'../../product-model.json');
const get=()=>JSON.parse(fs.readFileSync(file)),put=x=>fs.writeFileSync(file,JSON.stringify(x));
const need=x=>{if(!x)throw Error('offline model mismatch');};
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const stamp='2026-01-03 09:05:00.123456';
const params=(o)=>new URLSearchParams(o).toString();
function req(url,method,prior,p){return {url:()=>url,method:()=>method,redirectedFrom:()=>prior,frame:()=>p,isNavigationRequest:()=>true};}
function reply(q,status,data={},headers={}){const r={url:q.url,status:()=>status,request:()=>q,frame:q.frame,json:async()=>data,
 headerValue:async k=>headers[k]??null,headerValues:async k=>headers[k]?[headers[k]]:[],fromServiceWorker:()=>false};q.response=async()=>r;return r;}
class Context {
 constructor(browser){this.browser=browser;this.pg=new Page(this);this.cdp={on:(k,f)=>{if(k==='Fetch.requestPaused')this.policy=f;},send:async(method)=>{
 if(method==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};if(method==='Fetch.continueRequest')this.allowed=true;if(method==='Fetch.failRequest')this.allowed=false;}};}
 setDefaultTimeout(){} setDefaultNavigationTimeout(){} async cookies(){return [];} async routeWebSocket(){} async route(_,f){this.guard=f;}on(){}async newPage(){return this.pg;}pages(){return [this.pg];}async newCDPSession(){return this.cdp;}async close(){this.browser.list=[];}
 async request(url,method,type,body){const p=this.pg,q=req(url,method,null,p);let allowed=false;
 await this.guard({request:()=>q,continue_:null,continue:async()=>{allowed=true;},abort:async()=>{allowed=false;}});need(allowed);
 this.allowed=false;await this.policy({requestId:'r',request:{url,method,postData:body,headers:{}},resourceType:type,frameId:'root'});return this.allowed;}
}
class Page {
 constructor(ctx){this.ctx=ctx;this.here='about:blank';this.screen='entry';this.wait=[];this.fields={};}
 url(){return this.here;}page(){return this;}mainFrame(){return this;} on(){}locator(s){return new Loc(this,s);}getByRole(role,o){return new Loc(this,'role:'+o.name);}getByText(rx){return new Loc(this,'text',rx);}
 async waitForURL(pred){need(typeof pred==='function'?pred(new URL(this.here)):pred===this.here);}
 waitForResponse(pred){return new Promise(resolve=>this.wait.push({pred,resolve}));}
 async hop(url,method='GET',type='Document',body=null,status=200,prior=null,data={},headers={}){
   if(!await this.ctx.request(url,method,type,body))throw Error('blocked in offline browser');
   const r=reply(req(url,method,prior,this),status,data,headers);if(type==='Document')this.here=url;
   this.wait=this.wait.filter(w=>{if(!w.pred(r))return true;w.resolve(r);return false;});return r;
 }
 authURL(){return base+'/protocol/openid-connect/auth?'+params({client_id:'p0v3-edge',redirect_uri:cb,response_type:'code',scope:'openid email groups profile',state:'state01',code_challenge_method:'S256',code_challenge:'x'.repeat(43)});}
 formURL(kind=this.screen){const required=['change','totp','verify'].includes(kind);return base+'/login-actions/'+(required?'required-action':'authenticate')+'?'+params({client_id:'p0v3-edge',tab_id:'modeltab',execution:({change:'UPDATE_PASSWORD',totp:'CONFIGURE_TOTP',verify:'VERIFY_EMAIL'})[kind]||'form01',session_code:'code01'});}
 async finish(url,method){const where=cb+'?'+params({code:'onecode',state:'state01'});const a=await this.hop(url,method,'Document',null,302,null,{}, {location:where});const b=await this.hop(where,'GET','Document',null,302,a.request(),{}, {location:login});this.edge=true;this.screen='erp-login';return this.hop(login,'GET','Document',null,200,b.request());}
 async goto(url){
   if(process.argv.at(-1)==='untrusted')throw Error('net::ERR_CERT_AUTHORITY_INVALID');
   if(url===login&&!this.edge){const u=this.authURL(),a=await this.hop(url,'GET','Document',null,302,null,{}, {location:u});this.screen='kc-login';return this.hop(u,'GET','Document',null,200,a.request());}
   if(url.startsWith(base+'/login-actions/action-token?')){need(this.screen==='verify');const db=get();db.people[this.user].enrolled=true;put(db);return this.finish(url,'GET');}
   if(url===edge+'/oauth2/auth'){const a=get().people[this.user];return this.hop(url,'GET','Document',null,202,null,{}, {'x-auth-request-user':a.subject,'x-auth-request-preferred-username':this.user,'x-auth-request-email':a.email,'x-auth-request-groups':a.groups});}
   if(url===login)this.screen='erp-login';
   const r=await this.hop(url);if(url.startsWith(app+'/app/')){const [dt,id]=new URL(url).pathname.slice(5).split('/');this.doc=null;this.screen='desk';
     if(id){const db=get();if(dt==='company'){need(db.company.name===decodeURIComponent(id));this.doc=db.company;}
       if(dt==='customer'){need(db.customer?.name===decodeURIComponent(id));if(this.user==='labowner')this.doc=db.customer;else this.screen='denied';
         if(get().fault==='recovery-write' && this.user==='labowner')await this.ctx.request(app+'/api/method/frappe.desk.form.save.savedocs','POST','XHR','action=Save');}
     }this.fields={...this.doc};}return r;
 }
 async api(p){const db=get(),a=db.people[this.user];let data,status=200;
   if(p==='/api/method/frappe.auth.get_logged_user')data={message:db.fault==='wrong-actor'&&this.user!=='labowner'?'Guest':a.email};
   else if(p.startsWith('/api/resource/Company/')){need(this.user==='labowner');data={data:db.company};}
   else if(p.startsWith('/api/resource/Customer/')){if(this.user==='labowner')data={data:db.customer};else{status=403;data={exc_type:'PermissionError'};}}
   else throw Error('unmodeled read');await this.hop(app+p,'GET','Fetch',null,status,null,data);return {status,json:async()=>data};
 }
 world(){const a=get().people[this.user],frm=this.doc?{doc:this.doc,doctype:this.doc.doctype}:null;
   const frappe={user_roles:a?[a.role,'All']:[]};return {window:{frappe,cur_frm:frm},frappe,cur_frm:frm,fetch:p=>this.api(p)};}
 async evaluate(fn,arg){return vm.runInNewContext('('+fn+')(arg)',{...this.world(),arg});}async waitForFunction(fn,arg){need(await this.evaluate(fn,arg));}
 async submit(sel){
   if(sel.includes('form-login') && !sel.includes('kc-form-login')){const a=get().people[this.user];need(this.fields.email===a.email && hash(this.fields.pw)===a.native);
     await this.hop(app+'/api/method/login','POST','XHR',params({usr:this.fields.email,pwd:this.fields.pw}));await this.hop(app+'/app');this.screen='desk';return;}
   const u=this.formURL();let db=get();
   if(this.screen==='kc-login'){this.user=this.fields.username;const a=db.people[this.user];need(a && hash(this.fields.password)===(a.enrolled?a.replacement:a.temporary));await this.hop(u,'POST');this.screen=a.enrolled?'otp':'change';await this.hop(this.formURL());}
   else if(this.screen==='change'){need(this.fields['password-new']===this.fields['password-confirm']);db.people[this.user].replacement=hash(this.fields['password-new']);put(db);await this.hop(u,'POST');this.screen='totp';await this.hop(this.formURL());}
   else if(this.screen==='totp'){need(/^\d{6}$/.test(this.fields.totp));await this.hop(u,'POST');this.screen='verify';await this.hop(this.formURL());}
   else if(this.screen==='otp'){need(/^\d{6}$/.test(this.fields.otp));await this.finish(u,'POST');}
   else throw Error('no modeled form');
 }
 async save(){let db=get();need(this.user==='labowner'&&!db.customer);const doc={...this.fields,doctype:'Customer',name:'new-customer-1',owner:db.people[this.user].email,docstatus:0,__islocal:1};
   const record={...doc,name:'CUST-001',__islocal:0,creation:stamp};await this.hop(app+'/api/method/frappe.desk.form.save.savedocs','POST','XHR',params({doc:JSON.stringify(doc),action:'Save'}),200,null,{docs:[record]});db.customer=record;put(db);this.doc=record;}
}
class Loc {
 constructor(page,sel,rx){this.p=page;this.s=sel;this.rx=rx;}locator(s){return new Loc(this.p,this.s+' '+s);}getByRole(_,o){return new Loc(this.p,this.s+' role:'+o.name);}first(){return this;}filter(){return this;}
 async waitFor(){if(this.s==='text')need(this.rx.test(this.p.screen==='denied'?'Not Permitted':''));}
 async getAttribute(k){if(k==='id')return this.p.screen==='change'?'kc-passwd-update-form':'kc-totp-settings-form';if(k==='href')return this.p.formURL('totp')+'&mode=manual';throw Error('model attribute');}
 async allInnerTexts(){return ['Verification has been sent to your address '+get().people[this.p.user].email+'.'];}
 async innerText(){return this.s.includes('secret-key')?(this.p.user==='labowner'?'A':'B').repeat(32):this.p.screen==='denied'?'Not Permitted':'';}
 async evaluateAll(fn){return fn([]);}async count(){return 1;}
 field(){return (this.s.match(/data-fieldname="(\w+)"/)||[])[1] || (this.s.includes('login_email')?'email':this.s.includes('login_password')?'pw':null);}
 async fill(v){need(this.field());this.p.fields[this.field()]=v;}async press(k){need(k==='Tab');}async selectOption(o){this.p.fields[this.field()]=o.label;}
 async evaluate(fn,arg){const p=this.p,k=this.field();if(k)return fn({matches:()=>true,value:p.fields[k]});
   if(this.s.includes('input[type=submit]'))return fn({hasAttribute:()=>false});
   const form={ownerDocument:{URL:p.here},action:p.formURL(),method:'post',target:''};form.querySelectorAll=s=>{const name=s.match(/name="([\w-]+)"/)[1];return [{form,name,getClientRects:()=>[1],set value(v){p.fields[name]=v;}}];};return fn(form,arg);}
 async click(){const p=this.p;if(this.s.includes('#mode-manual'))return p.hop(await this.getAttribute('href'));if(this.s.includes('primary-action'))return p.save();
   if(this.s.includes('Add Customer')){p.fields={};return;}if(this.s.includes('Edit Full Form'))return;return p.submit(this.s);}
}
module.exports={chromium:{launch:async()=>{const b={list:[],contexts(){return this.list;},async newContext(){need(!this.list.length);const c=new Context(this);this.list=[c];return c;},async close(){}};return b;}}};
