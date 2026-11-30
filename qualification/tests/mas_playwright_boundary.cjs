'use strict';
// In-memory Playwright/issuer/MAS UI boundary. No socket, browser, account, token
// or case observation. The real driver must navigate, fill, submit and read this DOM.
const mark=s=>require('node:fs').writeFileSync(__dirname+'/../last-model-stage',s);
const ok=x=>{if(!x){require('node:fs').appendFileSync(__dirname+'/../last-model-stage',' (assert at '+new Error().stack.split('\n')[2].match(/:(\d+):(\d+)\)?$/)?.[1]+')');throw Error('unexpected synthetic browser operation');}};
const AUTH='https://auth.p0.home.arpa/realms/p0v3', MAS='https://matrix-auth.p0.home.arpa', CHAT='https://chat.p0.home.arpa';
const cb=MAS+'/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA';
const people=['chatfirst','chatsecond','chatoutside'];
class Context {
  constructor(i){this.i=i;this.jar=[];} setDefaultTimeout(){} setDefaultNavigationTimeout(){} routeWebSocket(){} on(){} route(){} close(){}
  newCDPSession(){return {on:(k,cb)=>this.guard=cb,send:async(k,v)=>{if(k==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};if(k==='Fetch.continueRequest')this.allowed=true;}};}
  async net(url,method='GET',type='Document',postData){mark('CDP '+method+' '+new URL(url).pathname);this.allowed=false;await this.guard({requestId:'id',frameId:'root',resourceType:type,request:{url,method,headers:{},postData}});ok(this.allowed);}
  cookies(){return this.jar;} addCookies(c){ok(c.length===1 && c[0].value==='synthetic-'+this.i);this.jar=c;}
  newPage(){return this.p=new Page(this);} pages(){return [this.p];}
}
class Page {
  constructor(c){this.c=c;this.i=c.i;this.login=people[this.i];this.sid='0'.repeat(25)+(this.i+1);this.dev='Original'+this.i;this.waiters=[];this.fields={};}
  url(){return this.loc;} context(){return this.c;} mainFrame(){return this;} on(){} route(k,fn){this.formRoute=fn;} unroute(){this.formRoute=null;}
  waitForRequest(pred){return new Promise(resolve=>this.waiters.push({pred,resolve}));}
  async request(url,method='GET',prev=null){await this.c.net(url,method);const r={url:()=>url,method:()=>method,frame:()=>this,isNavigationRequest:()=>true,redirectedFrom:()=>prev};for(const w of [...this.waiters])if(w.pred(r)){w.resolve(r);this.waiters.splice(this.waiters.indexOf(w),1);}this.loc=url;return r;}
  async goto(url){if(url.startsWith(CHAT+'/#')){this.view='chat';await this.request(CHAT+'/');}
    else if(url===MAS+'/account/'){await this.request(url);this.view=this.c.jar.length?'account':'provider';}
    else if(url.includes('/action-token?')){const r=await this.request(url);await this.returned(r);}
    else throw Error('unexpected navigation');return {status:()=>200};}
  async authorise(){const q=new URLSearchParams({client_id:'01J00000000000000000000001',response_type:'code',redirect_uri:CHAT+'/',state:'clientstate',code_challenge_method:'S256',code_challenge:'Z'.repeat(43),scope:'openid urn:matrix:client:api:* urn:matrix:client:device:'+this.dev});await this.request(MAS+'/authorize?'+q);this.view='provider';}
  async upstream(){const q=new URLSearchParams({client_id:'matrix-mas',response_type:'code',redirect_uri:cb,state:'issuerstate',code_challenge_method:'S256',code_challenge:'X'.repeat(43)});await this.request(AUTH+'/protocol/openid-connect/auth?'+q);this.view='login';}
  formURL(){const t={login:'authenticate',otp:'authenticate',password:'required-action',enroll:'required-action'}[this.view];const e={password:'UPDATE_PASSWORD',enroll:'CONFIGURE_TOTP'}[this.view];return AUTH+'/login-actions/'+t+'?client_id=matrix-mas'+(e?'&execution='+e:'');}
  async move(v){this.view=v;if(v==='verify')await this.request(AUTH+'/login-actions/required-action?client_id=matrix-mas&execution=VERIFY_EMAIL');else await this.request(this.formURL());}
  async submit(){mark('form-submit '+this.view);const target=this.formURL();if(this.formRoute)await this.formRoute({request:()=>({url:()=>target,method:()=>'POST',isNavigationRequest:()=>true,frame:()=>this}),fallback:()=>{},abort:()=>{throw Error('form refused');}});
    const r=await this.request(target,'POST');const f=this.fields,v=this.view;this.fields={};if(v==='login'){ok(f.username.value===this.login);await this.move(/^([135])\1{63}$/.test(f.password.value)?'password':'otp');}
    else if(v==='password'){ok(f['password-new'].value===f['password-confirm'].value);await this.move('enroll');}
    else if(v==='enroll'){ok(/^\d{6}$/.test(f.totp.value));await this.move('verify');}
    else if(v==='otp'){ok(/^\d{6}$/.test(f.otp.value));await this.returned(r);}else throw Error('foreign submit');}
  async returned(prev){const target=cb+'?code=synthetic&state=issuerstate';prev.response=async()=>({status:()=>302,headerValue:()=>target});await this.request(target,'GET',prev);
    if(this.i===2){this.view='refused';return;}this.c.jar=[{name:'test',value:'synthetic-'+this.i,domain:'matrix-auth.p0.home.arpa',path:'/',secure:true,httpOnly:true}];this.view='chat';await this.request(CHAT+'/?code=synthetic&state=clientstate');await this.c.net(MAS+'/oauth2/token','POST','Fetch','grant_type=authorization_code&client_id=01J00000000000000000000001');}
  waitForURL(fn){ok(fn(new URL(this.loc)));}waitForFunction(fn,who){ok(this.view==='chat' && who==='@'+this.login+':matrix.p0.home.arpa');}
  locator(s){return new Loc(this,s);}getByRole(r,o={}){return new Loc(this,r,o.name);}getByText(t){return new Loc(this,'text',t);}
}
class Loc {
  constructor(p,s,t){Object.assign(this,{p,s,t});}first(){return this;}filter(o){this.child=o;return this;}locator(s){return new Loc(this.p,s);}
  waitFor(){const p=this.p,s=this.s,t=this.t;if(s==='text'){
    if(t instanceof RegExp)ok(p.view==='refused' && t.test('Registration is disabled'));else ok((p.view==='account' && t==='@'+p.login+':matrix.p0.home.arpa')||(p.view==='detail' && t===p.dev));
  }else if(s==='heading')ok(p.view==='verify'&&t==='Email verification');else if(s==='p.instruction')ok(p.view==='verify' && this.child.hasText.includes(p.login+'@p0.home.arpa'));
    else if(s==='link')ok(p.view==='sessions' && this.child?.has.t===p.dev);else if(s.includes('totp-settings-form:visible'))ok(['password','enroll'].includes(p.view));else if(s.includes('otp-login-form'))ok(p.view==='otp');}
  innerText(){ok(this.s==='#kc-totp-secret-key' && this.p.view==='enroll');return ['ABCDEFGHIJKLMNOP','BCDEFGHIJKLMNOPQ','CDEFGHIJKLMNOPQR'][this.p.i];}
  getAttribute(n){const p=this.p;if(n==='id')return p.view==='password'?'kc-passwd-update-form':'kc-totp-settings-form';if(this.s==='a#mode-manual')return p.formURL()+'&mode=manual';return this.child?'/account/#/sessions/'+p.sid:'/account/#/sessions';}
  count(){return 1;}evaluate(fn,arg){const p=this.p;const form={ownerDocument:{URL:p.loc},action:p.formURL(),method:'post',target:'',hasAttribute:()=>false,
    querySelectorAll:k=>{const name=k.match(/name="([^"]+)"/)[1];return [p.fields[name]={form,name,disabled:false,readOnly:false,getClientRects:()=>[1]}];}};return fn(form,arg);}
  async click(){const p=this.p;if(this.s==='button' && this.t.test('Continue with OIDC') && p.view==='chat')return p.authorise();if(this.t==='Private Keycloak')return p.upstream();if(this.s.includes('button[type=submit]'))return p.submit();if(this.s==='a#mode-manual')return p.request(this.getAttribute('href'));if(this.s==='link'){p.loc=new URL(this.getAttribute('href'),MAS).href;p.view=this.child?'detail':'sessions';return;}throw Error('unexpected click');}
}
exports.chromium={launch:async()=>{let i=0;return {newPage:async()=>({goto:async()=>{throw Error('net::ERR_CERT_AUTHORITY_INVALID');},close(){}}),newContext:async()=>new Context(i++),close(){}};}};
