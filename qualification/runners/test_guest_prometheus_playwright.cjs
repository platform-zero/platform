'use strict';
// External browser + endpoint model, only loaded from the disposable test's
// node_modules/playwright. Never imported/pinned by the appliance. No network.
const fs=require('node:fs'),vm=require('node:vm'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const model=process.env.METRICS_TEST_DISK, phase=process.env.METRICS_TEST_BOOT, fault=process.env.METRICS_TEST_FAULT;
const db=JSON.parse(fs.readFileSync(model));
const auth='https://auth.p0.home.arpa/realms/p0v3',oidc=auth+'/protocol/openid-connect/',account=auth+'/account/',
  edge='https://keycloak-auth.p0.home.arpa/oauth2/',cb=edge+'callback',app='https://prometheus.p0.home.arpa',entry=app+'/query';
const url=(head,params)=>head+'?'+new URLSearchParams(params);
const verifier='v'.repeat(48), challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
function authorization(client,redirect){return url(oidc+'auth',{client_id:client,redirect_uri:redirect,state:'state',response_type:'code',
  code_challenge:challenge,code_challenge_method:'S256',scope:'openid profile email groups'});}
const form=url(auth+'/login-actions/authenticate',{client_id:'p0v3-edge',execution:'auth',tab_id:'tab',session_code:'unit'});
const required=id=>url(auth+'/login-actions/required-action',{client_id:'p0v3-edge',tab_id:'tab',execution:id,session_code:'unit'});
function otp(seed){const bits=[...seed].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('');
  const key=Buffer.from(bits.match(/.{8}/g).map(s=>parseInt(s,2))), b=Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));const m=crypto.createHmac('sha256',key).update(b).digest();
  return String((m.readUInt32BE(m[31]&15)&0x7fffffff)%1000000).padStart(6,'0');}
const predecessor=process.argv.at(-1)===auth;
let contexts=[];
class Context {
  constructor(){this.listeners={};this.p=new Page(this);this.cdp={on:(n,f)=>this.listeners[n]=f,send:async(n,v)=>{
    if(n==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};if(n==='Fetch.failRequest')throw Error('refused');
    if(n==='Fetch.continueRequest')this.p.allowed=true;}};}
  setDefaultTimeout(){} setDefaultNavigationTimeout(){} async cookies(){return [];} async routeWebSocket(){} async route(){} on(){}
  async newPage(){return this.p;} pages(){return [this.p];} async newCDPSession(){return this.cdp;}
  async close(){contexts=contexts.filter(c=>c!==this);}
}
class Page {
  constructor(ctx){this.ctx=ctx;this.here='about:blank';this.wait=[];this.frame={};}
  on(n,f){if(n==='response')this.notify=f;} mainFrame(){return this.frame;} url(){return this.here;}
  async event(u,method='GET',type='Document',status=200,{prev=null,location=null,body=null,data=null,headers={}}={}){
    this.allowed=predecessor;if(!predecessor)await this.ctx.listeners['Fetch.requestPaused']({requestId:'unit',request:{url:u,method,headers:{},postData:body},resourceType:type,frameId:'main'});
    assert.ok(this.allowed);if(type==='Document')this.here=u;
    const req={url:()=>u,method:()=>method,frame:()=>this.frame,isNavigationRequest:()=>type==='Document',redirectedFrom:()=>prev?.request()||null,
      response:async()=>r,postData:()=>body,headers:()=>({'content-type':'application/x-www-form-urlencoded'})};
    const r={url:()=>u,request:()=>req,status:()=>status,frame:()=>this.frame,fromServiceWorker:()=>false,
      headerValue:async k=>k==='date'?(assert.equal(phase,'first-use'),new Date(db.end*1000).toUTCString()):location,
      headerValues:async k=>headers[k]||[],json:async()=>data,text:async()=>status===403?'Forbidden':''};
    for(const w of [...this.wait])if(w.f(r)){this.wait.splice(this.wait.indexOf(w),1);w.resolve(r);}return r;
  }
  async goto(u){
    if(process.argv.includes('untrusted')){await this.event(u);throw Error('net::ERR_CERT_AUTHORITY_INVALID');}
    if(predecessor && u===account && !this.session)return this.event(authorization('account-console',account));
    if(u===entry && !this.session){const login=authorization('p0v3-edge',cb);const prev=await this.event(entry,'GET','Document',302,{location:login});return this.event(login,'GET','Document',200,{prev});}
    if(u===entry)return this.product();
    if(u===edge+'auth'){
      const a=this.session,h={};if(a){for(const [k,v] of Object.entries({user:a.subject,'preferred-username':a.login,email:a.email,groups:a.groups}))if(v)h['x-auth-request-'+k]=[v];}
      return this.event(u,'GET','Document',a?202:401,{headers:h});}
    if(u===account){assert.ok(this.session?.verified);await this.event(u);await this.event(authorization('account-console',account));
      await this.event(url(account,{state:'state',code:'ac'}));await this.event(oidc+'token','POST','Fetch',200,{body:new URLSearchParams({client_id:'account-console',grant_type:'authorization_code',redirect_uri:account,code:'ac',code_verifier:verifier}).toString(),data:{token_type:'Bearer',access_token:'unit-account-token'}});this.here=account;return;}
    assert.ok(this.pending && u===(predecessor?db.ownerLink:db.link) && this.step==='VERIFY_EMAIL');await this.event(u);this.pending.verified=true;this.persist();return this.callback();
  }
  persist(){assert.equal(phase,'first-use');fs.writeFileSync(model,JSON.stringify(db));}
  async callback(){this.session=this.pending;
    if(predecessor){await this.event(account);await this.event(oidc+'token','POST','Fetch',200,{data:{token_type:'Bearer',access_token:'unit-account-token'}});
      this.notify?.({url:()=>account+'?userProfileMetadata=true',status:()=>200,request:()=>({method:()=>'GET',resourceType:()=>'fetch'})});return;}
    const prev=await this.event(url(cb,{state:'state',code:'edge'}),'GET','Document',302,{location:entry});return this.product(prev);}
  async product(prev){const forbidden=this.session.groups!=='operators,users';return this.event(entry,'GET','Document',forbidden?(fault==='redirect-denial'&&phase==='restore'?302:403):200,{prev});}
  async waitForURL(target){assert.ok(typeof target==='function'?target(new URL(this.here)):target===this.here);}
  waitForResponse(f){return new Promise(resolve=>this.wait.push({f,resolve}));}
  getByRole(type,{name}){return this.locator(type+':'+name);}
  locator(selector){const p=this;
    return {first:()=>p.locator(selector),isVisible:async()=>true,locator:s=>p.locator(selector+' '+s),filter:()=>p.locator(selector),count:async()=>selector.includes('.cm-content')?0:1,
      waitFor:async()=>{},inputValue:async()=>'',getAttribute:async k=>k==='href'?required('CONFIGURE_TOTP')+'&mode=manual':p.id(),
      innerText:async()=>p.pending.seed,allInnerTexts:async()=>selector==='p.instruction'?['A message has been sent to your address '+p.pending.email+'.']:
        ['process_start_time_seconds{instance="prometheus:9090",job="prometheus"}',p.pairs.map(([t,v])=>v+' @'+t).join(' ')],
      evaluate:async(fn,args)=>{if(selector.includes('button[type=submit]'))return fn({hasAttribute:()=>false});
        const f={ownerDocument:{URL:p.here},action:p.step && !p.session && p.step!=='otp'?required(p.step):form,method:'post',target:'',
          querySelectorAll:n=>{const el={form:f,name:n.split('"')[1],getClientRects:()=>[1],set value(v){(p.fields??={})[n.split('"')[1]]=v;}};return [el];}};return fn(f,args);},
      fill:async v=>{if(predecessor){const n=/input\[name=([a-z-]+)\]$/.exec(selector)[1];(p.fields??={})[n]=v;}else{assert.equal(selector,'.cm-content[contenteditable="true"]');p.query=v;}}, click:async()=>{
        if(selector==='tab:Table')return;
        if(selector==='button:Execute'){
          const match=/^process_start_time_seconds\{instance="prometheus:9090",job="prometheus"\}\[60s\] @ ([1-9][0-9]{9})$/.exec(p.query);assert.ok(match);
          const e=Number(match[1]);p.pairs=db.samples.filter(([t])=>e-60<t&&t<=e).map(([t,v])=>[t+(fault==='shift-history'&&phase==='restore'?1:0),v]);
          const data={status:'success',data:{resultType:'matrix',result:[{metric:{__name__:'process_start_time_seconds',instance:'prometheus:9090',job:'prometheus'},values:p.pairs}]}};
          if(fault==='recovery-write' && phase==='restore'){
            // Model a UI swallowing a denied write. The phase must still fail.
            await p.event(app+'/offline-only','POST','Fetch').catch(()=>{});
          }
          await p.event(app+'/api/v1/query','POST','Fetch',200,{body:new URLSearchParams({query:p.query}).toString(),data});return;}
        if(selector==='a#mode-manual'){await p.event(required('CONFIGURE_TOTP')+'&mode=manual');return;}
        assert.ok(selector.includes('button[type=submit]'));await p.submit();}};
  }
  id(){return this.step==='UPDATE_PASSWORD'?'kc-passwd-update-form':'kc-totp-settings-form';}
  async submit(){const fields=this.fields;this.fields=null;
    if(fields.username){this.pending=db.people[fields.username];assert.ok(this.pending && this.pending.password===fields.password);await this.event(form,'POST');
      this.step=this.pending.verified?'otp':'UPDATE_PASSWORD';if(this.step!=='otp')await this.event(required(this.step));return;}
    if(this.step==='otp'){assert.equal(fields.otp,otp(this.pending.seed));await this.event(form,'POST');await this.callback();return;}
    assert.equal(phase,'first-use');await this.event(required(this.step),'POST');
    if(this.step==='UPDATE_PASSWORD'){assert.notEqual(fields['password-new'],this.pending.password);assert.equal(fields['password-confirm'],fields['password-new']);
      this.pending.password=fields['password-new'];this.step='CONFIGURE_TOTP';}
    else{assert.equal(this.step,'CONFIGURE_TOTP');assert.equal(fields.totp,otp(this.pending.seed));this.step='VERIFY_EMAIL';}
    await this.event(required(this.step));}
  async waitForFunction(fn,arg){const a=this.session;assert.ok(a.verified);const document={querySelector:()=>({}),forms:[{querySelectorAll:s=>[{value:s.includes('username')?a.login:a.email,getBoundingClientRect:()=>({width:4,height:4})}]}]};
    assert.ok(vm.runInNewContext('('+fn+')(arg)',{arg,document,location:new URL(this.here),getComputedStyle:()=>({visibility:'visible'})}));return {dispose:async()=>{}};}
  async evaluate(fn,arg){if(predecessor)return vm.runInNewContext('('+fn+')(arg)',{arg,document:{body:{innerText:'Login'},querySelectorAll:()=>[]}});
    return vm.runInNewContext('('+fn+')(arg)',{arg,location:new URL(this.here),fetch:async(u,opts)=>{
    assert.equal(u,oidc+'userinfo');assert.equal(opts.headers.Authorization,'Bearer unit-account-token');await this.event(u,'GET','Fetch');const a=this.session;
    return {url:u,status:200,json:async()=>({sub:fault==='wrong-subject'&&phase==='restore'&&!a.groups?db.people.labowner.subject:a.subject,preferred_username:a.login,email:a.email,email_verified:a.verified})};}});}
}
module.exports={chromium:{launch:async()=>({contexts:()=>contexts,newContext:async()=>{const c=new Context();contexts.push(c);return c;},close:async()=>{if(!predecessor)assert.equal(contexts.length,0);contexts=[];}})}};
