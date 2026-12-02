'use strict';
// Synthetic Playwright/HTTP boundary ONLY. Both pinned drivers and their live
// checks run unchanged. No server, browser, credential lookup or file evidence.
const {readFileSync}=require('node:fs');
const {strict:assert}=require('node:assert');
const {AUTH,APP,EDGE,HOME,SESSION}=require('../runners/guest_alertmanager_contract.cjs');
const {row,subjects,excludedGranted}=JSON.parse(readFileSync(process.env.ALERTMANAGER_OFFLINE_WORLD,'utf8'));
const realm=AUTH+'/realms/p0v3',oidc=realm+'/protocol/openid-connect/',account=realm+'/account/';
const cb=EDGE+'/oauth2/callback',code=cb+'?state=offline&code=code';
const login=client=>oidc+'auth?'+new URLSearchParams({client_id:client,redirect_uri:client==='account-console'?account:cb,
  scope:'email groups openid profile',response_type:'code',state:'offline',code_challenge:'x'.repeat(43),code_challenge_method:'S256'});
const ac=(client,step,exec)=>realm+'/login-actions/'+step+'?'+new URLSearchParams({client_id:client,tab_id:'tab',session_code:'step',execution:exec});
function response(p,url,status,previous,headers={},data=null,method='GET') {
  const req={url:()=>url,frame:()=>p,method:()=>method,isNavigationRequest:()=>true,redirectedFrom:()=>previous?.request()};
  const r={url:()=>url,status:()=>status,request:()=>req,frame:()=>p,fromServiceWorker:()=>false,headers:()=>headers,
    headerValue:k=>headers[k]??null,headerValues:k=>headers[k]?[headers[k]]:[],json:()=>data}; req.response=()=>r;return r;
}
class Page {
  constructor(ctx) { this.ctx=ctx;this.href='about:blank';this.stage='blank';this.watch=[]; }
  mainFrame(){return this;} url(){return this.href;} context(){return this.ctx;} on(name,fn){if(name==='response')this.responseListener=fn;} async close(){await this.ctx.close();}
  async hop(url,method='GET',type='Document') {
    if(!this.ctx.pause)return;
    this.ctx.allowed=undefined;
    await this.ctx.pause({requestId:'r',request:{url:url.split('#')[0],method,headers:{}},resourceType:type,frameId:'frame'});
    assert.equal(this.ctx.allowed,true,'unapproved simulated network operation');
  }
  async goto(url){
    if(url===HOME || url.startsWith(HOME+'#')){
      await this.hop(url);this.href=url;
      if(this.user){this.stage='detail';return response(this,HOME,this.user==='labowner'?200:403);}
      this.client='p0v3-edge';this.href=login(this.client);this.stage='login';await this.hop(this.href);
      return response(this,this.href,200,response(this,HOME,302,null,{location:this.href}));
    }
    if(url===account){this.client='account-console';this.href=login(this.client);this.stage='login';return response(this,this.href,200);}
    if(url===SESSION){await this.hop(url);this.href=url; assert.ok(this.user);const u=this.user;
      return response(this,url,202,null,{'x-auth-request-user':subjects[u],'x-auth-request-preferred-username':u,
        'x-auth-request-email':u+(u==='labowner'?'@p0.invalid':'@p0.home.arpa'),'x-auth-request-groups':u==='labowner'?'operators,users':excludedGranted?'operators':''});}
    if(url.startsWith(realm+'/login-actions/action-token?')){
      assert.equal(this.stage,'verify');this.href=account;this.stage='profile';this.responseListener?.({url:()=>account+'?userProfileMetadata=true',request:()=>({method:()=>'GET',resourceType:()=>'fetch'}),status:()=>this.user==='labowner'?200:403});this.emit(response(this,oidc+'token',200,null,{},
        {token_type:'bearer',access_token:'offline-userinfo-'+this.user},'POST'));return response(this,url,302);
    }
    throw Error('unrecognised synthetic URL');
  }
  emit(r){for(const w of this.watch.splice(0))if(w.pred(r))w.resolve(r);else throw Error('unexpected response');}
  waitForResponse(pred){return new Promise(resolve=>this.watch.push({pred,resolve}));}
  waitForURL(pred){assert.ok(typeof pred==='string'?this.href===pred:pred(new URL(this.href)));}
  waitForFunction(_,dom){assert.equal(dom.username,this.user);return Promise.resolve({dispose:async()=>{}});}
  getByText(text){assert.equal(text,row.comment);return this.locator('comment');}
  getByRole(){return this.locator('role');}
  async evaluate(fn,arg){
    if(!arg?.path)return false; // issuer anonymous disclosure DOM has no private fields
    assert.equal(arg.path,'/api/v2/silence/'+row.id);await this.hop(APP+arg.path,'GET','Fetch');
    global.location=new URL(this.href);global.fetch=async()=>({url:APP+arg.path,status:200,body:new Response(JSON.stringify(row)).body});
    return fn(arg);
  }
  form(){const exec={login:'entry',otp:'otp',password:'UPDATE_PASSWORD',totp:'CONFIGURE_TOTP',verify:'VERIFY_EMAIL'}[this.stage];
    return ac(this.client,['login','otp'].includes(this.stage)?'authenticate':'required-action',exec);}
  async click(selector){
    if(selector.includes('#mode-manual')){this.href=this.form()+'&mode=manual';return;}
    await this.hop(this.form(),'POST');
    if(this.stage==='login'){assert.ok(this.user);this.stage=this.client==='p0v3-edge'?'otp':'password';this.href=this.form();return;}
    if(this.stage==='otp'){await this.hop(code);await this.hop(HOME);this.href=HOME;this.stage='home';
      this.emit(response(this,HOME,this.user==='labowner'?200:403,response(this,code,302,null,{location:HOME})));return;}
    if(this.stage==='password')this.stage='totp';else if(this.stage==='totp')this.stage='verify';else throw Error('unexpected form click');
    this.href=this.form();
  }
  locator(selector){const p=this,form={action:this.form(),method:'post',target:'',ownerDocument:{URL:this.href},
    querySelector:s=>s==='input[type=submit], button[type=submit]'?{form,hasAttribute:()=>false}:null,
    querySelectorAll:s=>[{form,disabled:false,readOnly:false,getClientRects:()=>[1],name:s.match(/name="(.*?)"/)[1],
      set value(v){if(this.name==='username')p.user=v;}}]};
    const at={locator:s=>p.locator(selector+' '+s),first:()=>at,waitFor:async()=>{},count:async()=>1,
      inputValue:async()=>'',fill:async v=>{if(selector.includes('username'))p.user=v;},filter:()=>at,isVisible:async()=>true,
      evaluate:async fn=>{if(selector==='body')return p.user==='labowner'?row.comment+'\ncase="'+row.matchers[0].value+'"':'Forbidden';
        if(selector.includes('type=submit'))return true;return fn(form);},
      evaluateAll:async(fn,labels)=>{assert.equal(selector,'.form-group.row:visible');assert.deepEqual(labels,['ID','Created by','Comment','Matchers']);
        assert.equal(p.user,'labowner');return {ID:row.id,'Created by':row.createdBy,Comment:row.comment,Matchers:'case="'+row.matchers[0].value+'"'};},
      innerText:async()=>p.user==='labowner'?'ABCDEFGHIJKLMNOP':'BBCDEFGHIJKLMNOP',getAttribute:async k=>k==='id'?(p.stage==='password'?'kc-passwd-update-form':'kc-totp-settings-form'):p.form()+'&mode=manual',
      click:()=>p.click(selector)};
    // Playwright locator.evaluate passes the argument through to the page function.
    const ev=at.evaluate;at.evaluate=(fn,a)=>a?fn(form,a):ev(fn);return at;
  }
}
class Context {
  constructor(browser){this.browser=browser;this.page=null;}
  pages(){return this.page?[this.page]:[];}cookies(){return [];} setDefaultTimeout(){}setDefaultNavigationTimeout(){} async routeWebSocket(){}async route(){}on(){}
  async newPage(){return this.page=new Page(this);}
  async newCDPSession(){return {on:(name,fn)=>{assert.equal(name,'Fetch.requestPaused');this.pause=fn;},send:async n=>{
    if(n==='Page.getFrameTree')return {frameTree:{frame:{id:'frame'}}};if(n==='Fetch.continueRequest')this.allowed=true;if(n==='Fetch.failRequest')this.allowed=false;}};}
  async close(){this.browser.set.delete(this);}
}
module.exports={chromium:{launch:async()=>({set:new Set(),contexts(){return [...this.set];},async newContext(){const c=new Context(this);this.set.add(c);return c;},async close(){}})}};
