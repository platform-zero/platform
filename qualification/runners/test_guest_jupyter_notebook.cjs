'use strict';
// External browser, identity, TLS-hop and worker-I/O model for the source overlay
// test only. No socket, child browser, kernel, credential or service. Calls the
// original Hub entry; never intercept its login, create/read, denial or journal.
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const {hubPhase}=require('./guest_jupyterhub_phase.cjs'), rec=require('./guest_jupyterhub_record.cjs');
const {entry}=require('./guest_jupyterhub_login.cjs');
const [root,phase,fault='none']=process.argv.slice(2);
const hub=rec.origin, realm='https://auth.p0.home.arpa/realms/p0v3', edge='https://keycloak-auth.p0.home.arpa';
const roles=['alice','bob','outsider'], subjects=Object.fromEntries(roles.map((r,i)=>[r,`00000000-0000-4000-8000-00000000000${i}`]));
const site=rec.digest(fs.readFileSync(path.join(root,'vm/site-custody.json'))), running=new Set(), contexts=new Set();
const store=path.join(root,'synthetic-worker-data');
let disk=phase==='install'?{}:JSON.parse(fs.readFileSync(store));
if(fault==='changed-file')disk.doc.metadata={changed:true};
const authn=realm+'/login-actions/authenticate?client_id=p0v3-edge&execution=x&tab_id=t&session_code=s';
const required=k=>realm+'/login-actions/required-action?client_id=p0v3-edge&execution='+k+'&tab_id=t';
const cb=edge+'/oauth2/callback';
const authURL=realm+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:cb,response_type:'code',
  state:'mock',code_challenge_method:'S256',code_challenge:'A'.repeat(43),scope:'email groups openid profile'});
let actorCount=0;
class Context {
  constructor(){this.role=roles[actorCount++];assert(this.role);contexts.add(this);}
  pages(){return [this.page];} cookies(){return [];} async newPage(){return this.page=new Page(this);}
  setDefaultTimeout(){} setDefaultNavigationTimeout(){} on(){} async routeWebSocket(_pattern,cb){this.ws=cb;} async route(){}
  async newCDPSession(){return {on:(_e,cb)=>this.hop=cb,send:async cmd=>{
    if(cmd==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};
    if(cmd==='Fetch.continueRequest')this.allowed=true;
  }};}
  async allow(url,method,type,body){this.allowed=false;await this.hop({requestId:'1',request:{url,method,headers:{},postData:body&&JSON.stringify(body)},resourceType:type,frameId:'main'});return this.allowed;}
  async close(){contexts.delete(this);}
}
class Page {
  constructor(ctx){this.ctx=ctx;this.role=ctx.role;this.at='about:blank';this.req=[];this.res=[];this.frame={};this.keyboard={press:async key=>{
    assert.equal(phase,'install');assert.equal(this.role,'alice');
    if(key==='Control+Enter') {assert.equal(this.source,rec.code);this.ran=true;return;} // inert kernel I/O only
    assert.equal(key,'Control+s');assert(this.ran);disk.doc={nbformat:4,cells:[{id:'control-cell',execution_count:1,cell_type:'code',source:[this.source],outputs:[{output_type:'stream',name:'stdout',text:['55\n']}]}]};
    await this.emit(rec.paths(disk.name).contents,'PUT',200,{name:disk.name,path:disk.name,type:'notebook'},null,{content:disk.doc});
  }};}
  on(){} context(){return this.ctx;} url(){return this.at;} mainFrame(){return this.frame;}
  async waitForURL(u){assert(typeof u==='function'?u(new URL(this.at)):u===this.at);}
  waitForRequest(pred){return new Promise(resolve=>this.req.push({pred,resolve}));}
  waitForResponse(pred){return new Promise(resolve=>this.res.push({pred,resolve}));}
  async emit(url,method,status,data,from=null,body=null,kind='XHR'){
    assert(await this.ctx.allow(url,method,kind,body), 'blocked control hop: '+new URL(url).pathname);
    const req={method:()=>method,url:()=>url,frame:()=>this.frame,redirectedFrom:()=>from,isNavigationRequest:()=>kind==='Document',postDataJSON:()=>body};
    const response={url:()=>url,request:()=>req,frame:()=>this.frame,status:()=>status,json:async()=>data,
      headerValues:async key=>[{'x-auth-request-user':subjects[this.role], 'x-auth-request-email':this.role+'@p0.home.arpa',
        'x-auth-request-groups':'notebooks-web','x-auth-request-preferred-username':this.role}[key]]};
    for(const [wait,item] of [[this.req,req],[this.res,response]])for(const x of [...wait])if(x.pred(item)){wait.splice(wait.indexOf(x),1);x.resolve(item);}
    return response;
  }
  async callback(){this.edge=true;this.at=entry;return await this.emit(entry,'GET',200,null,{url:()=>cb+'?state=mock&code=c'},null,'Document');}
  async goto(u){this.at=u;this.forbidden=false;
    if(u===entry && !this.edge){this.at=authURL;return this.emit(authURL,'GET',200,null,null,null,'Document');}
    if(u.startsWith(realm+'/login-actions/action-token')){await this.emit(u,'GET',200,null,null,null,'Document');return this.callback();}
    if(u===edge+'/oauth2/auth')return this.emit(u,'GET',202,null,null,null,'Document');
    if(u===hub+'/hub/api/user')return this.emit(u,'GET',200,{name:this.role,admin:false,pending:null,server:running.has(this.role)?'/user/'+this.role+'/':null},null,null,'Document');
    if(u.startsWith(hub+'/user/') && !u.startsWith(hub+'/user/'+this.role+'/')){this.forbidden=true;return this.emit(u,'GET',fault==='soft-denial'?200:403,null,null,null,'Document');}
    if(u.startsWith(hub+'/user/alice/lab/tree/')){
      assert(running.has('alice'));assert.equal(u,rec.paths(disk.name).tree);
      const nav=await this.emit(u,'GET',200,null,null,null,'Document');
      if(fault==='recovery-write')assert.equal(await this.ctx.allow(rec.paths(disk.name).contents,'PUT','XHR',{}),false);
      await this.emit(rec.paths(disk.name).contents,'GET',200,{name:disk.name,path:disk.name,type:'notebook',content:disk.doc});
      if(fault==='landing')this.at=hub+'/hub/home';return nav;
    }
    return this.emit(u,'GET',200,null,null,null,'Document');
  }
  loc(s){return new Loc(this,s);} locator(s){return this.loc(s);} getByText(s){return this.loc(String(s));}
  getByRole(kind,opts){if(kind==='tab'){assert.equal(opts.name,fault==='other-tab' && disk.name!=='Untitled.ipynb'?'other.ipynb':disk.name);assert(opts.exact&&opts.selected);}
    return this.loc(kind==='tab'?'tab':kind==='heading'&&this.forbidden?'forbidden heading':String(opts?.name||kind));}
}
class Loc {
  constructor(p,s){this.p=p;this.s=s;} locator(s){return new Loc(this.p,this.s+' '+s);} getByText(s){return this.locator(String(s));}
  getByRole(k,o){return this.locator(o?.name||k);} filter(){return this;} first(){return this;}
  async waitFor(opt){if(this.s==='forbidden heading')assert(this.p.forbidden);if(this.s==='#stop')assert.equal(running.has(this.p.role),opt?.state!=='hidden');}
  async isVisible(){if(this.s==='#stop')return running.has(this.p.role);
    if(this.s.startsWith('#login_widget '))return [this.p.role,'a[href="/hub/logout"]'].includes(this.s.slice(14)) && !((fault==='wrong-role')&&this.p.forbidden);
    return true;}
  async count(){return this.p.forbidden && this.s==='.jp-Notebook'?0:1;}
  async innerText(){if(this.s==='#kc-totp-secret-key')return 'A'.repeat(16); if(this.s==='body')return '403 : Forbidden';
    if(this.s.endsWith(' pre'))return '55\n';if(this.s.endsWith(' .cm-content'))return fault==='wrong-cell'?'other':disk.doc.cells[0].source[0];
    if(this.s.endsWith('.jp-InputArea-prompt'))return '[1]:';throw Error('unexpected innerText');}
  async allInnerTexts(){return ['has been sent to your address '+this.p.role+'@p0.home.arpa.'];}
  async getAttribute(k){if(this.s==='tab')return 'doc-panel'; if(k==='id')return this.p.at.includes('UPDATE_PASSWORD')?'kc-passwd-update-form':'kc-totp-settings-form';
    if(this.s==='#start')return '/hub/spawn/'+this.p.role;if(this.s==='a#mode-manual')return this.p.at+'&mode=manual';throw Error('unexpected attribute');}
  async evaluate(fn,arg){const p=this.p,s=this.s;
    const action=s.startsWith('#kc-form-login')||s.startsWith('#kc-otp-login-form')?authn:p.at;
    const form={action,method:'post',target:'',ownerDocument:{URL:p.at},querySelectorAll:()=>[{form,getClientRects:()=>[1]}],hasAttribute:()=>false};
    return fn(form,arg);}
  async fill(v){if(this.s.endsWith('textbox'))this.p.nextName=v;else{assert.equal(v,rec.code);this.p.source=v;}}
  async click(){const p=this.p,s=this.s;
    if(s.includes('input[type=submit]') || s.includes('button[type="submit"]')){
      const url=s.startsWith('#kc-form-login')||s.startsWith('#kc-otp-login-form')?authn:p.at;
      const quota=s.includes('spawn_form')&&p.role==='outsider';await p.emit(url,'POST',quota?403:200,null,null,null,'Document');
      if(s.startsWith('#kc-form-login'))p.at=phase==='install'?required('UPDATE_PASSWORD'):authn;
      else if(s.startsWith('#kc-otp-login-form'))await p.callback();
      else if(s.startsWith('#kc-passwd-update-form'))p.at=required('CONFIGURE_TOTP');
      else if(s.startsWith('#kc-totp-settings-form'))p.at=required('VERIFY_EMAIL');
      else if(s.startsWith('form#spawn_form')){if(!quota){running.add(p.role);p.at=hub+'/user/'+p.role+'/lab';}}
      else p.at=hub+'/hub/home';return;
    }
    if(s==='a#mode-manual'){p.at+='&mode=manual';return;}
    if(s==='#start'){p.at=hub+'/hub/spawn/'+p.role;await p.emit(p.at,'GET',200,null,null,null,'Document');return;}
    if(s==='#stop'){await p.emit(hub+'/hub/api/users/'+p.role+'/server','DELETE',204,null);running.delete(p.role);return;}
    if(s.includes('Python 3')){assert.equal(phase,'install');disk.name='Untitled.ipynb';p.at=hub+'/user/alice/lab/tree/'+disk.name;
      await p.emit(hub+'/user/alice/api/contents','POST',201,{name:disk.name,path:disk.name,type:'notebook'},null,{type:'notebook'});return;}
    if(s==='dialog Rename'){await p.emit(hub+'/user/alice/api/contents/'+disk.name,'PATCH',200,{},null,{path:p.nextName});disk.name=p.nextName;p.at=rec.paths(disk.name).tree;}
  }
}
const io={managedNotebook:true,intentDirectory:root,browser:{newContext:async()=>new Context()},
  // Bound synthetic outer ingress; production Hub form/slot/write fences and CDP still run.
  policy:(_r,u)=>[hub,'https://auth.p0.home.arpa',edge].includes(u.origin),
  nativePassword:async()=>'b'.repeat(64),grant:async(r,kind)=>{
    if(kind==='verification-link')return realm+'/login-actions/action-token?client_id=p0v3-edge&key=x.'+Buffer.from(JSON.stringify({iss:realm,sub:subjects[r],typ:'verify-email',eml:r+'@p0.home.arpa'})).toString('base64url')+'.x';
    if(['enroll-totp','original-otp'].includes(kind))return '000000';return (kind==='issuer-initial'?'a':'d').repeat(64);
  },workerState:async r=>({journal:Buffer.from((running.has(r)?'running':'stopped')+'\n'),pending:null}),
  aliceFile:async n=>{assert.equal(n,disk.name);return Buffer.from(JSON.stringify(disk.doc));},bobWorkNames:async()=>[]};
async function main(){const packet={phase,subjects,site};if(fault==='swap-subjects')[packet.subjects.alice,packet.subjects.bob]=[packet.subjects.bob,packet.subjects.alice];
  const api=require('./guest_jupyterhub_phase.cjs');
  if(fault==='target-source'){packet.source={people:api.binding(site,subjects),name:disk.name,id:'other-cell',count:1,hash:rec.digest('target')};packet.sourcePin=api.recordPin(packet.source);}
  const oracle=await hubPhase(packet,io);assert.equal(contexts.size,0);assert.equal(running.size,0);
  const r=JSON.parse(fs.readFileSync(path.join(root,`notebook-${phase}-readback.json`)));
  assert.deepEqual(oracle,r.source);assert.equal(api.recordPin(oracle),r.sourcePin);
  if(fault==='after-ack')throw Error('synthetic driver failed after readback');
  if(phase==='install')fs.writeFileSync(store,JSON.stringify(disk),{flag:'wx',mode:0o600});}
// Unfulfilled test-side event wait must be a failure even when the JS event loop drains.
const budget=setTimeout(()=>process.exit(2),3000);
main().then(()=>{clearTimeout(budget);process.stdin.destroy();},()=>process.exit(1));
