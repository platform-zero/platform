'use strict';
// Test-only Playwright boundary. No sockets, DOM engine, kernel, interpreter, or
// app sessions. Model a stock-shaped document; do NOT import any runner assertion.
const assert=require('node:assert/strict'),fs=require('node:fs');
const U='https://notebooks.p0.home.arpa',A='https://auth.p0.home.arpa',E='https://keycloak-auth.p0.home.arpa',R=A+'/realms/p0v3';
const entry=U+'/hub/login?next=%2Fhub%2Fhome', cb=E+'/oauth2/callback',fixture=process.env.HUB_DOUBLE_DOC;
const phase=process.env.HUB_DOUBLE_PHASE, roles=['alice','bob','outsider'], code='print(sum(range(11)))';
const uid=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const oid=R+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:cb,response_type:'code',state:'opaque',code_challenge_method:'S256',code_challenge:'a'.repeat(43),scope:'email groups openid profile'});
const auth=R+'/login-actions/authenticate?client_id=p0v3-edge&execution=x&tab_id=t&session_code=s';
const action=n=>R+'/login-actions/required-action?client_id=p0v3-edge&tab_id=t&execution='+n;
const worker=(r='/')=>U+'/user/'+r;const live=new Set();
class Browser {
 constructor(){this.index=0;}
 async newPage(){return {goto:()=>Promise.reject(Error('net::ERR_CERT_AUTHORITY_INVALID')),close:()=>{}};}
 async newContext(){return new Context(roles[this.index++]);}
 async close(){assert.equal(live.size,0);}
}
class Context {
 constructor(who){this.who=who;}
 setDefaultTimeout(){} setDefaultNavigationTimeout(){} cookies(){return [];} pages(){return [this.page];} routeWebSocket(){} route(){} close(){} on(){}
 async newPage(){return this.page=new Page(this,this.who);}
 async newCDPSession(){const ctx=this;return {on(_,fn){ctx.pause=fn;},async send(op){if(op==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};if(op.startsWith('Fetch.') && op!=='Fetch.enable')ctx.allowed=op==='Fetch.continueRequest';}};}
}
class Page {
 constructor(ctx,who){this.ctx=ctx;this.role=who;this.at='about:blank';this.state='new';this.res=[];this.reqs=[];this.events={};this.keyboard={press:k=>this.press(k)};}
 context(){return this.ctx;}mainFrame(){return this;}url(){return this.at;} async waitForURL(v){assert.ok(typeof v==='function'?v(new URL(this.at)):v===this.at);} on(k,v){this.events[k]=v;}
 routeWebSocket(_,fn){this.socket=fn;}
 waitForRequest(p){return new Promise(resolve=>this.reqs.push({p,resolve}));}waitForResponse(p){return new Promise(resolve=>this.res.push({p,resolve}));}
 async io(url,m='GET',status=200,body=null,data={},doc=false,redir=null,headers={}){
  this.ctx.allowed=false;await this.ctx.pause({requestId:'1',resourceType:doc?'Document':'XHR',frameId:'root',request:{url,method:m,postData:body&&JSON.stringify(body),headers:{}}});
  assert.ok(this.ctx.allowed,'offline HTTP policy');const req={url:()=>url,frame:()=>this,method:()=>m,redirectedFrom:()=>redir&&({url:()=>redir}),isNavigationRequest:()=>doc,postDataJSON:()=>body};
  const response={url:()=>url,status:()=>status,request:()=>req,frame:()=>this,json:async()=>data,headerValues:async k=>[headers[k]]};
  if(doc)this.at=url;
  for(const [list,v] of [[this.reqs,req],[this.res,response]])for(const item of [...list])if(item.p(v)){list.splice(list.indexOf(item),1);item.resolve(v);}
  if(this.events.response)await this.events.response(response);return response;
 }
 async goto(url){if(url===entry && this.state==='new'){
   await this.io(entry,'GET',302,null,{},true);await this.io(E+'/oauth2/start?rd='+encodeURIComponent(entry),'GET',302,null,{},true);this.state='auth';return this.io(oid,'GET',200,null,{},true);
  }if(url.startsWith(R+'/login-actions/action-token')){await this.io(url,'GET',302,null,{},true);return this.returned();}
  if(url===E+'/oauth2/auth')return this.io(url,'GET',202,null,{},true,null,{'x-auth-request-user':uid(roles.indexOf(this.role)+1),'x-auth-request-preferred-username':this.role,'x-auth-request-groups':'notebooks-web','x-auth-request-email':this.role+'@p0.home.arpa'});
  if(url===U+'/hub/api/user')return this.io(url,'GET',200,null,{name:this.role,admin:false,pending:null,server:live.has(this.role)?'/user/'+this.role+'/':null},true);
  if(url.startsWith(worker('alice/lab/tree/')) && this.role==='alice'){
    const nav=await this.io(url,'GET',200,null,{},true);const {name,doc}=JSON.parse(fs.readFileSync(fixture));assert.ok(url.endsWith('/'+name));this.name=name;this.nb=doc;
    await this.io(worker('alice/api/contents/'+name),'GET',200,null,{name,path:name,type:'notebook',content:doc});return nav;
  }
  const foreign=url.startsWith(U+'/user/') && !url.startsWith(worker(this.role+'/'));return this.io(url,'GET',foreign?403:200,null,{},true);
 }
 async returned(){const back=cb+'?state=opaque&code=c';await this.io(back,'GET',302,null,{},true);this.state='edge';return this.io(entry,'GET',200,null,{},true,back);}
 locator(s){return new Loc(this,s);}getByText(s){return new Loc(this,'text:'+s);}getByRole(s,o){return new Loc(this,s+':'+(o?.name??''));}
 async submit(){
  if(this.state==='auth'){await this.io(auth,'POST',302,null,{},true);this.state=phase==='install'?'change':'otp';if(this.state==='change')await this.io(action('UPDATE_PASSWORD'),'GET',200,null,{},true);return;}
  if(this.state==='otp'){await this.io(auth,'POST',302,null,{},true);return this.returned();}
  if(this.state==='change' || this.state==='enroll'){await this.io(this.at,'POST',302,null,{},true);this.state=this.state==='change'?'enroll':'verify';await this.io(action(this.state==='enroll'?'CONFIGURE_TOTP':'VERIFY_EMAIL'),'GET',200,null,{},true);return;}
  if(this.state==='edge'){await this.io(entry,'POST',302,null,{},true);this.state='hub';return this.goto(U+'/hub/home');}
  assert.equal(this.at,U+'/hub/spawn/'+this.role);const ok=this.role!=='outsider';await this.io(this.at,'POST',ok?302:403,null,{},true);if(ok){assert.ok(!live.has(this.role));live.add(this.role);return this.goto(worker(this.role+'/lab'));}
 }
 async create(){const w=worker('alice/api/');await this.io(w+'contents','POST',201,{type:'notebook'},{type:'notebook',name:'Untitled.ipynb',path:'Untitled.ipynb'});
  // The REST create acknowledgement resolves before the launcher opens its session.
  await new Promise(r=>setImmediate(r));this.at=worker('alice/lab/tree/Untitled.ipynb');const m={name:'Untitled.ipynb',type:'notebook',path:'Untitled.ipynb',kernel:{name:'python3'}};
  await this.io(w+'sessions','POST',201,m,{...m,id:uid(20),kernel:{name:'python3',id:uid(21)}});
  const ws={url:()=>w.replace('https:','wss:')+'kernels/'+uid(21)+'/channels?session_id='+uid(22),onMessage:fn=>{this.message=fn;},connectToServer:()=>({send:raw=>{const m=JSON.parse(raw);assert.ok(['kernel_info_request','execute_request'].includes(m.header.msg_type));if(m.header.msg_type==='execute_request'){assert.deepEqual(m.content,{code,silent:false,store_history:true,user_expressions:{},allow_stdin:false,stop_on_error:true});this.nb={nbformat:4,cells:[{id:'fixture-cell',cell_type:'code',execution_count:1,source:[code],outputs:[{output_type:'stream',name:'stdout',text:['55\n']}]}]};}},close:()=>{}}),close:()=>{throw Error('offline channel refused');}};
  this.socket(ws);this.send('kernel_info_request',{});
 }
 send(type,content){this.message(JSON.stringify({channel:'shell',header:{session:uid(22),msg_id:uid(type==='execute_request'?24:23),msg_type:type},parent_header:{},metadata:{},content,buffers:[]}));}
 async press(k){if(k==='Control+Enter'){assert.equal(this.input,code);this.send('execute_request',{code,silent:false,store_history:true,user_expressions:{},allow_stdin:false,stop_on_error:true});}else {assert.equal(k,'Control+s');await this.io(worker('alice/api/contents/'+this.name),'PUT',200,{type:'notebook',format:'json',content:this.nb},{type:'notebook',name:this.name,path:this.name});fs.writeFileSync(fixture,JSON.stringify({name:this.name,doc:this.nb}),{flag:'wx',mode:0o600});}}
}
class Loc {
 constructor(page,s){this.p=page;this.s=String(s);}locator(s){return new Loc(this.p,this.s+' '+s);}getByRole(s,o){return this.locator(s+':'+(o?.name??''));}getByText(s){return this.locator('text:'+s);}first(){return this;}filter(){return this;}
 async count(){return this.s==='.jp-Notebook'?0:1;}async waitFor(){}async isVisible(){return this.s==='#stop'?live.has(this.p.role):true;}
 async evaluate(fn,arg){const {p,s}=this;if(s==='form#spawn_form')return {method:'post',url:p.at,doc:p.at};if(String(fn).includes('f.ownerDocument.URL') && !arg)return {doc:p.at,url:p.state==='auth'||p.state==='otp'?auth:p.at,method:'post',target:''};if(String(fn).includes('hasAttribute'))return !s.startsWith('form#spawn_form');if(arg?.values?.username)assert.equal(arg.values.username,p.role);if(String(fn)==='f=>f.action')return auth;}
 async getAttribute(k){const {p,s}=this;if(k==='aria-controls')return 'fixture-panel';if(k==='id')return p.state==='change'?'kc-passwd-update-form':'kc-totp-settings-form';if(s==='#start')return '/hub/spawn/'+p.role;if(s==='a#mode-manual')return p.at+'&mode=manual';}
 async innerText(){const {s}=this;if(s==='#kc-totp-secret-key')return ['A','B','C'][roles.indexOf(this.p.role)].repeat(32);if(s==='body')return '403 : Forbidden';if(s.includes('prompt'))return '[1]:';if(s.endsWith('pre'))return this.p.nb.cells[0].outputs[0].text.join('');return this.p.nb.cells[0].source.join('');}
 async allInnerTexts(){return ['A message has been sent to your address '+this.p.role+'@p0.home.arpa.'];}
 async fill(v){if(this.s.includes('textbox'))this.p.name=v;else this.p.input=v;}
 async click(){const {p,s}=this;if(s.includes('submit'))return p.submit();if(s==='#start')return p.goto(U+'/hub/spawn/'+p.role);if(s==='#stop'){await p.io(U+'/hub/api/users/'+p.role+'/server','DELETE',204);assert.ok(live.delete(p.role));return;}
  if(s==='a#mode-manual')return p.io(p.at+'&mode=manual','GET',200,null,{},true);if(s.includes('Python 3'))return p.create();if(s.endsWith('button:Rename')){await p.io(worker('alice/api/contents/Untitled.ipynb'),'PATCH',200,{path:p.name});p.at=worker('alice/lab/tree/'+p.name);}}
}
module.exports={chromium:{launch:async()=>new Browser()}};
