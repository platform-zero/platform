'use strict';
// External I/O ONLY: in-process DOM/Planka data model and three synthetic signing
// vectors. No HTTP server, external signer, real account or success/result packet.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const H=s=>crypto.createHash('sha256').update(s).digest('hex'), roles=['setup','editor','nonmember'];
const priv=r=>crypto.createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+H('PLANKA OFFLINE ONLY '+r),'hex'),format:'der',type:'pkcs8'});
const pub=r=>crypto.createPublicKey(priv(r)).export({type:'spki',format:'der'}).subarray(-32).toString('hex');
if(require.main===module){assert.equal(process.argv.length,2);console.log(roles.map(pub).join(' '));return;}
const origin='https://planka.p0.home.arpa',ids={setup:'11',editor:'12',nonmember:'13'},notice='Offline vectors only. No site agreement.\n';
let state, cfg, root, file, tag;const persist=()=>fs.writeFileSync(file,JSON.stringify(state),{mode:0o600});
function externalPeople(){
 const dir=path.join(root,'attended'),policy=fs.readFileSync(path.join(root,'original.policy'));
 const cust=require(path.join(cfg.runners,'guest_planka_custody.cjs')),hand=require(path.join(cfg.runners,'guest_planka_attended.cjs'));
 const req=JSON.parse(fs.readFileSync(path.join(root,'install.request.json'))),site=fs.readFileSync(path.join(root,'../site-custody.json'));
 const b=cust.fromPolicy({service:'planka--workflow--web--browser',caseId:req.caseId,policySha256:H(policy),siteSha256:H(site)},policy);
 assert.equal(b.noticeSha256,H(notice));assert(roles.every(r=>b.people[r].publicKeyHex===pub(r)));assert.equal(JSON.parse(site).siteId,'00000000-0000-4000-8000-000000000001');
 const sign=(r,s)=>crypto.sign(null,Buffer.from(s),priv(r)).toString('hex');const seen=new Set(),watchers=[];
 function handle(n){if(!/^request-[a-z-]+\.json$/.test(n)||seen.has(n))return;
   // Writer publishes exclusively, then fsyncs, before yielding its JS event loop.
   seen.add(n);const q=JSON.parse(fs.readFileSync(path.join(dir,n)));const r=q.role,a=q.action;let result,password;
   if(a.endsWith('-terms')){assert.equal(a,r+'-terms');result={userId:ids[r],signature:sign(r,cust.termsMessage(b,r,ids[r]))};
     if(r!=='setup'){password=H('offline value '+r);result.passwordCommitment=H(cust.casePin(b)+'\n'+r+'\n'+password);}}
   else if(a==='create-editor'||a==='create-nonmember'){const whose=a.slice(7);state.users[whose]={id:ids[whose],role:'boardUser',username:b.people[whose].login,name:'Test '+whose};result={userId:ids[whose]};}
   else if(a==='create-private-project'){state.project={id:'1',type:'private',name:'Private '+tag};result={projectId:'1',type:'private'};}
   else if(a==='create-board'){state.board={id:'2',projectId:'1',name:'Board '+tag};result={projectId:'1',boardId:'2'};}
   else {assert.equal(a,'grant-board-editor');state.members=[{boardId:'2',userId:'12',role:'editor'}];result={boardId:'2',userId:'12',role:'editor',boardSignature:sign('setup',cust.boardMessage(b,{users:ids,projectId:'1',boardId:'2'}))};}
   if(cfg.decline && a==='setup-terms')result={decision:'declined'};
   persist();hand.deliver(root,a,{answer:{nonce:q.nonce,result,signature:sign(r,hand.answerMessage(q,result))},...(password?{password}:{})});
 }
 function attach(){if(watchers.length===2||!fs.existsSync(dir))return;watchers.push(fs.watch(dir,(_e,n)=>{if(n)handle(n);}));for(const n of fs.readdirSync(dir))handle(n);}
 watchers.push(fs.watch(root,attach));attach();return ()=>watchers.forEach(w=>w.close());
}
class Locator{
 constructor(p,type,key,within){Object.assign(this,{p,type,key,within});}
 locator(k){return new Locator(this.p,'group',this.key==='Todo'?'Todo':'card-list',this);}
 getByRole(t,o){return new Locator(this.p,t,o.name,this);} getByText(t){return new Locator(this.p,'text',t,this);}first(){return this;}last(){return this;}
 async fill(v){if(this.type==='css'){if(this.key.includes('type=email'))this.p.user=v;else this.p.pwd=v;}else this.p.input=v;}
 async press(k){assert.equal(k,'Enter');await this.p.login();}
 async click(){const p=this.p;if(this.type==='link')return p.goto(origin+'/cards/5');const s=this.key.toString();
  if(this.type==='menuitem'){assert.equal(this.key,'Done');await p.write('PATCH','/api/cards/5',{listId:'4'});state.card.listId='4';}
  else if(s.includes('( list)?')){await p.write('POST','/api/boards/2/lists',{name:p.input});state.lists.push({id:String(3+state.lists.length),boardId:'2',name:p.input});}
  else if(s.includes('( card)?')){await p.write('POST','/api/lists/3/cards',{name:p.input});state.card={id:'5',name:p.input,boardId:'2',listId:'3',creatorUserId:ids[p.role]};}
  else if(s.includes('^save')){await p.write('PATCH','/api/cards/5',{description:p.input});state.card.description=p.input;}
  else if(s.includes('add comment')){await p.write('POST','/api/cards/5/comments',{text:p.input});state.comments.push({id:'6',cardId:'5',userId:ids[p.role],text:p.input});}
  else assert(/list|card|move/i.test(s));persist();}
 visible(){const p=this.p;if(this.type==='css')return this.key==='body'||(this.key.includes('type=password')?p.url()===origin+'/login':this.key==='a[href="/cards/5"]' && p.role==='editor' && !!state.card);
  if(this.type==='link')return state.card?.name===this.key && state.card?.listId==='3';
  const lines=this.within?.key==='card-list'?[state.lists.find(l=>l.id===state.card.listId)?.name]:p.lines();return lines.some(s=>s && (typeof this.key==='string'?s===this.key:this.key.test(s)));}
 async isVisible(){return this.visible();}async count(){return +this.visible();}async waitFor(){assert(this.visible(),`missing offline ${this.type}`);}
 async innerText(){return this.key==='body'?this.p.lines().join('\n'):state.card.name;}
 async getAttribute(k){assert.equal(k,'href');return '/cards/5';}
}
class Page{
 constructor(){this.loc='about:blank';this.role=null;this.cdp={on:(_n,f)=>this.filter=f,send:async(n)=>{if(n==='Page.getFrameTree')return {frameTree:{frame:{id:'top'}}};if(n==='Fetch.continueRequest')this.allowed=true;}};}
 async wire(url,method='GET',body,type='XHR'){this.allowed=false;await this.filter({requestId:'test',request:{url,method,headers:{},postData:body?JSON.stringify(body):undefined},resourceType:type,frameId:'top'});assert(this.allowed,'blocked transport');}
 async write(method,path,body){assert.equal(this.role,'editor');await this.wire(origin+path,method,body);state.writes++;}
 async goto(url){await this.wire(url,'GET',null,'Document');this.loc=this.role||url===origin+'/login'?url:origin+'/login';}
 url(){return this.loc;}async waitForURL(u){assert.equal(this.url(),u);}async waitForFunction(){assert.equal(state.card.listId,'4');}
 getByText(t){return new Locator(this,'text',t);}getByRole(t,o){return new Locator(this,t,o.name);}locator(k){return new Locator(this,'css',k);}
 lines(){if(!this.role)return ['Log in'];const me=state.users[this.role];if(this.role==='nonmember')return [me.name,this.loc.includes('/cards/')?'Card not found':'Board not found'];
  return [me.name,state.board.name,...state.lists.map(l=>l.name),state.card?.name,...(this.loc.includes('/cards/')?[state.card.description,...state.comments.map(c=>c.text)]:[])];}
 on(){}async routeWebSocket(){}waitForResponse(pred){return new Promise(resolve=>this.respond=r=>{assert(pred(r));resolve(r);});}
 async login(){await this.wire(origin+'/api/access-tokens','POST',{emailOrUsername:this.user,password:this.pwd});const r=Object.keys(state.users).find(k=>state.users[k].username===this.user);assert(r && H('offline value '+r)===this.pwd);this.role=r;this.loc=origin+'/';this.token=H('offline token '+r);
  this.respond({url:()=>origin+'/api/access-tokens',request:()=>({method:()=>'POST'}),status:()=>200,json:async()=>({item:this.token})});}
 async evaluate(fn,args){global.location={origin:new URL(this.loc).origin};global.fetch=async(p,o)=>{assert.equal(o.headers.Authorization,'Bearer '+this.token);await this.wire(origin+p,o.method);const user=state.users[this.role];let data;
   if(p==='/api/users/me')data={item:user};else if(p==='/api/terms')data={item:{content:notice,language:'en-US',signature:H(notice)}};
   else if(this.role!=='editor')return new Response(null,{status:404});else if(p==='/api/projects/1')data={item:state.project,included:{projectManagers:[{projectId:'1',userId:'11'}]}};
   else if(p==='/api/boards/2')data={item:state.board,included:{lists:state.lists,boardMemberships:state.members,cards:state.card?[state.card]:[]}};
   else if(p==='/api/cards/5')data={item:state.card};else if(p==='/api/cards/5/comments')data={items:state.comments};else assert.fail('unknown offline API');return Response.json(data);};return fn(args);}
}
module.exports.chromium={launch:async options=>{assert(options.args.includes('--host-resolver-rules=MAP planka.p0.home.arpa 127.0.0.1, MAP * ~NOTFOUND'));
 cfg=JSON.parse(fs.readFileSync(path.join(__dirname,'unit.json')));root=cfg.root;file=cfg.model;state=JSON.parse(fs.readFileSync(file));tag='shift-'+H(JSON.parse(fs.readFileSync(path.join(root,'install.request.json'))).caseId).slice(0,16);
 const cleanup=cfg.phase==='install' && process.argv.at(-1)==='run'?externalPeople():()=>{};
 return {newPage:async()=>({goto:async()=>{throw Error('net::ERR_CERT_AUTHORITY_INVALID');},close:async()=>{}}),newContext:async opts=>{assert.equal(opts.ignoreHTTPSErrors,false);const p=new Page();return {setDefaultTimeout(){},setDefaultNavigationTimeout(){},cookies:async()=>[],routeWebSocket:async()=>{},newPage:async()=>p,on(){},route:async()=>{},newCDPSession:async()=>p.cdp,pages:()=>[p],close:async()=>{}};},close:async()=>cleanup()};}};
