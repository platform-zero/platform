'use strict';
// Test-only Playwright/product I/O surface. No browser, API, network or executable launch.
// The real Node driver reads/acts on this small DOM and real CDP policy callbacks.
const fs=require('node:fs'), path=require('node:path'), {createHash}=require('node:crypto');
const need=b=>{if(!b)throw Error('unexpected simulated browser operation');};
const dir=__dirname, file=path.join(dir,fs.existsSync(path.join(dir,'use-restored'))?'restored':'state'), site=JSON.parse(fs.readFileSync(file)), origin='https://forgejo.p0.home.arpa';
const hash=s=>createHash('sha256').update(s).digest('hex');
const save=()=>fs.writeFileSync(file,JSON.stringify(site),{mode:0o600});
const el=(tag,attrs={},text='',children=[])=>({tag,...attrs,text,children});
const descendants=n=>n.children.flatMap(c=>[c,...descendants(c)]);
const content=n=>n.text+n.children.map(content).join('');
function match(n,s){
  if(s.includes(':not([type])') && n.type) return false;
  for(const m of s.matchAll(/:has\(([^)]+)\)/g)) if(!query(n,m[1]).length)return false;
  s=s.replace(/:(?:not|has)\([^)]*\)|:visible/g,'');
  if(s.startsWith('#'))return n.id===s.slice(1);
  const t=s.match(/^\w+/);if(t&&n.tag!==t[0])return false;
  for(const m of s.matchAll(/\[([\w-]+)(?:(\^?=)"?([^"\]]+)"?)?\]/g)){
    if(m[2]==='^='?!n[m[1]]?.startsWith(m[3]):m[2]==='='?n[m[1]]!==m[3]:n[m[1]]===undefined)return false;
  }
  for(const m of s.replace(/\[[^\]]*\]/g,'').matchAll(/\.([\w-]+)/g))if(!n.class?.split(' ').includes(m[1]))return false;
  return true;
}
function query(root,selector){
  const found=new Set();for(const group of selector.split(/,\s*/)){
    const parts=group.trim().replace(/\s*>\s*/g,' > ').split(/\s+/);let nodes=[root],direct=false;
    for(const part of parts){if(part==='>'){direct=true;continue;} nodes=nodes.flatMap(n=>(direct?n.children:descendants(n)).filter(c=>match(c,part)));direct=false;}
    nodes.forEach(n=>found.add(n));
  }return [...found];
}
class Locator {
  constructor(page,resolve){this.p=page;this.resolve=resolve;}
  nested(query){return new Locator(this.p,root=>this.resolve(root).flatMap(query));}
  locator(s){return this.nested(n=>query(n,s));}
  getByText(t){return this.nested(n=>descendants(n).filter(c=>c.text===t));}
  getByRole(role,{name}){return this.nested(n=>descendants(n).filter(c=>c.tag===role && (name instanceof RegExp?name.test(content(c)):content(c)===name)));}
  filter({has,hasText}){return new Locator(this.p,r=>this.resolve(r).filter(n=>(!has||has.resolve(n).length)&&(!hasText||(hasText instanceof RegExp?hasText.test(content(n)):content(n).includes(hasText)))));}
  first(){return new Locator(this.p,r=>this.resolve(r).slice(0,1));}
  all(){return this.resolve(this.p.dom);} one(){const a=this.all();need(a.length===1);return a[0];}
  count(){return this.all().length;} innerText(){return content(this.one());} waitFor(){this.one();}
  isVisible(){return !!this.count();} fill(s){this.one().value=s;} check(){this.one().checked=true;}
  inputValue(){return this.one().value;} isChecked(){return this.one().checked;}
  evaluate(fn,args){return fn(this.one(),args);} evaluateAll(fn){return fn(this.all());} click(){return this.p.submit(this.one().form);}
}
const account='/user/settings/account',login='/user/login',rotate='/user/settings/change_password';
const input=(name,value='',tag='input')=>el(tag,{name,value});
const form=(p,b,fields)=>el('form',{action:origin+p,method:'post',target:''},'', [...fields,el('button',{type:'submit'},b)]);
class Page extends Locator {
  constructor(ctx){super(null,r=>[r]);this.p=this;this.ctx=ctx;this.user=null;this.frame={page:()=>this};}
  context(){return this.ctx;} mainFrame(){return this.frame;} url(){return this.href;} on(){}
  async hop(path,method='GET',body){
    const c=this.ctx;const request={url:()=>origin+path,frame:()=>this.frame};let allowed=false;
    await c.routeFn({request:()=>request,continue_:()=>{},continue:async()=>{allowed=true;},abort:async()=>{}});need(allowed);
    c.decision=null;await c.fetch({requestId:'test',frameId:'root',resourceType:'Document',request:{url:origin+path,method,headers:{},postData:body}});
    if(c.decision==='Fetch.failRequest'){site.blocked={path,method};save();}
    need(c.decision==='Fetch.continueRequest');
  }
  draw(p,nodes){this.href=origin+p;this.dom=el('html',{},'',[el('body',{},'',nodes)]);
    const attach=(n,f)=>{if(n.tag==='form')f=n;n.form=f;n.ownerDocument={URL:this.href};n.hasAttribute=k=>Object.hasOwn(n,k);n.getClientRects=()=>[1];n.querySelectorAll=s=>query(n,s);n.children.forEach(c=>attach(c,f));};attach(this.dom,null);
  }
  reply(p,status,method='GET',from=null){const r={status:()=>status,url:()=>origin+p,frame:()=>this.frame,request:()=>({method:()=>method,url:()=>origin+p,frame:()=>this.frame,redirectedFrom:()=>from,isNavigationRequest:()=>true,response:async()=>r})};return r;}
  async goto(raw){const u=new URL(raw);need(u.origin===origin);const p=u.pathname;await this.hop(p);const a=this.user, r=site.repo;
    const base=r&&'/'+r.owner+'/'+r.name, issue=base+'/issues/7'; let nodes=[];
    if(!a&&p!==login){site.loginRedirects=(site.loginRedirects||0)+1;save();const first=this.reply(p,302);await this.goto(origin+login);return this.reply(login,200,'GET',first.request());}
    if(p===login)nodes=[form(p,'Sign In',[input('user_name'),input('password')])];
    else if(p===rotate)nodes=[form(p,'Change Password',[input('old_password'),input('password'),input('retype')])];
    else if(p===account)nodes=[el('strong',{},a+'@localhost.invalid')];
    else if(p==='/repo/create')nodes=[form(p,'Create Repository',[el('div',{class:'owner dropdown'},'',[input('uid','11'),el('span',{class:'text'},a)]),input('repo_name'),input('private')])];
    else if(p==='/')nodes=[];
    else if(r && p.startsWith(base) && a!==r.owner && a!==r.member){this.draw(p,[el('h1',{},'Not Found')]);site.denied.push(a);save();return this.reply(p,404);}
    else if(p===base+'/settings'){need(a===r.owner);nodes=[el('input',{name:'private',checked:r.private})];}
    else if(p===base+'/issues/new'){need(a===r.owner);nodes=[form(p,'Create Issue',[input('title'),input('content','','textarea')])];}
    else if(p===base+'/settings/collaboration'){need(a===r.owner);nodes=[form(p,'Add Collaborator',[input('collaborator')])];if(r.member)nodes.push(el('div',{class:'flex-item'},'',[el('a',{href:'/'+r.member},r.member),el('div',{class:'dropdown'},'',[el('span',{class:'text'},'Write')])]));}
    else if(p===issue){site.lastIssueReader=a;save();const block=(id,t,by)=>el('div',{id},'',[el('div',{class:'markup'},'',[el('p',{},t)]),el('div',{class:'comment-header'},'',[el('a',{class:'author',href:'/'+by},by)])]);
      nodes=[el('h1',{},'',[el('span',{},r.title)]),block('issue-42',r.note,r.owner),form(issue+'/comments','Comment',[input('content','','textarea')])];if(r.comment)nodes.push(block('issuecomment-'+r.cid,r.comment,r.author));
      if(site.recoveryWrite)await this.hop(base+'/settings/collaboration','POST','collaborator=fjcollab');
    }else need(p===base);
    this.draw(p,nodes);return this.reply(p,200);
  }
  waitForResponse(cb){this.ack=cb;return new Promise(resolve=>{this.deliver=resolve;});}
  waitForURL(pred){need(typeof pred==='string'?this.url()===pred:pred(new URL(this.url())));}
  async submit(f){const path=new URL(f.action).pathname,fields=Object.fromEntries(descendants(f).filter(n=>n.name).map(n=>[n.name,n.checked?'on':n.value]));
    await this.hop(path,'POST',new URLSearchParams(fields).toString());const r=site.repo,a=this.user;let to=path;
    if(path===login){const u=fields.user_name;need(hash(fields.password)===site.users[u].pw);this.user=u;to=site.users[u].first?rotate:'/';}
    else if(path===rotate){need(site.users[a].first && fields.password===fields.retype && hash(fields.old_password)===site.users[a].pw);site.users[a]={first:false,pw:hash(fields.password)};to='/';}
    else if(path==='/repo/create'){need(!r&&a==='fjowner'); site.repo={owner:a,name:fields.repo_name,private:fields.private==='on'};to='/'+a+'/'+fields.repo_name;}
    else if(path.endsWith('/issues/new')){need(!r.title&&a===r.owner);Object.assign(r,{title:fields.title,note:fields.content});to=path.replace('/new','/7');}
    else if(path.endsWith('/settings/collaboration')){need(a===r.owner&&!r.member&&site.users[fields.collaborator]);r.member=fields.collaborator;}
    else if(path.endsWith('/issues/7/comments')){need(a===r.member&&!r.comment);Object.assign(r,{comment:fields.content,author:a,cid:'81'});to=path.replace('/comments','');}
    else throw Error('unmodeled write'); if(path!==login)site.writes.push(path);save();
    const ack=this.reply(path,302,'POST');need(this.ack(ack));this.deliver(ack);await this.goto(origin+to);
  }
}
class Context {
  pages(){return [this.page];} cookies(){return [];}setDefaultTimeout(){}setDefaultNavigationTimeout(){}on(){}async close(){}async routeWebSocket(){}
  async newPage(){return this.page=new Page(this);}async route(_,cb){this.routeFn=cb;}
  async newCDPSession(){return {on:(_,cb)=>{this.fetch=cb;},send:async m=>{this.decision=m;if(m==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};}};}
}
module.exports={chromium:{launch:async opts=>{need(opts.chromiumSandbox && opts.args.includes('--no-proxy-server'));
  return {newContext:async opts=>{need(!opts.ignoreHTTPSErrors&&opts.serviceWorkers==='block');return new Context();},
    newPage:async()=>({goto:async()=>{throw Error('net::ERR_CERT_AUTHORITY_INVALID');},close:async()=>{}}),close:async()=>{}};}}};
