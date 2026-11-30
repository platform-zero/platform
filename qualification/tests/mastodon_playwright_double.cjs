'use strict';
// External Playwright/product boundary for the source-copy control. No network,
// tokens, real browser, harness imports or oracle reads. The only status in
// this model is constructed from the actual composer's allowed wire mutation.
const fs=require('node:fs'), path=require('node:path'), assert=require('node:assert/strict');
const {EventEmitter}=require('node:events'), {createHash,webcrypto}=require('node:crypto'), zlib=require('node:zlib');
const origin='https://social.p0.home.arpa', file=path.join(__dirname,'..','model-device.json');
const get=()=>JSON.parse(fs.readFileSync(file)), put=v=>fs.writeFileSync(file,JSON.stringify(v));
const sha=b=>createHash('sha256').update(b).digest('hex');
class Locator {
  constructor(list){this.list=list;}
  first(){return new Locator(this.list.slice(0,1));} count(){return this.list.length;}
  get one(){assert.equal(this.count(),1,'DOM selection');return this.list[0];}
  async waitFor(){assert(this.one);} innerText(){return this.one.text;}
  evaluate(f,arg){return f(this.one,arg);} evaluateAll(f,arg){return f(this.list,arg);}
  locator(s){return this.one.select(s);} filter({hasText:t}){return new Locator(this.list.filter(n=>typeof t==='string'?n.text.includes(t):t.test(n.text)));}
  getByRole(role,{name}){return new Locator(this.one.buttons.filter(b=>b.role===role && name.test(b.text)));}
  click(){return this.one.click();} fill(s){return this.one.fill(s);} setInputFiles(f){return this.one.upload(f);}
}
const nodes=(...ns)=>new Locator(ns), element=attrs=>nodes(attrs);
class Page extends EventEmitter {
  constructor(ctx,cdp){super();this.ctx=ctx;this.cdp=cdp;this.here='about:blank';this.waiters=[];this.serial=0;}
  mainFrame(){return this;} url(){return this.here;}
  async request(pathname,method='GET',type='Document',postData){
    const url=new URL(pathname,origin).href, requestId=String(++this.serial);
    // Exercise BOTH context routing and real Fetch.requestPaused handler. No
    // allow-list decision or request body validator is implemented by the mock.
    let allowed=false;const req={url:()=>url,frame:()=>this,method:()=>method};
    this.page=()=>this;
    await this.ctx.routeFn({request:()=>req,continue:async()=>{allowed=true;},abort:async()=>{}});
    assert(allowed);
    await this.cdp.listener('Fetch.requestPaused')({requestId,frameId:'1',resourceType:type,
      request:{url,method,headers:{},postData}});
    return this.cdp.allowed.delete(requestId);
  }
  reply(path,method,code,value){const r={url:()=>origin+path,request:()=>({method:()=>method}),status:()=>code,json:async()=>value};
    this.emit('response',r);this.waiters=this.waiters.filter(({pred,resolve})=>pred(r)?(resolve(r),false):true);return r;}
  waitForResponse(pred){return new Promise(resolve=>this.waiters.push({pred,resolve}));}
  get state(){return get();} get status(){return this.state.post;} get who(){return this.state.accounts[this.user];}
  get allowed(){return this.user===this.status?.account?.acct || this.status?.mentions.some(a=>a.acct===this.user);}
  async goto(url){const p=new URL(url).pathname;
    assert(await this.request(url));this.here=url;
    if(!fs.existsSync(path.join(process.env.HOME,'.pki/nssdb/social.trusted')))throw Error('net::ERR_CERT_AUTHORITY_INVALID');
    if(p==='/conversations'){
      const api='/api/v1/conversations';assert(await this.request(api,'GET','XHR'));
      this.reply(api,'GET',200,this.allowed?[{last_status:this.status}]:[]);
    }else if(p.startsWith('/@')){
      this.known=!!this.status && this.status.url===url;
      const api='/api/v1/statuses/'+p.split('/').pop();assert(await this.request(api,'GET','XHR'));
      this.reply(api,'GET',this.known && this.allowed?200:404,this.known && this.allowed?this.status:{});
    }
    return this.reply(p,'GET',200,null);
  }
  loginForm(){assert.equal(this.here,origin+'/auth/sign_in');const form={ownerDocument:{URL:this.here},method:'post',action:this.here,target:''};
    const fields=Object.fromEntries(['user[email]','user[password]'].map(name=>[name,{name,form,getClientRects:()=>[1]}]));
    form.querySelectorAll=selector=>{const field=fields[selector.slice(12,-2)];return field?[field]:[];};
    const b={form,hasAttribute:()=>false,click:async()=>{
      assert(await this.request('/auth/sign_in','POST','Document'));
      const account=Object.values(this.state.accounts).find(a=>a.email===fields['user[email]'].value);
      assert(account && account.slot===sha(fields['user[password]'].value),'original form credential');this.user=account.acct;await this.goto(origin+'/home');}};
    form.select=s=>{assert.equal(s,'input[type=submit], button[type=submit]');return element(b);};return element(form);
  }
  compose(){assert(this.who && ['/home','/publish'].includes(new URL(this.here).pathname));
    const apiPost=async(path,body)=>{assert(await this.request(path,'POST','XHR',JSON.stringify(body)),'pre-wire refusal');};
    return element({buttons:[{role:'button',text:'Post',click:async()=>{
      const world=get(),{media}=world;
      const body={visibility:this.visibility,status:this.draft,media_ids:[media.id]};await apiPost('/api/v1/statuses',body);
      assert(!world.post,'another publication');const [,to,label]=/^@(\w+) (.*)$/.exec(body.status);
      const recipient=world.accounts[to];assert(recipient);
      world.post={id:'7801',account:{id:this.who.id,acct:this.user,bot:false},url:origin+'/@'+this.user+'/7801',visibility:body.visibility,
        content:'<p>'+body.status+'</p>',mentions:[{id:recipient.id,acct:to}],media_attachments:[media]};world.label=label;world.text=body.status;
      put(world);this.reply('/api/v1/statuses','POST',200,world.post);
    }}],select:s=>{
      if(s==='.privacy-dropdown button:visible')return element({click:()=>{this.choosing=true;}});
      if(s==='textarea:visible')return element({fill:v=>{this.draft=v;}});
      assert.equal(s,'input[type=file]');return element({upload:async f=>{
        await apiPost('/api/v2/media',null);const world=get();assert(!world.media,'another upload');
        assert.equal(f.name,'tide.png');world.png=f.buffer.toString('base64');const base=origin+'/system/media_attachments/files/709/';
        world.media={id:'709',type:'image',url:base+'original/tide.png',preview_url:base+'small/tide.png'};
        put(world);this.reply('/api/v2/media','POST',200,world.media);
      }});
    }});
  }
  locator(s){
    if(s==='form[action="/auth/sign_in"]')return this.loginForm();
    if(s==='script#initial-state'){assert(this.who);const {id,acct}=this.who;
      return element({textContent:JSON.stringify({meta:{me:id},accounts:{[id]:{id,acct,bot:false}}})});}
    if(s==='.compose-form:visible')return this.compose();
    if(s==='.privacy-dropdown__option:visible'){assert(this.choosing);return element({text:'Specific people',click:()=>{this.visibility='direct';}});}
    if(s==='.conversation:visible')return this.allowed && this.here===origin+'/conversations'?element({text:this.state.text}):nodes();
    const visible=this.known && this.allowed, status=this.status;
    if(s==='body')return element({text:visible?this.state.text:'Not found'});
    if(s==='img,source,a[href]')return visible?element({src:this.state.media.url}):nodes();
    assert.equal(s,'.detailed-status');if(!visible)return nodes();
    return element({select:q=>{
      const link=(sel,acct)=>sel.includes(`a[href="/@${acct}"]`)?element({href:origin+'/@'+acct}):nodes();
      if(q==='.status__content:visible')return element({text:this.state.text,select:ss=>link(ss,status.mentions[0].acct)});
      if(q.startsWith('img[src='))return q.includes(this.state.media.preview_url)?element({decode:async()=>{},naturalWidth:64}):nodes();
      return link(q,status.account.acct);
    }});
  }
  getByText(re){return !this.allowed && this.known && re.test('Not found')?element({text:'Not found'}):nodes();}
  async evaluate(fn,url){ // Browser-native fetch, PNG decoder and canvas only. Run the actual digest/pixel predicate.
    assert.equal(url,this.state.media.url);assert(this.allowed && await this.request(url,'GET','Fetch'));
    const png=Buffer.from(this.state.png,'base64');
    const globals={fetch:async()=>({ok:true,url,headers:new Headers({'content-type':'image/png'}),body:new Blob([png]).stream()}),
      crypto:webcrypto,Blob,Uint8Array,createImageBitmap:async blob=>{const b=Buffer.from(await blob.arrayBuffer());assert(b.equals(png));
        return {width:b.readUInt32BE(16),height:b.readUInt32BE(20),close(){}};},OffscreenCanvas:class{getContext(){return {drawImage:()=>{},getImageData:()=>{
          let i=8;const chunks=[];while(i<png.length){const n=png.readUInt32BE(i);if(png.toString('ascii',i+4,i+8)==='IDAT')chunks.push(png.subarray(i+8,i+8+n));i+=12+n;}
          const rgb=zlib.inflateSync(Buffer.concat(chunks)), px=[];for(let y=0;y<64;y++){assert.equal(rgb[y*193],0);for(let x=0;x<64;x++)px.push(...rgb.subarray(y*193+1+x*3,y*193+4+x*3),255);}return {data:px};}};}}};
    return require('node:vm').runInNewContext('('+fn.toString()+')',globals)(url);
  }
}
exports.chromium={launch:async()=>({close:async()=>{},newContext:async()=>{
  const cdp=new EventEmitter();cdp.allowed=new Set();cdp.listener=n=>cdp.listeners(n)[0];
  cdp.send=async(op,arg)=>{if(op==='Page.getFrameTree')return {frameTree:{frame:{id:'1'}}};
    if(op==='Fetch.continueRequest')cdp.allowed.add(arg.requestId);else assert(['Fetch.enable','Fetch.failRequest'].includes(op));};
  const ctx=new EventEmitter();const page=new Page(ctx,cdp);
  return Object.assign(ctx,{cookies:async()=>[],newPage:async()=>page,newCDPSession:async()=>cdp,route:async(_,fn)=>{ctx.routeFn=fn;},
    setDefaultTimeout:()=>{},setDefaultNavigationTimeout:()=>{},routeWebSocket:async()=>{},pages:()=>[page],close:async()=>{}});
}})};
