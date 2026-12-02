'use strict';
// In-memory Playwright/HTTP surfaces ONLY. Run the actual trimIndent'ed client
// on DOM fields with an instrumented fetch. No service, browser or sockets.
const assert=require('node:assert/strict'), vm=require('node:vm'), fs=require('node:fs'),path=require('node:path');
const {Readable}=require('node:stream'),{EventEmitter}=require('node:events'),https=require('node:https'),os=require('node:os');
const {APP,TOPIC,TTL,sha,PAGE_SHA,SCRIPT_SHA}=require('./guest_ntfy_oracle.cjs');
const {HOME,AUTH,EDGE,CALLBACK,GROUP,POLL,SCRIPT}=require('./guest_ntfy_edge.cjs');
const {CSP}=require('./guest_ntfy_phase.cjs');
const kotlin=fs.readFileSync(path.resolve(__dirname,'../../src/main/kotlin/net/datamancy/platform/CanonicalFreshNtfySource.kt'),'utf8');
function asset(name){const s=kotlin.match(new RegExp('val '+name+' = """\\n([\\s\\S]*?)\\n    """.trimIndent\\(\\)'))[1];
    const lines=s.split('\n'),indent=Math.min(...lines.filter(s=>s.trim()).map(s=>s.match(/^ */)[0].length));
    return lines.map(s=>s.slice(indent)).join('\n').replaceAll("${'$'}",'$');}
const html=asset('browserPage'),js=asset('browserScript');
const ca='-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n';
const secrets={subscriber:'tk_'+'s'.repeat(29),nonsubscriber:'tk_'+'v'.repeat(29)}; // synthetic only
const people={subscriber:'ntfy-subscriber',nonsubscriber:'ntfy-visitor'};
const subject={subscriber:'00000000-0000-4000-8000-000000000001',nonsubscriber:'00000000-0000-4000-8000-000000000002'};
const T=Math.floor(Date.now()/1000), marker='Private handover notice [ntfy-'+'0'.repeat(32)+']';
const item={event:'message',topic:TOPIC,id:'testEvent001',time:T,expires:T+TTL,message:marker};
const forbidden='{"code":40301,"http":403,"error":"forbidden"}';
// Synthetic route example, NOT an observed Caddy configuration. In production
// the independent canonical pair pin covers the complete effective config.
const rule=(h,match)=>({...match&&{match:[match]},handle:[h]});
const bare=rule({handler:'static_response',status_code:403});
const strip=rule({handler:'headers',request:{delete:['Cookie']}});
const frontend=(path,body)=>rule({handler:'static_response',status_code:200,body},{method:['GET'],path:[path]});
const proxy={handler:'reverse_proxy',upstreams:[{dial:'ntfy:8080'}],headers:{request:{set:{'X-Poll':['1']}}}};
const poll=rule(proxy,{method:['GET'],path_regexp:{pattern:'^/[-_A-Za-z0-9]{1,64}/json$'},header_regexp:{Authorization:{pattern:'^Bearer[[:space:]]tk_[A-Za-z0-9]{29}$'}}});
const grp=rule({handler:'subroute',routes:[strip,frontend('/',html),frontend('/p0-ntfy-client.js',js),poll,bare]},
    {header_regexp:{'Remote-Groups':{pattern:'(^|.*[,\\s])(admins|operators|ntfyweb)([,\\s].*|$)'},
        'X-Webservices-SSO-Subject':{pattern:'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'}}});
const site=(host,routes)=>rule({handler:'subroute',routes},{host:[host]});
const routePair=[site('ntfy.p0.home.arpa',[rule({handler:'headers',request:{delete:['Remote-Groups','X-Webservices-SSO-Subject']}}),
    {...bare,match:[{query:{auth:['*']}}]},{...bare,match:[{query:{authorization:['*']}}]},{...bare,match:[{header:{Upgrade:['*']}}]},
    rule({handler:'reverse_proxy',upstreams:[{dial:'auth-gateway:4180'}],rewrite:{method:'GET',uri:'/oauth2/auth'},
        handle_response:[{match:{status_code:[2]}},{match:{status_code:[401,403]},routes:[rule({handler:'static_response',status_code:401})]}],
        headers:{request:{delete:['Authorization'],set:{}}}}),grp,bare]),site('ntfy-native.p0.home.arpa',[strip,rule(proxy)])];
const selectedRoutesJson=JSON.stringify(routePair);
const binding={siteId:'00000000-0000-4000-8000-000000000003',installIntentSha256:'b'.repeat(64),rosterSha256:'c'.repeat(64),
    readerRouteSha256:sha(selectedRoutesJson),nativeCaSha256:sha(ca),nativeLeafSha256:sha('synthetic-cert'),
    subscriberTokenSha256:sha(secrets.subscriber),nonsubscriberTokenSha256:sha(secrets.nonsubscriber)};
const publisher={username:'ntfy-publisher',password:'0'.repeat(64),caPem:ca,caSha256:binding.nativeCaSha256,leafDerSha256:binding.nativeLeafSha256};
const formURL=AUTH+'/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&execution=one&tab_id=tab&session_code=sc';
function authURL(){const u=new URL(AUTH+'/realms/p0v3/protocol/openid-connect/auth');u.search=new URLSearchParams({client_id:'p0v3-edge',redirect_uri:CALLBACK,response_type:'code',scope:'email groups openid profile',state:'state',code_challenge_method:'S256',code_challenge:'s'.repeat(43)});return u;}
const security={'content-security-policy':CSP,'cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff'};
class Page {
    constructor(ctx,role,opt,store){Object.assign(this,{ctx,role,opt,store,href:'about:blank',submitted:0,waiters:[],proofs:0});}
    url(){return this.href;} mainFrame(){return this;} context(){return this.ctx;} on(){} async waitForURL(u){assert(this.url()===u);}
    waitForResponse(f){return new Promise((ok,fail)=>{
        const timer=setTimeout(()=>fail(Error('missing synthetic response')),400);
        this.waiters.push(r=>{if(!f(r))return false;clearTimeout(timer);ok(r);return true;});
    });}
    response(url,status,data,type='document',reqHeaders={},responseHeaders={},from=null){
        const b=Buffer.from(data);const q={url:()=>url,method:()=>'GET',resourceType:()=>type,frame:()=>this,isNavigationRequest:()=>type==='document',
            redirectedFrom:()=>from,headerValue:async k=>reqHeaders[k.toLowerCase()]??null,sizes:async()=>({responseBodySize:b.length}),response:async()=>r};
        const r={url:()=>url,status:()=>status,request:()=>q,headerValue:async k=>responseHeaders[k.toLowerCase()]??null,body:async()=>b,
            fromServiceWorker:()=>false,finished:async()=>null};this.waiters=this.waiters.filter(f=>!f(r));return r;
    }
    async goto(url){
        await this.ctx.hop(url);
        if(url===HOME && this.href==='about:blank'){
            const h=this.response(HOME,302,''),s=EDGE+'/oauth2/start?rd='+encodeURIComponent(HOME);await this.ctx.hop(s);
            const e=this.response(s,302,'','document',{},{},h.request());this.href=authURL().href;await this.ctx.hop(this.href);
            return this.response(this.href,200,'','document',{},{},e.request());
        }
        this.href=url;
        if(url===GROUP){this.proofs++;return this.response(url,this.proofs===2 && this.opt.expiredGroup?401:202,'','document',{cookie:'_p0v3_edge=synthetic-'+this.role},
            {'x-auth-request-user':this.opt.wrongSubject===this.role?subject.subscriber:subject[this.role],
             'x-auth-request-preferred-username':this.role==='subscriber'?'ntfyreader':'ntfyvisitor',
             'x-auth-request-groups':this.role==='nonsubscriber' && this.opt.broadGroup?'operators,ntfyweb':'ntfyweb'});}
        if(url===POLL)return this.response(url,this.opt.anon403?403:401,this.opt.anonLeak?marker:'','document',{},security);
        assert(url===HOME);await this.ctx.hop(SCRIPT,'GET','Script');
        this.response(SCRIPT,200,this.opt.badScript?'other':js,'script',{},{...security,'content-type':'text/javascript; charset=utf-8'});
        this.mount();return this.response(HOME,200,this.opt.badPage?'other':html,'document',{},{...security,'content-type':'text/html; charset=utf-8'});
    }
    mount(){
        const fields=this.fields={topic:{value:''},token:{value:''},result:{textContent:this.opt.stale?JSON.stringify(this.store.event):''},
            poll:{addEventListener:(name,fn)=>{assert.equal(name,'submit');this.listener=fn;}}};
        const env={document:{getElementById:id=>fields[id]},TextDecoder,AbortSignal,fetch:async(path,opts)=>{
            // Assertions outside the shipped script's catch are also checked by
            // the real runner against the observed response, field and DOM.
            if(path!=='/'+TOPIC+'/json?poll=1' || opts.method || opts.credentials!=='same-origin' || opts.redirect!=='error' ||
                opts.cache!=='no-store' || opts.headers.Authorization!=='Bearer '+secrets[this.role] || fields.token.value!=='' ||
                fields.result.textContent!=='')throw Error('wrong-product-fetch');
            const headers={authorization:opts.headers.Authorization,...!this.opt.noGroupCookie&&{cookie:'_p0v3_edge=synthetic-'+this.role}};await this.ctx.hop(APP+path,'GET','Fetch',headers);
            const row=this.opt.external?this.opt.external('poll',{token:secrets[this.role]}):this.role==='subscriber'?this.store.event:null;
            const allowed=row!==null;let content=allowed?JSON.stringify(this.opt.replaced?{...row,id:'testEvent002'}:row)+'\n':forbidden;
            let status=allowed?200:403;if(!allowed && this.opt.staleEdge){content='';status=401;}
            if(!allowed && this.opt.empty403)content='';if(!allowed && this.opt.refusalLeak)content+=this.store.event.message;
            if(allowed && this.opt.extraHistory)content+=JSON.stringify({...row,id:'testEvent002',message:'Other fixture message'})+'\n';
            this.response(APP+path,status,content,'fetch',headers,{...security,
                ...(allowed && this.opt.truncatedHistory?{'x-messages-truncated':'1'}:{})});this.store.polls++;
            return new Response(this.opt.wrongDom && allowed?marker:content,{status});
        }};
        vm.runInNewContext(js,env,{timeout:100});
    }
    issuerForm(){const self=this,nodes={};const form={ownerDocument:{URL:this.href},action:formURL,method:'post',target:'',
        querySelectorAll(q){const name=q.match(/^input\[name="([a-z]+)"\]$/)[1];nodes[name]={name,form,getClientRects:()=>[1]};return [nodes[name]];}};
        return {waitFor:async()=>{},evaluate:async(f,v)=>f(form,v),locator:()=>({count:async()=>1,evaluate:async f=>f({hasAttribute:()=>false}),click:async()=>{
            await self.ctx.hop(formURL,'POST');self.submitted++;if(self.submitted===1){assert(nodes.username.value===(self.role==='subscriber'?'ntfyreader':'ntfyvisitor'));
                assert(nodes.password.value===(self.opt.password?.[self.role]??'3'.repeat(64)));self.href=formURL;return;}
            assert(nodes.otp.value==='000000');const cb=CALLBACK+'?code=one&state=state';await self.ctx.hop(cb);const r=self.response(cb,302,'');
            await self.ctx.hop(HOME);self.href=HOME;self.response(HOME,200,html,'document',{},{},r.request());
        }})};}
    locator(sel){const f=this.fields;
        if(sel.startsWith('#kc-'))return this.issuerForm();
        if(sel==='body')return {textContent:async()=>f.result.textContent};
        if(sel==='script' || sel==='script[defer][src="/p0-ntfy-client.js"]')return {count:async()=>1};
        if(sel==='pre#result[aria-live="polite"]')return {isVisible:async()=>!this.opt.hidden,textContent:async()=>f.result.textContent,innerText:async()=>f.result.textContent};
        assert.equal(sel,'form#poll[autocomplete="off"]');const input=k=>({isVisible:async()=>true,inputValue:async()=>f[k].value,fill:async v=>{f[k].value=v;}});
        return {getByLabel:s=>{assert.equal(s,'Topic');return input('topic');},locator:s=>{assert.equal(s,'input#token[type="password"][autocomplete="off"]');return input('token');},
            getByRole:(r,o)=>{assert(r==='button' && o.name==='Read cached messages');return {isVisible:async()=>true,click:async()=>{
                await this.listener({preventDefault(){}});if(this.opt.notCleared)f.token.value=secrets[this.role];
            }};}};
    }
    getByRole(r,o){assert(r==='heading' && o.name==='Private notifications');return {isVisible:async()=>true};}
    async content(){return html+this.fields.result.textContent+(this.role==='nonsubscriber' && this.opt.hiddenDisclosure?this.store.event.message:'');}
    async evaluate(fn){return vm.runInNewContext('('+fn.toString()+')()',{localStorage:{length:0},sessionStorage:{length:0}});}
    async waitForFunction(fn){assert(vm.runInNewContext('('+fn.toString()+')()',{document:{getElementById:id=>this.fields[id]}}));}
}
function scenario(store,opt={}){
    const roles=[];return {roles,async newContext(settings){
        const role=['subscriber','nonsubscriber','anonymous'][roles.length];roles.push(role);
        assert(settings.ignoreHTTPSErrors===false && settings.serviceWorkers==='block' && !settings.httpCredentials && !settings.extraHTTPHeaders);
        let decision;const listeners={};const session={on:(name,f)=>{listeners[name]=f;},send:async(name,v)=>{
            if(name==='Page.getFrameTree')return {frameTree:{frame:{id:'root',url:page.href,
                loaderId:opt.missingLoader?null:'committed-reader'}}};decision={name,v};}};
        if(role==='subscriber')store.detachReader=()=>listeners['Page.frameDetached']({frameId:'root'});
        const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},on(){},routeWebSocket:async()=>{},route:async()=>{},newCDPSession:async()=>session,
            close:async()=>{},newPage:async()=>page,pages:()=>[page],storageState:async()=>({cookies:role===opt.contaminated?[{}]:[],origins:opt.persisted && page.fields?.result.textContent?[{origin:APP}]:[]}),
            cookies:async()=>page.submitted!==2?[]:[{name:'_p0v3_edge',value:'synthetic-'+role,domain:'.p0.home.arpa',path:'/',sameSite:'Lax',secure:true,httpOnly:true,expires:T+600}],
            hop:async(url,method='GET',type='Document',headers={})=>{
                decision=null;const request={url,method,headers};
                const network=()=>listeners['Network.requestWillBeSent']({request,requestId:'network',type,frameId:'root',
                    loaderId:opt.staleLoader?'stale-reader':'committed-reader',documentURL:HOME,
                    initiator:{type:'script',stack:{callFrames:[{url:opt.otherInitiator?HOME:SCRIPT}]}}});
                if(type==='Fetch' && !opt.pauseFirst && !opt.changedDocument)await network();
                await listeners['Fetch.requestPaused']({requestId:'id',networkId:opt.wrongRequestId?'other':'network',request,
                    resourceType:type==='Fetch'?'XHR':type,frameId:'root'});
                if(type==='Fetch' && opt.pauseFirst){assert.equal(decision,null);await network();}
                if(type==='Fetch' && opt.changedDocument){assert.equal(decision,null);listeners['Page.frameNavigated']({frame:{id:'root'}});
                    await network();}
                assert(decision.name==='Fetch.continueRequest');
                if(headers.authorization)assert(!Object.hasOwn(decision.v,'headers')); // observer never injects a credential
                const continued=decision.v.headers??Object.entries(headers).map(([name,value])=>({name,value}));
                const auth=continued.filter(k=>k.name.toLowerCase()==='authorization');
                assert(auth.length===(url===POLL && role!=='anonymous'?1:0));if(auth.length)assert(auth[0].value==='Bearer '+secrets[role]);
            }};
        const page=new Page(ctx,role,opt,store);return ctx;
    }};
}
function nativeMock(t,store,opt){
    t.mock.method(os,'networkInterfaces',()=>({lo:[{address:'127.0.0.1',internal:true}]}));
    t.mock.method(https,'request',(o,respond)=>{
        assert(o.hostname==='ntfy-native.p0.home.arpa' && o.servername===o.hostname && o.port===443 && o.rejectUnauthorized && !o.agent && o.ca===ca);
        const cert={subjectaltname:'DNS:'+o.hostname,raw:Buffer.from('synthetic-cert')};assert(o.checkServerIdentity(o.hostname,cert)===undefined);
        assert(o.checkServerIdentity(o.hostname,{...cert,raw:Buffer.from('wrong')}) instanceof Error);
        o.lookup(o.hostname,{},(e,ip,f)=>assert(!e && ip==='127.0.0.1' && f===4));
        const req=new EventEmitter();req.end=message=>{
            let body;if(o.method==='POST'){
                assert(store.phase==='install' && !o.headers.Authorization && o.auth==='ntfy-publisher:'+(opt.publisher??publisher.password) && o.path==='/'+TOPIC &&
                    fs.existsSync(path.join(store.root,'ntfy-publish.intent')) && o.headers['X-Firebase']==='no');store.posts++;
                store.event=opt.external?opt.external('post',{password:o.auth.split(':')[1],message}):{...item,message};if(opt.lostAck){req.emit('error',Error('uncertain'));return;}body=store.event;
            }else{
                assert(o.method==='GET' && o.path==='/v1/account' && !message && !o.headers.Cookie);
                if(o.auth){assert(store.phase==='install' && o.auth==='ntfy-publisher:'+(opt.publisher??publisher.password));
                    if(opt.detachDuringPublisherRead)store.detachReader();
                    body=opt.external?opt.external('self',{password:o.auth.split(':')[1]}):{username:'ntfy-publisher',role:'user'};}
                else{const r=Object.keys(secrets).find(r=>o.headers.Authorization==='Bearer '+secrets[r]);assert(r);store.self.push(r);
                    body=opt.external?opt.external('self',{token:secrets[r]}):{username:r==='nonsubscriber' && (opt.wrongNative || opt.nativeExpired && store.self.filter(v=>v===r).length===2)?'everyone':people[r],role:opt.admin?'admin':'user'};}
            }
            const res=Readable.from([Buffer.from(JSON.stringify(body))]);res.statusCode=200;res.headers={'content-type':'application/json'};respond(res);
        };return req;
    });
}
async function ask(r,op){assert(Object.hasOwn(people,r));if(op==='otp')return '000000';if(op==='issuer-password')return '3'.repeat(64);
    assert.equal(op,'personal-token');return secrets[r];}
module.exports={js,html,ca,secrets,subject,T,item,marker,forbidden,routePair,selectedRoutesJson,binding,publisher,formURL,authURL,scenario,nativeMock,ask};
