'use strict';
// Lightweight controls only. No browser, listener, DNS, Podman, VM, service or
// real credential. Synthetic Playwright surfaces do not establish native UI fit.
const test=require('node:test'), assert=require('node:assert/strict');
const fs=require('node:fs'), os=require('node:os'), path=require('node:path'), https=require('node:https');
const {Readable}=require('node:stream'); const {EventEmitter}=require('node:events');
const vm=require('node:vm');
const {APP,TOPIC,TTL,sha,oracle,source,event,pollReadback,refusal}=require('./guest_ntfy_oracle.cjs');
const {guard,HOME,AUTH,EDGE,POLL,CALLBACK,GROUP}=require('./guest_ntfy_edge.cjs');
const {publishOnce,intent}=require('./guest_ntfy_publish.cjs');
const {runNtfy,receive,nonsubscriber,deniedPoll,account,stock}=require('./guest_ntfy_phase.cjs');
const records=require('./guest_ntfy_records.cjs');
const {check,journey,phaseIntent,observation}=require('./guest_ntfy_driver.cjs');
const T=Math.floor(Date.now()/1000);
const script=Buffer.from('synthetic stock asset');
const binding={siteId:'00000000-0000-4000-8000-000000000001',installIntentSha256:'b'.repeat(64),rosterSha256:'c'.repeat(64),
    stockShellSha256:sha('synthetic shell'),stockScript:'/static/js/test.js',stockSha256:sha(script)};
const marker='Private handover notice [ntfy-'+'0'.repeat(32)+']';
const item={event:'message',topic:TOPIC,id:'testEvent001',time:T,expires:T+TTL,message:marker};
const held=oracle(binding,item,T), pin=sha(JSON.stringify(held));
const forbidden='{"code":40301,"http":403,"error":"forbidden"}';
const subject={subscriber:binding.siteId,nonsubscriber:binding.siteId.replace(/1$/,'2')};
const custody={subject,password(){},otp(){},nativePassword(){}};

// Compare independent original bytes, retained ID, exact topic/body/time/expiry,
// original case/site/grants, not just "some text came back" or a host clock.
test('source-bound event and seven-day wall-clock expiry',()=>{
    assert.deepEqual(source(binding,held,pin,T+TTL-1),held);
    for(const patch of [{siteId:subject.nonsubscriber},{installIntentSha256:'a'.repeat(64)},
        {rosterSha256:'a'.repeat(64)},{stockSha256:'a'.repeat(64)},{stockScript:'/private.js'}]) {
        assert.throws(()=>source({...binding,...patch},held,pin,T));
    }
    for(const patch of [{event:'open'},{topic:'other-topic'},{id:'testEvent002'},
        {message:marker.replace('[ntfy-0','[ntfy-1')},{time:T-1,expires:T-1+TTL},{expires:T+TTL+1}]) {
        assert.throws(()=>source(binding,{...held,original:{...item,...patch}},pin,T));
    }
    assert.throws(()=>source(binding,held,'f'.repeat(64),T));
    assert.throws(()=>source(binding,held,pin,T+TTL));
    assert.throws(()=>event({...item,time:T+61,expires:T+61+TTL},T));
});
test('stock poll must carry exactly one full original marked event',()=>{
    const line=JSON.stringify(item); pollReadback(line+'\n',held.original,T);
    for(const text of [line+'\n'+line,line.replace('testEvent001','testEvent002'),line.replace(TOPIC,'other-topic'),
        line.replace('handover','replacement'),JSON.stringify({...item,time:T+1,expires:T+1+TTL}),line+'\nnot-json','{}']) {
        assert.throws(()=>pollReadback(text,held.original,T));
    }
});
test('signed native denial is not a lost session, anonymous denial or disclosed event',()=>{
    refusal('nonsubscriber',403,forbidden+'\n'); refusal('anonymous',401,'');
    for(const [role,status,text] of [['nonsubscriber',401,''],['nonsubscriber',403,''],['anonymous',302,''],
        ['anonymous',200,''],['anonymous',403,marker],['nonsubscriber',403,forbidden+'\n'+JSON.stringify(item)],
        ['nonsubscriber',403,forbidden.replace('{','{"message":"'+marker+'",')],
        ['nonsubscriber',403,forbidden.replace('{','{"error":"ignored",')]]) assert.throws(()=>refusal(role,status,text));
});
function dir(t){const root=fs.mkdtempSync(path.join(__dirname,'.ntfy-ctl-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));return root;}
function dummyGrant(){const caPem='-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n';
    return {username:'ntfy-publisher',password:'0'.repeat(64),caPem,caSha256:sha(caPem),leafDerSha256:sha('synthetic-leaf')};}
test('exclusive private intent fences even a lost acknowledgement',async t=>{
    const root=dir(t); intent(root,binding,marker);
    const file=path.join(root,'ntfy-publish.intent'); const data=JSON.parse(fs.readFileSync(file));
    assert.equal(fs.statSync(file).mode & 0o777,0o600);
    assert.equal(data.bodySha256,sha(marker)); assert.equal(data.installIntentSha256,binding.installIntentSha256);
    assert(!fs.readFileSync(file,'utf8').includes(marker)); assert.throws(()=>intent(root,binding,marker),{code:'EEXIST'});
    const other=dir(t); fs.chmodSync(other,0o755); assert.throws(()=>intent(other,binding,marker));
});
test('one fixed private publish with no Firebase; no replay after transport loss',{skip:process.getuid()===0},async t=>{
    t.mock.method(os,'networkInterfaces',()=>({lo:[{address:'127.0.0.1',internal:true}]}));
    let calls=0,lose=false,root=dir(t);
    t.mock.method(https,'request',(o,onResponse)=>{
        assert(fs.existsSync(path.join(root,'ntfy-publish.intent'))); calls++;
        assert(o.hostname==='ntfy-native.p0.home.arpa' && o.servername===o.hostname && o.port===443 && o.rejectUnauthorized && o.agent===false);
        assert(o.method==='POST' ? o.path==='/'+TOPIC && o.headers['X-Firebase']==='no' : o.method==='GET' && o.path==='/v1/account');
        assert(o.auth.startsWith('ntfy-publisher:') && o.ca===dummyGrant().caPem);
        const cert={subjectaltname:'DNS:'+o.hostname,raw:Buffer.from('synthetic-leaf')};
        assert.equal(o.checkServerIdentity(o.hostname,cert),undefined);
        assert(o.checkServerIdentity(o.hostname,{...cert,raw:Buffer.from('wrong-leaf')}) instanceof Error);
        assert(o.checkServerIdentity('other.invalid',cert) instanceof Error);
        o.lookup('ignored',{},(err,ip,family)=>{assert(!err && ip==='127.0.0.1' && family===4);});
        const req=new EventEmitter(); req.end=message=>{
            if(lose && o.method==='POST'){req.emit('error',Error('private synthetic error'));return;}
            const payload=o.method==='GET'?{username:'ntfy-publisher',role:'user'}:{...item,message};
            const res=Readable.from([Buffer.from(JSON.stringify(payload))]);
            res.statusCode=200;res.headers={'content-type':'application/json'};onResponse(res);
        };return req;
    });
    const result=await publishOnce('install',root,binding,dummyGrant());
    assert(result.original.topic===TOPIC && result.original.message!==marker);
    root=dir(t);lose=true;
    await assert.rejects(publishOnce('install',root,binding,dummyGrant()),/^Error: publish-uncertain$/);
    await assert.rejects(publishOnce('install',root,binding,dummyGrant()),{code:'EEXIST'});
    for(const p of ['reboot','restore'])await assert.rejects(publishOnce(p,root,binding,dummyGrant()),/no-recovery-publish/);
    assert.equal(calls,4);
});
function authURL() {
    const u=new URL(AUTH+'/realms/p0v3/protocol/openid-connect/auth');
    u.search=new URLSearchParams({client_id:'p0v3-edge',redirect_uri:CALLBACK,response_type:'code',scope:'email groups openid profile',
        state:'state',code_challenge_method:'S256',code_challenge:'s'.repeat(43)}); return u;
}
test('S256 and single state-bound GROUP return before fixed read-only surfaces',()=>{
    for(const role of ['subscriber','nonsubscriber']){
        const g=guard(role), allow=(url,method='GET',type='Document')=>g.policy(new URL(url),method,type,true);
        assert(!allow(POLL)); assert(allow(HOME)); const wrong=authURL();wrong.searchParams.set('code_challenge_method','plain');
        assert(!allow(wrong));assert(allow(authURL()));
        const form=AUTH+'/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&execution=one&tab_id=tab&session_code=sc';
        const cb=CALLBACK+'?code=one&state=state';
        assert(!allow(cb)); assert(!allow(form,'POST')); g.arm(form); assert(allow(form,'POST'));
        assert(!allow(form,'POST')); g.arm(form); assert(allow(form,'POST'));
        assert(!allow(CALLBACK+'?code=one&state=other')); assert(allow(cb)); assert(!allow(cb));
        assert(allow(HOME)); g.admitted(); assert(allow(GROUP)); g.stock(); assert(allow(HOME));
        assert(allow(POLL,'GET','XHR'));assert(allow(APP+'/v1/account','GET','Fetch'));
        for(const url of [APP+'/'+TOPIC+'/ws',POLL+'&auth=fixture',APP+'/other-topic/auth',APP+'/v1/account/token',
            APP+'/static/js/main.js?authorization=fixture','https://public.invalid/']) assert(!allow(url,'GET','Fetch'));
        for(const method of ['POST','PUT','DELETE']) assert(!allow(APP+'/'+TOPIC,method,'Fetch'));
    }
    const g=guard('anonymous'); assert(!g.policy(new URL(HOME),'GET','Document',true));
    assert(!g.policy(authURL(),'GET','Document',true)); assert(g.policy(new URL(POLL),'GET','Document',true));
    assert(!g.policy(new URL(POLL),'GET','Document',true));
});
test('masked writes, external services and credential-in-URL transports cannot pass',()=>{
    const g=guard('subscriber');g.observe(POLL,'GET');g.blockedSocket('wss://ntfy.p0.home.arpa/'+TOPIC+'/ws?since=all');g.clean();
    for(const flag of [g=>g.observe(APP+'/'+TOPIC,'POST'),g=>g.observe('https://outside.invalid/push','GET'),
        g=>g.observe(POLL+'&auth=fixture','GET'),g=>g.blockedSocket('wss://ntfy.p0.home.arpa/'+TOPIC+'/ws?auth=fixture')]){
        const other=guard('subscriber');flag(other);assert.throws(()=>other.clean(),/unsafe-app-transport/);
    }
});
test('invalid recovery inputs stop before browser or publisher effects',async()=>{
    const never={newContext(){assert.fail('unexpected-context');}};
    for(const options of [ {phase:'restore',held,installOracleSha256:pin,install:{records:'unused',grant:dummyGrant()}},
        {phase:'reboot',held,installOracleSha256:'0'.repeat(64)}, {phase:'restore',held:null,installOracleSha256:pin},
        {phase:'install',held,install:{records:'unused',grant:dummyGrant()}}, {phase:'install',install:{records:'unused',grant:{}}},
        {phase:'invalid'},{phase:'restore',held,installOracleSha256:pin,custody:{...custody,subject:{subscriber:subject.subscriber,nonsubscriber:subject.subscriber}}}]){
        await assert.rejects(runNtfy(never,{binding,custody,...options}),/^Error: ntfy-inputs$/);
    }
});
// Small in-memory facade with independent DOM and HTTP observations. Never
// mirror a requested locator's text into the visible result by construction.
class Page {
    constructor(){this.urlValue=HOME;this.visible=[marker];this.pollText=JSON.stringify(item);this.authStatus=403;this.denied=forbidden;
        this.nativeUser='ntfy-visitor';this.nativeRole='user';this.tags=[APP+binding.stockScript];this.asset=script;this.mode='subscriber';}
    url(){return this.urlValue;} mainFrame(){return this;}
    response(url,status,body,type='fetch',redirected=false){
        const data=Buffer.from(body);const q={method:()=>'GET',frame:()=>this,isNavigationRequest:()=>type==='document',
            redirectedFrom:()=>redirected?{}:null,resourceType:()=>type,sizes:async()=>({responseBodySize:data.length})};
        return {url:()=>url,status:()=>status,request:()=>q,headerValue:async()=>null,finished:async()=>null,body:async()=>data};
    }
    waitForResponse(predicate){return new Promise((resolve,reject)=>{this.reply=r=>predicate(r)?resolve(r):reject(Error('unobserved-response'));});}
    async waitForURL(url){assert.equal(this.urlValue,url);}
    async goto(url){this.urlValue=url;if(url===HOME){this.reply(this.response(APP+binding.stockScript,200,this.asset,'script'));return this.response(HOME,200,this.shell??'synthetic shell','document');}
        assert.equal(url,POLL);return this.response(url,this.authStatus,this.denied,'document',this.redirected);}
    locator(sel){if(sel==='body')return {textContent:()=>this.content()};
        assert.equal(sel,'script[src]');return {evaluateAll:async fn=>fn(this.tags.map(src=>({src})))};}
    async content(){return this.markup??'private topic login required';}
    getByRole(kind,opts){
        if(kind==='button') {assert.equal(opts.name,'Subscribe to topic');return {click:async()=>{},waitFor:async()=>{}};}
        if(kind==='main') return {getByText:(text,{exact})=>{
            assert(exact);const rows=this.visible.filter(x=>x===text);
            return {waitFor:async({state})=>{assert(state==='visible' && rows.length>0);},count:async()=>rows.length,innerText:async()=>rows[0]};}};
        assert.equal(kind,'dialog');return {waitFor:async()=>{},getByRole:(k,o)=>{
            if(k==='textbox'){assert(o.name.test('Topic name'));return {inputValue:async()=>'',fill:async text=>assert.equal(text,TOPIC)};}
            assert(k==='button' && o.name==='Subscribe');return {click:async()=>{
                if(this.mode==='subscriber'){this.reply(this.response(POLL,200,this.pollText));this.urlValue=APP+'/'+TOPIC;}
                else this.reply(this.response(APP+'/'+TOPIC+'/auth',this.authStatus,this.denied));
            }};
        }};
    }
    async evaluate(fn,origin){
        const env={location:{origin:APP},TextDecoder,AbortSignal,fetch:async(url,opts)=>{
            assert.equal(url,'/v1/account');assert(opts.credentials==='same-origin' && opts.method==='GET' && !opts.headers);
            return {url:APP+url,status:200,headers:new Headers({'content-type':'application/json'}),
                body:new Response(JSON.stringify({username:this.nativeUser,role:this.nativeRole})).body};
        },origin};return vm.runInNewContext('('+fn.toString()+')(origin)',env);
    }
}
test('matched stock script, native self, UI poll and exact rendered message are all necessary',async()=>{
    const p=new Page();await stock(p,binding); p.asset=Buffer.from('custom viewer');await assert.rejects(stock(p,binding),/not-stock-ui/);
    p.asset=script;p.shell='custom viewer';await assert.rejects(stock(p,binding),/not-stock-ui/);
    p.shell='synthetic shell';p.tags=[];await assert.rejects(stock(p,binding),/not-stock-ui/);
    await assert.rejects(account(p,'subscriber'),/wrong-native-actor/);p.nativeUser='ntfy-subscriber';await account(p,'subscriber');
    p.nativeRole='admin';await assert.rejects(account(p,'subscriber'),/wrong-native-actor/);
    await receive(p,held.original);p.visible=[marker+' modified'];await assert.rejects(receive(p,held.original));
    p.visible=[marker,marker];await assert.rejects(receive(p,held.original));
    p.visible=[marker];p.pollText=JSON.stringify({...item,id:'testEvent002'});await assert.rejects(receive(p,held.original));
});
test('signed visitor sees native refusal, stays signed in; untouched visitor gets clean history denial',async()=>{
    const p=new Page();p.mode='denied';await nonsubscriber(p,held.original);await deniedPoll(p,'nonsubscriber');
    p.urlValue=HOME;p.nativeUser='everyone';await assert.rejects(nonsubscriber(p,held.original),/wrong-native-actor/);
    p.nativeUser='ntfy-visitor';p.markup='hidden '+marker;await assert.rejects(nonsubscriber(p,held.original),/disclosure/);
    p.authStatus=401;p.denied='';await deniedPoll(p,'anonymous');await assert.rejects(deniedPoll(p,'nonsubscriber'),/denial-status/);
    p.redirected=true;await assert.rejects(deniedPoll(p,'anonymous'),/unexpected-redirect/);
    p.redirected=false;p.denied=marker;await assert.rejects(deniedPoll(p,'anonymous'),/denial-body/);
});

// Drive the phase body, its real one-use OIDC policy, fresh-context boundary
// and on-disk witness checks with a tiny in-memory browser. No mock result/pin
// callback: a wrong subject, absent UI read or contaminated actor still fails.
const formURL=AUTH+'/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&execution=one&tab_id=tab&session_code=sc';
class ScenarioPage extends Page {
    constructor(ctx,role,options){super();this.ctx=ctx;this.role=role;this.options=options;
        this.urlValue='about:blank';this.submitted=0;this.waiters=[];
        this.mode=role==='subscriber'?'subscriber':'denied';this.nativeUser=role==='subscriber'?'ntfy-subscriber':'ntfy-visitor';
        this.reply=r=>{for(const w of [...this.waiters])if(w.when(r)){this.waiters.splice(this.waiters.indexOf(w),1);w.ok(r);}};
    }
    getByRole(kind,opts){
        if(this.options.store?.event && this.role==='subscriber'){
            this.visible=[this.options.store.event.message];this.pollText=JSON.stringify(this.options.store.event);
        }
        return super.getByRole(kind,opts);
    }
    context(){return this.ctx;} on(){} async routeWebSocket(){} waitForResponse(when){return new Promise(ok=>this.waiters.push({ok,when}));}
    nav(url,status,from){const req={url:()=>url,method:()=>'GET',redirectedFrom:()=>from,isNavigationRequest:()=>true,frame:()=>this,
        response:async()=>({status:()=>status})};return {url:()=>url,status:()=>status,request:()=>req};}
    async goto(url){
        await this.ctx.hop(url);
        if(url===HOME && this.urlValue==='about:blank'){
            const home=this.nav(HOME,302,null),start=new URL('/oauth2/start',EDGE);start.searchParams.set('rd',HOME);
            await this.ctx.hop(start.href);this.urlValue=authURL().href;await this.ctx.hop(this.urlValue);
            return this.nav(this.urlValue,200,this.nav(start.href,302,home.request()).request());
        }
        if(url===GROUP){this.urlValue=url; const r=this.nav(url,202,null);
            r.headerValue=async k=>({'x-auth-request-user':this.options.wrongSubject===this.role?subject.subscriber:subject[this.role],
                'x-auth-request-preferred-username':this.role==='subscriber'?'labowner':'ntfyvisitor',
                'x-auth-request-groups':this.role==='subscriber'?'operators':'ntfy-web'})[k];return r;}
        if(url===HOME)await this.ctx.hop(APP+binding.stockScript,'GET','Script');
        return super.goto(url);
    }
    locator(sel){
        if(!['#kc-form-login','#kc-otp-login-form'].includes(sel))return super.locator(sel);
        const self=this, nodes={};
        const form={ownerDocument:{URL:this.urlValue},action:formURL,method:'post',target:'',
            querySelectorAll(q){const name=q.match(/^input\[name="([a-z]+)"\]$/)[1];nodes[name]={name,form,getClientRects:()=>[{}]};return [nodes[name]];}};
        return {waitFor:async()=>{},evaluate:async(fn,args)=>fn(form,args),locator:()=>({count:async()=>1,
            evaluate:async fn=>fn({hasAttribute:()=>false}),click:async()=>{
                await self.ctx.hop(formURL,'POST');self.submitted++;
                if(self.submitted===1){assert(nodes.username.value===(self.role==='subscriber'?'labowner':'ntfyvisitor'));
                    assert(nodes.password.value==='3'.repeat(64));self.urlValue=formURL;return;}
                assert(self.submitted===2 && nodes.otp.value==='000000');
                const cb=CALLBACK+'?code=one&state=state';await self.ctx.hop(cb);const r=self.nav(cb,302,null);self.reply(r);
                await self.ctx.hop(HOME);self.urlValue=HOME;self.reply(self.nav(HOME,200,r.request()));
            }})};
    }
}
function scenario(options={}){
    const roles=[];
    return {roles,async newContext(settings){
        const cred=settings.httpCredentials,role=cred?(cred.username==='ntfy-subscriber'?'subscriber':'nonsubscriber'):'anonymous';
        roles.push(role);assert(settings.ignoreHTTPSErrors===false && settings.serviceWorkers==='block');
        if(cred)assert(cred.origin===APP && cred.send==='unauthorized' && cred.password==='4'.repeat(64));
        let paused,decision;const session={on:(_name,f)=>{paused=f;},send:async name=>{
            if(name==='Page.getFrameTree')return {frameTree:{frame:{id:'frame'}}};decision=name;}};
        const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},on(){},routeWebSocket:async()=>{},route:async()=>{},
            newCDPSession:async()=>session,close:async()=>{},newPage:async()=>page,pages:()=>[page],
            storageState:async()=>({cookies:role===options.contaminated?[{}]:[],origins:[]}),cookies:async()=>page.submitted!==2?[]:
                [{name:'_p0v3_edge',domain:'.p0.home.arpa',path:'/',sameSite:'Lax',secure:true,httpOnly:true,expires:T+600}],
            hop:async(url,method='GET',type='Document')=>{
                decision=null;await paused({requestId:'id',request:{url,method,headers:{}},resourceType:type,frameId:'frame'});
                assert(decision==='Fetch.continueRequest');
            }};
        const page=new ScenarioPage(ctx,role,options);return ctx;
    }};
}
function predecessors(t){
    const root=dir(t);records.save(root,'source-oracle.json',held);intent(root,binding,marker);
    for(const phase of ['install','reboot']){
        const attempt=phaseIntent(phase,binding,subject,phase==='install'?null:pin);
        records.save(root,phase+'.intent.json',attempt);records.save(root,phase+'.witness.json',observation(attempt,pin,T));
    }
    return {root,phase:'restore',binding,subject,installOracleSha256:pin};
}
async function ask(role,op){assert(['subscriber','nonsubscriber'].includes(role));
    if(op==='otp')return '000000';if(op==='issuer-password')return '3'.repeat(64);assert.equal(op,'native-password');return '4'.repeat(64);}
test('read-only restore checks three separate actors and original records, cannot replay',async t=>{
    const input=predecessors(t), browser=scenario(), request=t.mock.method(https,'request',()=>assert.fail('unexpected-native-call'));
    await journey(browser,input,ask);assert.deepEqual(browser.roles,['subscriber','nonsubscriber','anonymous']);
    assert.deepEqual(check(input.root,'restore',binding,subject,pin),held);
    assert.equal(request.mock.callCount(),0);await assert.rejects(journey(browser,input,ask),{code:'EEXIST'});
    assert.equal(browser.roles.length,3);assert.equal(request.mock.callCount(),0);
});
test('three synthetic boots publish just once and compare the same retained event',{skip:process.getuid()===0},async t=>{
    const root=dir(t),store={};let posts=0,reads=0,phase='install';
    t.mock.method(os,'networkInterfaces',()=>({lo:[{address:'127.0.0.1',internal:true}]}));
    t.mock.method(https,'request',(o,respond)=>{
        assert(phase==='install' && fs.existsSync(path.join(root,'install.intent.json')) && fs.existsSync(path.join(root,'ntfy-publish.intent')));
        const req=new EventEmitter();req.end=message=>{
            let body;if(o.method==='POST'){assert.equal(++posts,1);body=store.event={...item,message};}
            else{assert.equal(++reads,1);body={username:'ntfy-publisher',role:'user'};}
            const resp=Readable.from([Buffer.from(JSON.stringify(body))]);resp.statusCode=200;resp.headers={'content-type':'application/json'};respond(resp);
        };return req;
    });
    await journey(scenario({store}),{root,phase,binding,subject,installOracleSha256:null,publisher:dummyGrant()},ask);
    const original=fs.readFileSync(path.join(root,'source-oracle.json')),installOracleSha256=sha(original);
    for(phase of ['reboot','restore']){
        const actors=scenario({store});await journey(actors,{root,phase,binding,subject,installOracleSha256},ask);
        assert.deepEqual(actors.roles,['subscriber','nonsubscriber','anonymous']);assert(fs.readFileSync(path.join(root,'source-oracle.json')).equals(original));
        assert.deepEqual(check(root,phase,binding,subject,installOracleSha256).original,store.event);
    }
    assert(posts===1 && reads===1);
});
test('wrong subject or contaminated anonymous visitor leaves intent and no witness',async t=>{
    for(const opts of [{wrongSubject:'nonsubscriber'},{contaminated:'anonymous'}]){
        const input=predecessors(t);await assert.rejects(journey(scenario(opts),input,ask),/^Error: ntfy-(nonsubscriber-s256-group|anonymous-context)$/);
        assert(fs.existsSync(path.join(input.root,'restore.intent.json')));assert(!fs.existsSync(path.join(input.root,'restore.witness.json')));
        await assert.rejects(journey(scenario(),input,ask),{code:'EEXIST'});
    }
});
