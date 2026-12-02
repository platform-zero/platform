'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const {APP,TOPIC,TTL,sha,oracle,source,pollReadback,refusal,PAGE_SHA,SCRIPT_SHA}=require('./guest_ntfy_oracle.cjs');
const {guard,HOME,AUTH,CALLBACK,GROUP,POLL,SCRIPT}=require('./guest_ntfy_edge.cjs');
const {enrollment,checkMailReturn}=require('./guest_ntfy_identity.cjs');
const {routes}=require('./guest_ntfy_routes.cjs');
const {intent,publishOnce}=require('./guest_ntfy_publish.cjs');
const records=require('./guest_ntfy_records.cjs');const {check,journey,phaseIntent,observation}=require('./guest_ntfy_driver.cjs');
const {js,html,ca,secrets,subject,T,item,marker,forbidden,routePair,selectedRoutesJson,binding,publisher,formURL,authURL,scenario,nativeMock,ask}=require('./test_guest_ntfy_fixture.cjs');
const held=oracle(binding,item,T),pin=sha(JSON.stringify(held));
function boot(t,phase='restore'){
    const root=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'ntfy-control-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
    if(phase!=='install'){
        records.save(root,'source-oracle.json',held);intent(root,binding,marker);
        for(const p of phase==='restore'?['install','reboot']:['install']){
            const attempt=phaseIntent(p,binding,subject,p==='install'?null:pin);
            records.save(root,p+'.intent.json',attempt);records.save(root,p+'.witness.json',observation(attempt,pin,T));
        }
    }
    return {root,phase,binding,subject,nativeCaPem:ca,selectedRoutesJson,installOracleSha256:phase==='install'?null:pin,...phase==='install'&&{publisher}};
}
function store(input){return {event:item,phase:input.phase,root:input.root,posts:0,polls:0,self:[]};}
test('admitted markup and script are the exact Kotlin trimIndent assets, not a recreated SPA',()=>{
    assert.equal(sha(html),PAGE_SHA);assert.equal(sha(js),SCRIPT_SHA);
    const tags=JSON.parse(execFileSync('python3',['-I','-B','-c',`from html.parser import HTMLParser
import json,sys
class Parse(HTMLParser):
 def handle_starttag(self,t,a): rows.append([t,dict(a)])
rows=[];Parse().feed(sys.stdin.read());print(json.dumps(rows))`],{input:html}));
    const only=t=>tags.filter(([k])=>k===t).map(([,v])=>v);
    assert.deepEqual(only('form'),[{id:'poll',autocomplete:'off'}]);assert.deepEqual(only('input').map(v=>v.id),['topic','token']);
    assert.deepEqual(only('input')[1],{id:'token',type:'password',autocomplete:'off',required:null});
    assert.deepEqual(only('script'),[{src:'/p0-ntfy-client.js',defer:null}]);assert.deepEqual(only('pre'),[{id:'result','aria-live':'polite'}]);
    assert(html.includes('<label>Topic <input') && html.includes('<label>Personal ntfy token <input') &&
        html.includes('<button type="submit">Read cached messages</button>') && html.includes('<h1>Private notifications</h1>'));
});
test('original pair pin and reader/gateway/native credential separation',()=>{
    routes(selectedRoutesJson,binding.readerRouteSha256);
    const mutated=patch=>{const pair=structuredClone(routePair),w=pair[0].handle[0].routes,a=w[5].handle[0].routes;
        patch(w,a,pair[1]);return JSON.stringify(pair);};
    for(const raw of [mutated(w=>w[4].handle[0].headers.request.delete=[]),
        mutated(w=>w[5].match[0].header_regexp['Remote-Groups'].pattern='(^|.*[,\\s])(users)([,\\s].*|$)'),
        mutated(w=>w[1].match=[]),mutated((_w,a)=>a[0].handle[0].request.delete=[]),
        mutated((_w,a)=>a[3].handle[0].headers.request.set.Authorization=['shared']),mutated((_w,a)=>a[2].handle[0].body='other'),
        mutated((_w,_a,n)=>n.handle[0].routes[1].handle[0].upstreams=[{dial:'other:8080'}])]){
        assert.throws(()=>routes(raw,binding.readerRouteSha256));assert.throws(()=>routes(raw,sha(raw)));
    }
});
test('receipt-bound event and seven-day wall-clock expiry',()=>{
    assert.deepEqual(source(binding,held,pin,T+TTL-1),held);assert.throws(()=>source(binding,held,pin,T+TTL));
    for(const k of ['installIntentSha256','rosterSha256','readerRouteSha256','nativeLeafSha256','subscriberTokenSha256','nonsubscriberTokenSha256'])
        assert.throws(()=>source({...binding,[k]:'1'.repeat(64)},held,pin,T));
    assert.throws(()=>source(binding,held,'1'.repeat(64),T));
    const line=JSON.stringify(item);pollReadback(line+'\n',held.original,T);
    for(const patch of [{event:'open'},{topic:'other-topic'},{id:'testEvent002'},{message:'replacement'},{time:T-1,expires:T-1+TTL},{expires:T+TTL+1}]){
        assert.throws(()=>source(binding,{...held,original:{...item,...patch}},pin,T));assert.throws(()=>pollReadback(JSON.stringify({...item,...patch}),held.original,T));
    }
    const unrelated=JSON.stringify({...item,id:'testEvent002',message:'Other fixture message'});
    for(const body of [line+'\n'+line,unrelated+'\n'+line,line+'\n'+unrelated,line+'\n[]\n',line+'\n\n',''])
        assert.throws(()=>pollReadback(body,held.original,T),/original-event-count/);
});
function armed(){const g=guard('nonsubscriber');const hop=(url,m='GET',type='Document')=>g.policy(new URL(url),m,type,true,{});
    assert(hop(HOME));const wrong=authURL();wrong.searchParams.set('code_challenge_method','plain');assert(!hop(wrong));assert(hop(authURL()));
    g.arm(formURL);assert(hop(formURL,'POST'));assert(!hop(formURL,'POST'));g.arm(formURL);assert(hop(formURL,'POST'));
    assert(!hop(CALLBACK+'?code=one&state=other'));assert(hop(CALLBACK+'?code=one&state=state'));assert(hop(HOME));g.admitted();
    assert(hop(GROUP));g.reader();assert(hop(HOME));assert(hop(SCRIPT,'GET','Script'));assert(!hop(APP+'/v1/account'));
    g.armPoll(sha(secrets.nonsubscriber));return g;
}
test('one unchanged Bearer on exactly one top-frame, same-origin, unredirected reader Fetch',()=>{
    const headers={Authorization:'Bearer '+secrets.nonsubscriber},g=armed();
    for(const args of [[POLL,'GET','Fetch',true,{},null,false],[POLL,'GET','Fetch',true,{Authorization:'Bearer '+secrets.subscriber}],
        [POLL,'GET','Fetch',true,{...headers,'X-Auth':secrets.nonsubscriber}],[POLL,'GET','Fetch',true,{...headers,'Proxy-Authorization':'x'}],[POLL,'GET','Fetch',true,{...headers,Referer:HOME}],
        [POLL,'GET','Fetch',false,headers],[POLL,'GET','Fetch',true,headers,null,true],[POLL,'POST','Fetch',true,headers,'x'],
        [POLL,'GET','Document',true,headers],[POLL+'&since=all','GET','Fetch',true,headers],[POLL+'&auth=fixture','GET','Fetch',true,headers],
        [GROUP,'GET','Fetch',true,headers],[AUTH+'/resources/x','GET','Fetch',true,headers],['https://outside.invalid/','GET','Fetch',true,headers]]){
        const [url,...rest]=args;assert(!g.policy(new URL(url),...rest));
    }
    assert(g.policy(new URL(POLL),'GET','Fetch',true,headers));g.spent();assert(!g.policy(new URL(POLL),'GET','Fetch',true,headers));
    const a=guard('anonymous');assert(!a.policy(new URL(POLL),'GET','Document',true,{Cookie:'fixture'}));
    assert(!a.policy(new URL(POLL),'GET','Document',true,headers));assert(a.policy(new URL(POLL),'GET','Document',true,{}));
});
const mailIssuer=AUTH+'/realms/p0v3/login-actions/';
const sameTab='client_id=p0v3-edge&tab_id=tab';
const mail=mailIssuer+'action-token?'+sameTab+'&key=synthetic.link.sig&client_data=fixture';
const finish=mailIssuer+'required-action?'+sameTab+'&client_data=fixture';
function enrolled(){
    const setup=enrollment();setup.bindTab('tab');
    for(const action of ['UPDATE_PASSWORD','CONFIGURE_TOTP']){
        const form=mailIssuer+'required-action?'+sameTab+'&session_code=sc&execution='+action;
        setup.arm(form,action);assert(setup.policy(new URL(form),'POST'));
    }
    return setup;
}
test('mail admits one exact original tab/action and at most one same-client-data finish',()=>{
    const setup=enrolled(), hop=(url,m='GET')=>setup.policy(new URL(url),m);
    for(const url of [mail.replace('&tab_id=tab',''),mail+'&execution=VERIFY_EMAIL',mail+'&tab_id=tab',mail.replace('=fixture','=')])
        assert.throws(()=>setup.link(url));
    setup.link(mail);assert(!hop(finish));assert(hop(mail));assert(!hop(mail));
    for(const url of [finish.replace('=fixture','=different'),finish+'S',finish+'&auth_session_id=other',finish+'&execution=VERIFY_EMAIL',finish.replace('tab_id=tab','tab_id=other')])
        assert(!hop(url));
    assert(!hop(finish,'POST'));assert(hop(finish));assert(!hop(finish));assert(setup.followed());
    const direct=enrolled(), noData=mail.replace('&client_data=fixture','');
    direct.link(noData);assert(direct.policy(new URL(noData),'GET'));assert(!direct.policy(new URL(finish),'GET'));
});
test('mail return requires the observed original redirect chain before the gateway is admitted',async()=>{
    const frame={}, target=CALLBACK+'?code=one&state=state';
    const reply=(from,url,status,to,opts={})=>{
        const res={status:()=>status,url:()=>url,headerValue:async()=>to,fromServiceWorker:()=>!!opts.worker};
        res.request=()=>({method:()=>opts.method||'GET',url:()=>url,frame:()=>opts.frame||frame,isNavigationRequest:()=>true,
            redirectedFrom:()=>from,response:async()=>res});return res;
    };
    for(const mode of ['direct','same-tab','missing-hop','wrong-location','worker','other-frame','other-link','unexpected-action']){
        const page={mainFrame:()=>frame}, gate={callback:url=>url===target}, setup=enrolled();
        setup.link(mail);assert(setup.policy(new URL(mail),'GET'));
        const withFinish=mode!=='direct';
        if(withFinish)assert(setup.policy(new URL(finish),'GET'));
        const u=mode==='unexpected-action'?finish+'&execution=VERIFY_EMAIL':finish;
        const link=reply(null,mode==='other-link'?mail.replace('synthetic','notoriginal'):mail,302,withFinish?u:target);
        const prev=withFinish&&mode!=='missing-hop'?reply(link.request(),u,302,mode==='wrong-location'?HOME:target,
            {worker:mode==='worker',frame:mode==='other-frame'?{}:frame}):link;
        const callback=reply(prev.request(),target,302,HOME), home=reply(callback.request(),HOME,200,null);
        const check=checkMailReturn(page,gate,setup,mail,home,callback.request());
        if(['direct','same-tab'].includes(mode))await check;else await assert.rejects(check);
    }
});

test('clean anonymous edge 401 and signed native 403 are not interchangeable',()=>{
    refusal('anonymous',401,'');refusal('nonsubscriber',403,forbidden+'\n');
    for(const args of [['anonymous',403,''],['anonymous',401,forbidden],['anonymous',302,''],['nonsubscriber',401,''],
        ['nonsubscriber',403,''],['nonsubscriber',403,forbidden+JSON.stringify(item)],['nonsubscriber',403,forbidden.replace('{','{"error":"duplicate",')]])
        assert.throws(()=>refusal(...args));
});
test('new input/phase binds actual routes and refuses a publisher on every recovery',async t=>{
    const input=boot(t),b=scenario({});
    for(const patch of [{publisher},{installOracleSha256:'a'.repeat(64)},{selectedRoutesJson:'[]'},{nativeCaPem:'other'},
        {subject:{subscriber:subject.subscriber,nonsubscriber:subject.subscriber}}])await assert.rejects(journey(b,{...input,...patch},ask));
    for(const p of ['restore','reboot'])await assert.rejects(publishOnce(p,input.root,binding,publisher),/no-recovery-publish/);
    assert(!b.roles.length && !fs.existsSync(path.join(input.root,'restore.intent.json')));
});
// Mock only the native transport. The production issuer state machine, reader
// policy, original asset bytes, shipped submit listener, source/witness chain
// and CDP header decision run normally on each synthetic boot.
const regular={skip:process.getuid()===0};
test('three fresh synthetic boots, exact rendered original and native/edge refusals; INSTALL alone publishes',regular,async t=>{
    const first=boot(t,'install'),s=store(first);nativeMock(t,s,{});
    await journey(scenario(s),first,ask);const original=fs.readFileSync(path.join(first.root,'source-oracle.json')),sourcePin=sha(original);
    for(const phase of ['reboot','restore']){
        const {publisher:_p,...rest}=first;s.phase=phase;const b=scenario(s,{pauseFirst:phase==='restore'}),input={...rest,phase,installOracleSha256:sourcePin};
        await journey(b,input,ask);assert.deepEqual(b.roles,['subscriber','nonsubscriber','anonymous']);
        assert.deepEqual(check(first.root,phase,binding,subject,sourcePin).original,s.event);
        assert(fs.readFileSync(path.join(first.root,'source-oracle.json')).equals(original));
    }
    assert.equal(s.posts,1);assert.equal(s.polls,6);assert.deepEqual(s.self,Array(3).fill(['subscriber','nonsubscriber','nonsubscriber']).flat());
});
for (const [fault,stage,publishIntentExists] of [
    ['missingLoader','subscriber-poll',false],['detachDuringPublisherRead','original-publish',true]
]) {
    test('INSTALL refuses before POST: '+fault,regular,async t=>{
        const input=boot(t,'install'),s=store(input),opts={[fault]:true};nativeMock(t,s,opts);
        await assert.rejects(journey(scenario(s,opts),input,ask),new RegExp('^Error: ntfy-'+stage+'$'));
        assert.equal(s.posts,0);assert.equal(s.polls,0);
        assert.equal(fs.existsSync(path.join(input.root,'ntfy-publish.intent')),publishIntentExists);
        for(const f of ['source-oracle.json','install.witness.json'])assert(!fs.existsSync(path.join(input.root,f)));
        await assert.rejects(journey(scenario(s),input,ask));assert.equal(s.posts,0);
    });
}

test('uncertain publish leaves exclusive intents, no source/witness or replay',regular,async t=>{
    const input=boot(t,'install'),s=store(input),b=scenario(s);nativeMock(t,s,{lostAck:true});
    await assert.rejects(journey(b,input,ask),/^Error: ntfy-original-publish$/);assert.equal(s.posts,1);assert.equal(s.polls,0);
    for(const f of ['install.intent.json','ntfy-publish.intent'])assert.equal(fs.statSync(path.join(input.root,f)).mode&0o777,0o600);
    for(const f of ['source-oracle.json','install.witness.json'])assert(!fs.existsSync(path.join(input.root,f)));
    await assert.rejects(journey(b,input,ask));assert.equal(s.posts,1);assert.equal(b.roles.length,1);
});
for(const [fault,label] of [ ['badPage','subscriber-reader'],['badScript','subscriber-reader'],['stale','subscriber-reader'],
    ['wrongDom','subscriber-poll'],['hidden','subscriber-poll'],['replaced','subscriber-poll'],['notCleared','subscriber-poll'],['persisted','subscriber-poll'],
    ['extraHistory','subscriber-poll'],['truncatedHistory','subscriber-poll'],
    ['otherInitiator','subscriber-poll'],['wrongRequestId','subscriber-poll'],['staleLoader','subscriber-poll'],['changedDocument','subscriber-poll'],
    ['wrongNative','nonsubscriber-native-self'],['swappedToken','nonsubscriber-native-self'],['admin','subscriber-native-self'],
    ['wrongSubject','nonsubscriber-s256-group'],['broadGroup','nonsubscriber-s256-group'],['staleEdge','nonsubscriber-poll'],
    ['empty403','nonsubscriber-poll'],['refusalLeak','nonsubscriber-poll'],['hiddenDisclosure','nonsubscriber-poll'],
    ['expiredGroup','nonsubscriber-recheck'],['nativeExpired','nonsubscriber-recheck'],['noGroupCookie','subscriber-poll'],['contaminated','anonymous-context'],['anon403','anonymous-history-denial'],['anonLeak','anonymous-history-denial'] ]){
    test('does not qualify: '+fault,regular,async t=>{
        const input=boot(t),s=store(input),opt={[fault]:fault==='wrongSubject'?'nonsubscriber':fault==='contaminated'?'anonymous':true};
        nativeMock(t,s,opt);const b=scenario(s,opt);
        const custody=(r,op)=>fault==='swappedToken' && r==='nonsubscriber' && op==='personal-token'?secrets.subscriber:ask(r,op);
        await assert.rejects(journey(b,input,custody),new RegExp('^Error: ntfy-'+label+'$'));
        assert.equal(s.posts,0);assert(!fs.existsSync(path.join(input.root,'restore.witness.json')));
        if(['otherInitiator','wrongRequestId','staleLoader','changedDocument'].includes(fault))assert.equal(s.polls,0);
        await assert.rejects(journey(scenario(s),input,ask),{code:'EEXIST'});
    });
}
