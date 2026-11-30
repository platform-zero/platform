'use strict';
// In-process document/CDP double, loaded ONLY by the offline Python control.
// No sockets, executable, cookies, disk or captured form values. Drive the real
// launch/fresh/nativeSubmit, request policies, page predicates and stdout pipe.
const assert=require('node:assert/strict'), crypto=require('node:crypto');
const E='https://keycloak-auth.p0.home.arpa', A='https://auth.p0.home.arpa', app='https://websearch.p0.home.arpa';
const realm=A+'/realms/p0v3', oidc=realm+'/protocol/openid-connect/', cb=E+'/oauth2/callback', home=app+'/', search=app+'/search';
const query=search+'?q=otter', csv=query+'&format=csv', session=E+'/oauth2/auth', start=E+'/oauth2/start?rd='+encodeURIComponent(session);
const account=realm+'/account/', verifier='v'.repeat(43), challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
function authorize(entry, client='p0v3-edge') {return oidc+'auth?'+new URLSearchParams({client_id:client,redirect_uri:client==='account-console'?account:cb,
    response_type:'code',state:client==='account-console'?'nonce':'t:'+entry,code_challenge_method:'S256',code_challenge:challenge,scope:'openid email groups profile'});}
const auth=realm+'/login-actions/authenticate?client_id=p0v3-edge&tab_id=t&session_code=f&execution=e';
const action=id=>realm+'/login-actions/required-action?client_id=p0v3-edge&tab_id=t&session_code=f&execution='+id;
const mode=process.argv.at(-1), first=process.env.SEARXNG_CONTROL_PHASE==='install';
const visitor='22222222-2222-4222-8222-222222222222', owner='33333333-3333-4333-8333-333333333333';
exports.chromium={launch:async opts=>{
    assert.ok(opts.chromiumSandbox); const contexts=[]; let index=0;
    return {contexts:()=>contexts,close:async()=>assert.equal(contexts.length,0),newContext:async options=>{
        assert.equal(options.serviceWorkers,'block'); assert.equal(contexts.length,0); index++;
        const signed=index===1, actor=mode==='search-nonmember' && signed;
        const frame={}, fields={}, listeners=[], respHeaders={}; let paused, allowed, current, dest, logged=false, resultRows=false;
        async function hop(url,method='GET',type='Document',body) {
            allowed=false; await paused({requestId:'r',request:{url,method,headers:{},postData:body},resourceType:type,frameId:'main'});
            assert.ok(allowed,'unexpected blocked document or request');
        }
        function reply(url,status,method='GET',from=null,location=null,doc=true,body='') {
            const req={url:()=>url,method:()=>method,isNavigationRequest:()=>doc,redirectedFrom:()=>from,frame:()=>frame,
                postData:()=>url===search&&!doc?'q=otter&format=csv':null,response:async()=>r,sizes:async()=>({responseBodySize:body.length})};
            const h={'content-length':String(body.length),'content-type':'text/plain'};
            const r={url:()=>url,status:()=>status,request:()=>req,frame:()=>frame,fromServiceWorker:()=>false,finished:async()=>null,
                allHeaders:async()=>h,headerValue:async k=>k==='location'?location:null,headerValues:async k=>respHeaders[k]||[],body:async()=>Buffer.from(body),
                json:async()=>({token_type:'bearer',access_token:'offline-owner-token'})};
            for (const l of listeners.slice()) if(l.pred(r)) {listeners.splice(listeners.indexOf(l),1);l.resolve(r);} return r;
        }
        async function callback(url,method) {
            const c=cb+'?'+new URLSearchParams({code:'fixture',state:'t:'+dest});
            const last=reply(url,302,method,null,c); await hop(c); const back=reply(c,302,'GET',last.request(),dest);
            await hop(dest); current=dest; logged=true;
            Object.assign(respHeaders,{'x-auth-request-user':[process.env.SEARXNG_CONTROL_FAULT==='subject'?owner:visitor],
                'x-auth-request-preferred-username':['searchvisitor'],'x-auth-request-email':['searchvisitor@p0.home.arpa']});
            return reply(dest,actor?202:200,'GET',back.request());
        }
        function formAction(){return current.includes('/required-action')?current.split('&mode=')[0]:auth;}
        function loc(sel,row) {
            const locator={locator:s=>loc(s,row),first:()=>locator,waitFor:async()=>{},isVisible:async()=>true,inputValue:async()=>'',
                count:async()=>sel==='article'?(resultRows?2:0):sel.includes('article')||sel==='no-results'?0:1,
                all:async()=>[loc('article',0),loc('article',1)],
                innerText:async()=>sel.includes('secret-key')?'S'.repeat(32):['Otter astronomy','Otter habitat'][row],
                allInnerTexts:async()=>['Email has been sent to your address searchvisitor@p0.home.arpa.'],
                getAttribute:async k=>k==='id'?(current.includes('UPDATE_PASSWORD')?'kc-passwd-update-form':'kc-totp-settings-form'):
                    sel==='a#mode-manual'?current+'&mode=manual':['https://example.invalid/fixture/stars','https://example.invalid/fixture/otter'][row],
                evaluate:async (fn,arg)=>{
                    const f={ownerDocument:{URL:current},method:'post',action:formAction(),target:'',hasAttribute:()=>false,
                        querySelectorAll:s=>{const n=s.match(/name="([\w-]+)"/)[1];return [fields[n]={form:f,name:n,getClientRects:()=>[1]}];}};
                    if(sel==='a[href]') f.href=['https://example.invalid/fixture/stars','https://example.invalid/fixture/otter'][process.env.SEARXNG_CONTROL_FAULT==='pair'?1-row:row];
                    if(sel.startsWith('input[name="q"')) f.form={action:search,method:'post'};
                    return fn(f,arg);
                },fill:async v=>assert.equal(v,'otter'),press:async()=>{await hop(search,'POST','Document','q=otter');resultRows=true;current=search;reply(search,200,'POST');},
                click:async()=>{
                    if(sel==='a#mode-manual'){current+='&mode=manual';await hop(current);return;}
                    const u=formAction(); await hop(u,'POST');
                    if(fields.username){assert.equal(fields.username.value,actor?'searchvisitor':'labowner');delete fields.username;
                        current=actor&&first?action('UPDATE_PASSWORD'):auth; await hop(current);}
                    else if(fields['password-new']){assert.equal(fields['password-new'].value,fields['password-confirm'].value);delete fields['password-new'];current=action('CONFIGURE_TOTP');await hop(current);}
                    else if(fields.totp){assert.match(fields.totp.value,/^\d{6}$/);current=action('VERIFY_EMAIL');await hop(current);}
                    else {assert.match(fields.otp.value,/^\d{6}$/);await callback(u,'POST');}
                }}; return locator;
        }
        const page={on:()=>{},mainFrame:()=>frame,url:()=>current,locator:loc,getByRole:loc,getByText:()=>loc('no-results'),
            waitForLoadState:async()=>{},waitForURL:async pred=>assert.ok(typeof pred==='function'?pred(new URL(current)):current===pred),
            waitForResponse:pred=>new Promise(resolve=>listeners.push({pred,resolve})),
            evaluate:async(fn,arg)=>{ // Run the real page fetch closure against the synthetic response.
                const fetch=async(u,opts)=>{await hop(u,opts.method,'Fetch',opts.body.toString());reply(u,403,'POST',null,null,false,'Forbidden');return {redirected:false,url:u,status:403};};
                return require('node:vm').runInNewContext('('+fn.toString()+')(arg)',{arg,fetch,URLSearchParams});
            },goto:async u=>{
                await hop(u); if(mode==='untrusted') throw Error('net::ERR_CERT_AUTHORITY_INVALID');
                if(u.startsWith(realm+'/login-actions/action-token?')) return callback(u,'GET');
                if(logged && u===query){current=u;return reply(u,403);}
                if(logged && u===csv){current=u;resultRows=false;return reply(u,403,'GET',null,null,true,'Forbidden');}
                if(logged && u===home){current=u;return reply(u,200);}
                if(logged && u===account){await hop(authorize(account,'account-console'));await hop(account+'?code=f&state=nonce');
                    await hop(oidc+'token','POST','Fetch',new URLSearchParams({client_id:'account-console',grant_type:'authorization_code',redirect_uri:account,code:'f',code_verifier:verifier}).toString());
                    reply(oidc+'token',200,'POST',null,null,false);current=account;return;}
                dest=u===start?session:u;current=authorize(dest);const before=reply(u,302,'GET',null,current);await hop(current);
                return reply(current,200,'GET',before.request());
            }};
        const cdp={on:(event,fn)=>{paused=fn;},send:async name=>{if(name==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};
            if(name==='Fetch.continueRequest')allowed=true;}};
        const ctx={newPage:async()=>page,newCDPSession:async()=>cdp,routeWebSocket:async()=>{},route:async()=>{},on:()=>{},cookies:async()=>[],
            pages:()=>[page],setDefaultTimeout:()=>{},setDefaultNavigationTimeout:()=>{},close:async()=>{contexts.pop();}};
        contexts.push(ctx);return ctx;
    }};
}};
