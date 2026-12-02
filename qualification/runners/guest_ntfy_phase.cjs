'use strict';
// Actual appliance product surface: Caddy's GROUP-protected private reader,
// not ntfy's upstream SPA. This module never issues a topic fetch itself.
const {APP,TOPIC,PAGE_SHA,SCRIPT_SHA,sha,need,bound,source,pollReadback,refusal}=require('./guest_ntfy_oracle.cjs');
const {HOME,POLL,SCRIPT,guard,groupLogin,groupProof}=require('./guest_ntfy_edge.cjs');
const {readerContext}=require('./guest_ntfy_context.cjs');
const {publishOnce,grant,verifyPerson}=require('./guest_ntfy_publish.cjs');
const now=()=>Math.floor(Date.now()/1000);
const DENIED='Access refused or session expired.';
const CSP="default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
async function bytes(r,max){
    need(r && !r.fromServiceWorker() && !r.request().redirectedFrom() && !(await r.headerValue('location')),'unexpected-response');
    need(!await r.finished(),'response-incomplete');
    const size=(await r.request().sizes()).responseBodySize;need(Number.isSafeInteger(size) && size>=0 && size<=max,'response-limit');
    const data=await r.body();need(data.length<=max,'response-limit');return data;
}
async function security(r){
    need(await r.headerValue('content-security-policy')===CSP && await r.headerValue('cache-control')==='no-store' &&
        await r.headerValue('referrer-policy')==='no-referrer' && await r.headerValue('x-content-type-options')==='nosniff','reader-policy');
}
async function openReader(page){
    const [script,doc]=await Promise.all([page.waitForResponse(r=>r.url()===SCRIPT && r.request().resourceType()==='script' &&
        r.request().method()==='GET' && r.request().frame()===page.mainFrame()),page.goto(HOME,{waitUntil:'load'})]);
    need(doc?.url()===HOME && doc.status()===200 && page.url()===HOME && script.status()===200 &&
        await doc.headerValue('content-type')==='text/html; charset=utf-8' && await script.headerValue('content-type')==='text/javascript; charset=utf-8' &&
        sha(await bytes(doc,4096))===PAGE_SHA && sha(await bytes(script,8192))===SCRIPT_SHA,'not-shipped-reader');
    await security(doc);await security(script);
    const form=page.locator('form#poll[autocomplete="off"]');
    const topic=form.getByLabel('Topic',{exact:true}), field=form.locator('input#token[type="password"][autocomplete="off"]');
    const submit=form.getByRole('button',{name:'Read cached messages',exact:true});
    const result=page.locator('pre#result[aria-live="polite"]');
    need(await page.getByRole('heading',{name:'Private notifications',exact:true}).isVisible() &&
        await page.locator('script').count()===1 && await page.locator('script[defer][src="/p0-ntfy-client.js"]').count()===1 &&
        await topic.isVisible() && await field.isVisible() && await submit.isVisible() &&
        await field.inputValue()==='' && await topic.inputValue()==='' && await result.textContent()==='','reader-dom');
    return {topic,field,submit,result};
}
async function poll(page,controls,g,role,token,original,sessionPin,checkInitiator){
    const {topic,field,submit,result}=controls;
    need(page.url()===HOME && await result.textContent()==='' && await field.inputValue()==='','stale-reader');
    await topic.fill(TOPIC);
    // Lock navigation BEFORE the password field receives the only personal
    // secret in this context. Do not supply Authorization to fetch or route().
    g.armPoll(sha(token));await field.fill(token);
    const [r]=await Promise.all([page.waitForResponse(res=>{
        const q=res.request();return res.url()===POLL && q.method()==='GET' && q.resourceType()==='fetch' &&
            !q.isNavigationRequest() && q.frame()===page.mainFrame() && !q.redirectedFrom();
    }),submit.click()]);
    g.spent();checkInitiator();
    const edge=(await page.context().cookies(APP)).filter(c=>c.name==='_p0v3_edge');
    const cookies=(await r.request().headerValue('cookie')??'').split(';').map(s=>s.trim()).filter(s=>s.startsWith('_p0v3_edge='));
    need(edge.length===1 && cookies.length===1 && edge[0].value && sha(edge[0].value)===sessionPin && cookies[0]==='_p0v3_edge='+edge[0].value &&
        page.url()===HOME && await field.inputValue()==='' && await r.request().headerValue('authorization')==='Bearer '+token,'poll-binding');
    await security(r);
    const text=new TextDecoder('utf-8',{fatal:true}).decode(await bytes(r,role==='subscriber'?1<<20:512));
    if(role==='subscriber'){
        need(r.status()===200 && await r.headerValue('x-messages-truncated')===null,'subscriber-incomplete');
        pollReadback(text,original,now());
    }else refusal(role,r.status(),text);
    // The stock product script sets pre.textContent asynchronously after reading
    // the bounded stream. Wait for a transition from the checked empty state;
    // never compare against text injected into the document by the runner.
    await page.waitForFunction(()=>document.getElementById('result')?.textContent.length>0);
    const expected=role==='subscriber'?text:DENIED;
    need(await result.isVisible() && await result.textContent()===expected &&
        (await result.innerText()).trimEnd()===expected.trimEnd(),'reader-result');
    const html=await page.content(),body=await page.locator('body').textContent();
    const saved=await page.context().storageState({indexedDB:true});
    need(await field.inputValue()==='' && !html.includes(token) && !body.includes(token) &&
        page.url()===HOME && await page.evaluate(()=>sessionStorage.length===0 && localStorage.length===0) &&
        !saved.origins.some(o=>o.origin===APP) && !JSON.stringify(saved).includes(token),'personal-custody');
    if(role==='nonsubscriber')need([html,body].every(s=>![original.id,original.message,original.message.slice(-33,-1)].some(x=>s.includes(x))),'denial-disclosure');
}
async function anonymous(page){
    const r=await page.goto(POLL,{waitUntil:'domcontentloaded'});
    need(r?.url()===POLL && page.url()===POLL && r.request().isNavigationRequest() && r.request().frame()===page.mainFrame() &&
        r.request().method()==='GET' && !await r.request().headerValue('cookie') &&
        !await r.request().headerValue('authorization'),'anonymous-custody');
    await security(r);refusal('anonymous',r.status(),(await bytes(r,512)).toString('utf8'));
}
async function runNtfy(browser,{phase,binding:b,caPem,install,held,installOracleSha256,custody}){
    let stage='inputs';
    try{
        bound(b);need(typeof caPem==='string' && sha(caPem)===b.nativeCaSha256,'native-trust');
        if(phase==='install'){need(held==null && installOracleSha256==null && !!install,'install-inputs');grant(install.grant);}
        else{need(['reboot','restore'].includes(phase) && install==null,'read-only-phase');source(b,held,installOracleSha256,now());}
        const seen=new Set();
        for(const role of ['subscriber','nonsubscriber','anonymous']){
            const g=guard(role);stage=role+'-context';
            await readerContext(browser,g,async(page,clean,watchPoll)=>{
                const ctx=page.context(), state=await ctx.storageState({indexedDB:true});
                need(!seen.has(ctx) && page.url()==='about:blank' && ctx.pages().length===1 && !state.cookies.length && !state.origins.length,'actor-not-fresh');seen.add(ctx);
                if(role==='anonymous'){stage='anonymous-history-denial';await anonymous(page);g.denied();return;}
                stage=role+'-s256-group';const sessionPin=await groupLogin(page,role,custody,g);
                stage=role+'-reader';const controls=await openReader(page);clean();
                stage=role+'-native-self';const token=await custody.token(role);await verifyPerson(b,caPem,role,token);
                stage=role+'-poll';const checkInitiator=await watchPoll();
                if(role==='subscriber' && phase==='install'){
                    clean();stage='original-publish';held=await publishOnce(phase,install.records,b,install.grant,clean);
                }
                stage=role+'-poll';await poll(page,controls,g,role,token,held.original,sessionPin,checkInitiator);clean();
                if(role==='nonsubscriber'){
                    // Same token still authenticates the ordinary user on the
                    // original native route; the same edge session is still admitted.
                    stage='nonsubscriber-recheck';await verifyPerson(b,caPem,role,token);g.recheck();need(await groupProof(page,role,custody)===sessionPin,'changed-group-session');
                }
            });
        }
        stage='original-oracle';const pin=sha(JSON.stringify(held));source(b,held,phase==='install'?pin:installOracleSha256,now());
        need(seen.size===3,'actor-count');return phase==='install'?{installOracle:held,observedOracleSha256:pin}:{observedOracleSha256:pin};
    }catch{throw Error('ntfy-'+stage);}
}
module.exports={runNtfy,openReader,poll,anonymous,CSP};
