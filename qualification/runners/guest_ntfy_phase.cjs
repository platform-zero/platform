'use strict';
// Internal host phase body. No CLI, arbitrary destination, old-site operation,
// receipt writer or appliance launcher. The trusted lifecycle constructs a new
// TLS-admitted context per call to withPage(role, perHopPolicy, action).
const {APP,TOPIC,sha,need,keys,bound,source,pollReadback,refusal} = require('./guest_ntfy_oracle.cjs');
const {AUTH,EDGE,HOME,POLL,isPoll,guard,groupLogin} = require('./guest_ntfy_edge.cjs');
const {fresh} = require('./guest_multi_origin.cjs');
const {publishOnce,grant} = require('./guest_ntfy_publish.cjs');
const clock=()=>Math.floor(Date.now()/1000);
const NATIVE=Object.freeze({subscriber:'ntfy-subscriber',nonsubscriber:'ntfy-visitor'});
const UUID=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

function config({phase,binding,install,held,installOracleSha256,custody,withPage}) {
    bound(binding);
    need(typeof withPage==='function' && typeof custody?.password==='function' && typeof custody.otp==='function' && typeof custody.nativePassword==='function' &&
        keys(custody.subject,['subscriber','nonsubscriber']) && Object.values(custody.subject).every(v=>typeof v==='string' && UUID.test(v)) &&
        custody.subject.subscriber!==custody.subject.nonsubscriber,'actor-custody');
    if (phase==='install') {
        need(keys(install,['records','grant']) && typeof install.records==='string' && held==null && installOracleSha256==null,'install-inputs');
        grant(install.grant); return null;
    }
    need(['reboot','restore'].includes(phase) && install==null,'read-only-phase');
    return source(binding,held,installOracleSha256,clock());
}
async function bytes(r,max) {
    need(r && !r.request().redirectedFrom() && !(await r.headerValue('location')),'unexpected-redirect');
    // Use the completed stock request. No second fetch of the original data.
    // A size claim alone is not evidence; check the actual bytes as well.
    const err=await r.finished(); need(!err,'response-incomplete');
    const size=(await r.request().sizes()).responseBodySize;
    need(Number.isSafeInteger(size) && size>=0 && size<=max,'response-limit');
    const b=await r.body(); need(b.length<=max,'response-limit'); return b;
}
async function stock(page,b) {
    const [js,doc]=await Promise.all([page.waitForResponse(r=>r.url()===APP+b.stockScript &&
        r.request().resourceType()==='script' && r.request().method()==='GET' && r.request().frame()===page.mainFrame()),
        page.goto(HOME,{waitUntil:'domcontentloaded'})]);
    need(doc?.status()===200 && page.url()===HOME && !doc.request().redirectedFrom() && js.status()===200 &&
        sha(await bytes(doc,256<<10))===b.stockShellSha256 && sha(await bytes(js,12<<20))===b.stockSha256,'not-stock-ui');
    const tags=await page.locator('script[src]').evaluateAll(nodes=>nodes.map(n=>n.src));
    need(tags.filter(url=>url===APP+b.stockScript).length===1,'not-stock-ui');
    await page.getByRole('button',{name:'Subscribe to topic',exact:true}).waitFor({state:'visible'});
}
async function account(page,role) {
    // A successful native self-read from the SAME app context, independent of
    // the edge group. Inspect only the native self identity, not a session file.
    // No app API token is given to JS, attached by route(), or put in storage.
    need(page.url()===HOME || page.url()===APP+'/'+TOPIC,'native-account-origin');
    const actual=await page.evaluate(async origin=>{
        if (location.origin!==origin) return null;
        const res=await fetch('/v1/account',{method:'GET',redirect:'error',credentials:'same-origin',
            cache:'no-store',signal:AbortSignal.timeout(10000)});
        if (res.status!==200 || res.url!==origin+'/v1/account' || !res.headers.get('Content-Type')?.startsWith('application/json')) return null;
        const reader=res.body.getReader(), decoder=new TextDecoder(); let n=0, text='';
        for (;;) {
            const chunk=await reader.read(); if (chunk.done) break;
            n+=chunk.value.byteLength; if(n>32768){await reader.cancel();return null;}
            text+=decoder.decode(chunk.value,{stream:true});
        }
        const self=JSON.parse(text+decoder.decode());
        return self.role==='user' && ['ntfy-subscriber','ntfy-visitor'].includes(self.username) ? self.username : null;
    },APP);
    need(actual===NATIVE[role], 'wrong-native-actor');
}
async function form(page) {
    await page.getByRole('button',{name:'Subscribe to topic',exact:true}).click();
    const dialog=page.getByRole('dialog'); await dialog.waitFor({state:'visible'});
    // Default same server only; no "different server", credential field,
    // test-written subscription DB, OS notification, push or subscribe API.
    const topic=dialog.getByRole('textbox',{name:/^Topic name$/i});
    need(await topic.inputValue()==='', 'topic-form'); await topic.fill(TOPIC);
    return dialog.getByRole('button',{name:'Subscribe',exact:true});
}
function observed(page,r) {
    const q=r.request(); return q.method()==='GET' && !q.isNavigationRequest() && q.frame()===page.mainFrame() && !q.redirectedFrom();
}
async function receive(page,original) {
    const go=await form(page);
    const [poll]=await Promise.all([page.waitForResponse(r=>observed(page,r) && isPoll(new URL(r.url()))),go.click()]);
    need(poll.status()===200,'subscriber-not-admitted');
    pollReadback((await bytes(poll,1<<20)).toString('utf8'),original,clock());
    await page.waitForURL(APP+'/'+TOPIC);
    const body=page.getByRole('main').getByText(original.message,{exact:true});
    await body.waitFor({state:'visible'});
    need(await body.count()===1 && (await body.innerText())===original.message,'marked-message-not-rendered');
}
async function nonsubscriber(page,original) {
    const go=await form(page);
    const [check]=await Promise.all([page.waitForResponse(r=>r.url()===APP+'/'+TOPIC+'/auth' && observed(page,r)),go.click()]);
    refusal('nonsubscriber',check.status(),(await bytes(check,512)).toString('utf8'));
    // Refused at the actual subscription prompt. A hidden element or timeout
    // by itself cannot establish this denial. Then address the known history.
    await page.getByRole('dialog').waitFor({state:'visible'});
    const html=await page.content(), text=await page.locator('body').textContent();
    const nonce=original.message.slice(-33,-1);
    need(typeof text==='string' && [html,text].every(s=>![original.message,nonce,original.id].some(x=>s.includes(x))),'denial-disclosure');
    await account(page,'nonsubscriber'); // still signed in, not logged out by rejection
}
async function deniedPoll(page,role) {
    const r=await page.goto(POLL,{waitUntil:'domcontentloaded'});
    need(r?.url()===POLL && page.url()===POLL,'denial-redirect');
    refusal(role,r.status(),(await bytes(r,512)).toString('utf8'));
}

async function ntfyPhase(options) {
    // Sanitize any Playwright/HTTP/FS exception at the only public boundary.
    // Never let callers log a request, locator, message, subject or file path.
    let stage='inputs';
    try {
        let held=config(options);
        const {phase,binding,install,custody,withPage}=options;
        const seen=new Set();
        for (const role of ['subscriber','nonsubscriber','anonymous']) {
            stage=role+'-context'; const g=guard(role); let completed=false;
            await withPage(role,g.policy,async page=>{
                const ctx=page.context(); const state=await ctx.storageState({indexedDB:true});
                ctx.on('request',r=>g.observe(r.url(),r.method()));
                await page.routeWebSocket('**/*',ws=>{g.blockedSocket(ws.url());return ws.close();});
                need(!seen.has(ctx) && page.url()==='about:blank' && ctx.pages().length===1 &&
                    state.cookies.length===0 && state.origins.length===0,'actor-not-fresh'); seen.add(ctx);
                if (role!=='anonymous') {
                    stage=role+'-s256-group'; await groupLogin(page,role,custody,g);
                    stage=role+'-stock'; await stock(page,binding);
                    stage=role+'-native-account'; await account(page,role);
                }
                if (role==='subscriber') {
                    if (phase==='install') {
                        g.clean(); // refuse known unsafe UI traffic before the irreversible send
                        stage='original-publish'; held=await publishOnce(phase,install.records,binding,install.grant);
                    }
                    stage='subscriber-message'; await receive(page,held.original);
                } else {
                    if (role==='nonsubscriber') {
                        stage='nonsubscriber-ui-denial'; await nonsubscriber(page,held.original);
                    }
                    stage=role+'-history-denial'; await deniedPoll(page,role);
                }
                completed=true;
            });
            g.clean(); need(completed, 'missing-actor');
        }
        stage='original-oracle'; const pin=sha(JSON.stringify(held)); source(binding,held,pin,clock());
        need(seen.size===3 && (phase==='install' || pin===options.installOracleSha256),'original-oracle');
        // Return private INSTALL state only to the fsyncing phase controller;
        // later phases can compare a pin, never create/rewrite source state.
        return phase==='install' ? {installOracle:held,observedOracleSha256:pin} : {observedOracleSha256:pin};
    } catch { throw Error('ntfy-'+stage); }
}
// Integration entry point. The parent has already admitted the immutable release,
// empty-NSS rejection, CA/leaf pins, Playwright binary and no-NIC relay. Native
// Basic is handled by Chromium's origin-scoped HTTP challenge responder, NOT by
// the SPA (in particular never the v2.35 SPA's stored user/WS URL credential).
// Do not broaden fresh()'s Authorization guard if this mode fails natively.
async function runNtfy(browser,options) {
    async function withPage(role,policy,action) {
        const scoped = {newContext:async settings=>{
            if (role==='anonymous') return browser.newContext(settings);
            const password=await options.custody.nativePassword(role);
            need(Object.hasOwn(NATIVE,role) && typeof password==='string' && /^[a-f0-9]{64}$/.test(password),'native-custody');
            return browser.newContext({...settings,httpCredentials:{origin:APP,username:NATIVE[role],password,send:'unauthorized'}});
        }};
        return fresh(scoped,[AUTH,EDGE,APP],AUTH,policy,action);
    }
    return ntfyPhase({...options,withPage});
}
module.exports={runNtfy,config,receive,nonsubscriber,deniedPoll,account,stock};
