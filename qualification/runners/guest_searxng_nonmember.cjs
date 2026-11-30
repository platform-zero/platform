'use strict';
// Host Playwright subjourney for an opted-in fresh search site. No caller URLs,
// cookies, group grants, account console roles, API login or product writes.
const {fresh, nativeSubmit, need, parsed, one} = require('./guest_multi_origin.cjs');
const {authorization, authn, validCallback, gate} = require('./guest_searxng.cjs');
const AUTH = 'https://auth.p0.home.arpa', EDGE = 'https://keycloak-auth.p0.home.arpa';
const APP = 'https://websearch.p0.home.arpa', QUERY = APP + '/search?q=otter';
const SESSION = EDGE + '/oauth2/auth', CALLBACK = EDGE + '/oauth2/callback';
const START = EDGE + '/oauth2/start?rd=' + encodeURIComponent(SESSION);
const ACTION = AUTH + '/realms/p0v3/login-actions/', LOGIN = 'searchvisitor', EMAIL = LOGIN + '@p0.home.arpa';
const hex = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const uuid = v => typeof v === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const keys = (o,k) => o && Object.keys(o).length === k.length && k.every(n=>Object.hasOwn(o,n));
function packet(p) {
    need(keys(p,['phase','pin','owner','subject','login','email']) && hex(p.pin) &&
        ['install','reboot','restore'].includes(p.phase) && uuid(p.owner) && uuid(p.subject) && p.subject !== p.owner &&
        p.login === LOGIN && p.email === EMAIL);
}
const safe = s => typeof s === 'string' && /^[A-Za-z0-9._~+/=-]{1,4096}$/.test(s);
function action(u, tab, exec) {
    const q = u.searchParams;
    return u.origin + u.pathname === ACTION+'required-action' && one(q,'execution',exec) &&
        one(q,'client_id','p0v3-edge') && one(q,'tab_id',tab) && [...q].every(([k,v]) =>
            ['execution','tab_id','client_id','client_data','session_code','mode'].includes(k) && one(q,k,v) && safe(v));
}
// Direct gateway return first. No document at the search origin is admitted
// until the original subject/claims have been observed on /oauth2/auth.
function guard(first) {
    let hop='start', state, tab, armed, manual, link, manualUsed=false, failedWrite=false;
    const spent=new Set(), viewed=new Set();
    const ready=()=>first ? spent.has('redeem-mail') : spent.has('otp');
    function policy(u,m,type,main) {
        const doc=main && type==='Document';
        if (u.origin===AUTH && m==='GET' && type!=='Document' && u.pathname.startsWith('/resources/')) return true;
        if (!doc) return false;
        if (m==='GET' && hop==='start' && u.href===START) { hop='authorize'; return true; }
        if (m==='GET' && hop==='authorize' && authorization(u,'p0v3-edge',CALLBACK,SESSION)) {
            state=u.searchParams.get('state'); hop='login'; return true;
        }
        if (hop==='login') {
            if (m==='POST' && armed?.url===u.href) { spent.add(armed.step); armed=null; return true; }
            if (m==='GET' && u.href===manual) { manual=null; manualUsed=true; return true; }
            if (m==='GET' && u.href===link) { link=null; spent.add('redeem-mail'); return true; }
            if (spent.has('password') && m==='GET' && !ready()) {
                if (!first && u.origin+u.pathname===ACTION+'authenticate' && one(u.searchParams,'tab_id',tab) &&
                    one(u.searchParams,'client_id','p0v3-edge') && safe(u.searchParams.get('execution')) &&
                    [...u.searchParams].every(([k,v])=>['execution','tab_id','client_id','client_data','session_code'].includes(k) &&
                        one(u.searchParams,k,v) && safe(v))) return true;
                const exec=u.searchParams.get('execution');
                if (first && ['CONFIGURE_TOTP','UPDATE_PASSWORD','VERIFY_EMAIL'].includes(exec) && action(u,tab,exec) &&
                    !u.searchParams.has('mode') && !viewed.has(exec) && !spent.has(exec) &&
                    (exec!=='VERIFY_EMAIL' || spent.size===3)) { viewed.add(exec); return true; }
            }
            if (m==='GET' && ready() && validCallback(u,state)) { hop='callback'; return true; }
        }
        if (m==='GET' && hop==='callback' && u.href===SESSION) { hop='observe'; return true; }
        if (m==='GET' && hop==='bound' && u.href===QUERY) { hop='denied-page'; return true; }
        return false;
    }
    return {
        policy(u,m,...args) { const ok=policy(u,m,...args); if (!ok && m!=='GET') failedWrite=true; return ok; },
        arm(step,url) {
            need(hop==='login' && !armed && !spent.has(step)); const u=parsed(url);
            if (step==='password') { need(spent.size===0 && authn(url)); tab=u.searchParams.get('tab_id'); }
            else if (step==='otp') need(!first && spent.has('password') && authn(url) && one(u.searchParams,'tab_id',tab));
            else need(first && spent.has('password') && ['UPDATE_PASSWORD','CONFIGURE_TOTP'].includes(step) &&
                action(u,tab,step) && !u.searchParams.has('mode') && safe(u.searchParams.get('session_code')));
            armed={step,url};
        },
        action(url,exec) { return action(parsed(url),tab,exec); },
        manual(url) { const u=parsed(url); need(first && hop==='login' && spent.has('password') && !manual && !manualUsed &&
            !spent.has('CONFIGURE_TOTP') && action(u,tab,'CONFIGURE_TOTP') && one(u.searchParams,'mode','manual')); manual=url; },
        redeem(url) { const u=parsed(url), q=u.searchParams;
            need(first && hop==='login' && spent.size===3 && !link && url.length<8192 && u.origin+u.pathname===ACTION+'action-token' &&
                one(q,'client_id','p0v3-edge') && (!q.has('tab_id') || one(q,'tab_id',tab)) &&
                /^[\w-]+\.[\w-]+\.[\w-]+$/.test(q.get('key') ?? '') && [...q.keys()].every(k=>
                    ['key','client_id','tab_id','client_data','execution'].includes(k) && q.getAll(k).length===1)); link=url; },
        callback(url) { return validCallback(parsed(url),state); },
        checked(p,status,h) { need(hop==='observe' && !failedWrite); hop='refused'; claims(p,status,h); hop='bound'; },
        done() { need(hop==='denied-page' && !failedWrite && ready()); },
    };
}
function claims(p,status,h) {
    packet(p); need(status===202 && keys(h,['user','preferred-username','email','groups']));
    for (const [k,v] of [['user',p.subject],['preferred-username',LOGIN],['email',EMAIL]])
        need(Array.isArray(h[k]) && h[k].length===1 && h[k][0]===v);
    // No groups at all. oauth2-proxy may omit the empty list or send one empty field.
    need(Array.isArray(h.groups) && (h.groups.length===0 || (h.groups.length===1 && h.groups[0]==='')));
}
async function observedDenial(r,page) {
    need(r?.url()===QUERY && page.url()===QUERY && r.status()===403 && !r.fromServiceWorker());
    const req=r.request();
    need(req.frame()===page.mainFrame() && req.isNavigationRequest() && req.method()==='GET' && !req.redirectedFrom());
    // The r10 fallback is Caddy static_response 403 with NO body. Never
    // interpret a CSV format error, nonempty error document or hidden link as that denial.
    const h=await r.allHeaders();
    need(!['content-disposition','content-encoding','location','transfer-encoding','content-range'].some(k=>k in h) &&
        (!('content-length' in h) || h['content-length']==='0') && await r.finished()===null &&
        (await req.sizes()).responseBodySize===0 && (await r.body()).length===0 &&
        await page.locator('article, a[href^="https://example.invalid/fixture/"]').count()===0 &&
        await page.getByText(/Otter (habitat|astronomy)|example\.invalid\/fixture\//i).count()===0);
}
async function signIn(page,p,g,grant) {
    const first=p.phase==='install';
    const r=await page.goto(START,{waitUntil:'domcontentloaded'}), initial=r?.request().redirectedFrom();
    need(r?.status()===200 && authorization(parsed(page.url()),'p0v3-edge',CALLBACK,SESSION) && initial?.url()===START &&
        r.frame()===page.mainFrame() && !r.fromServiceWorker() && initial.method()==='GET' && !initial.redirectedFrom());
    const redirect=await initial.response();
    need([302,303,307].includes(redirect?.status()) && await redirect.headerValue('location')===page.url());
    const form=page.locator('#kc-form-login'); await form.waitFor({state:'visible'});
    need(await form.locator('[name=username]').inputValue()==='' && await form.locator('[name=password]').inputValue()==='');
    const pass=await grant(first?'temporary-password':'enrolled-password'); need(hex(pass));
    await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:LOGIN,password:pass},u=>g.arm('password',u));
    if (first) {
        const seen=new Set();
        for (let i=0;i<2;i++) {
            const next=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible'); await next.waitFor();
            const id=await next.getAttribute('id'); need(!seen.has(id)); seen.add(id);
            const change=id==='kc-passwd-update-form', step=change?'UPDATE_PASSWORD':'CONFIGURE_TOTP';
            need((change || id==='kc-totp-settings-form') && g.action(await next.evaluate(f=>f.action),step));
            let fields;
            if (change) {
                const replacement=await grant('change-password'); need(hex(replacement) && pass!==replacement);
                fields={'password-new':replacement,'password-confirm':replacement};
            } else {
                const manual=page.locator('a#mode-manual'), url=new URL(await manual.getAttribute('href'),page.url()).href;
                g.manual(url); await manual.click(); need(page.url()===url &&
                    g.action(await page.locator('#kc-totp-settings-form:visible').evaluate(f=>f.action),step));
                const seed=(await page.locator('#kc-totp-secret-key:visible').innerText()).replace(/\s+/g,'').toUpperCase();
                need(/^[A-Z2-7]{16,128}$/.test(seed)); const otp=await grant('enroll-totp',{seed}); need(/^\d{6}$/.test(otp)); fields={totp:otp};
            }
            await nativeSubmit(page,'#'+id,page.url(),u=>g.action(u,step),fields,u=>g.arm(step,u));
        }
        await page.waitForURL(u=>g.action(u.href,'VERIFY_EMAIL'));
        await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
        need((await page.locator('p.instruction').allInnerTexts()).some(text=>/has been sent to your address searchvisitor@p0\.home\.arpa(?:[.,;]?(?:\s|$))/.test(text)));
        const url=await grant('redeem-mail'); g.redeem(url);
        return {url, method:'GET', finish:()=>page.goto(url,{waitUntil:'commit'})};
    }
    const sel='#kc-otp-login-form', otpForm=page.locator(sel);
    await otpForm.locator('input[name=otp]').waitFor({state:'visible'});
    const doc=page.url(), action=await otpForm.evaluate(f=>f.action); need(parsed(doc).origin===AUTH && authn(action));
    const otp=await grant('original-otp'); need(typeof otp==='string' && /^\d{6}$/.test(otp));
    return {url:action, method:'POST', finish:()=>nativeSubmit(page,sel,doc,u=>u===action && authn(u),{otp},u=>g.arm('otp',u))};
}
async function witness(browser,receive,emit,loginPage) {
    const p=await receive(); packet(p); need(browser.contexts().length===0);
    const g=guard(p.phase==='install');
    const grant=async (name,extra={})=>{ emit({grant:name,...extra}); const msg=await receive(); need(keys(msg,['value'])); return msg.value; };
    await fresh(browser,[AUTH,EDGE,APP],AUTH,g.policy,async page=>{
        const last=await signIn(page,p,g,grant);
        const [r]=await Promise.all([page.waitForResponse(r=>r.url()===SESSION && r.request().isNavigationRequest() &&
            r.frame()===page.mainFrame() && r.request().method()==='GET'),last.finish()]);
        const cb=r.request().redirectedFrom(), reply=await cb?.response();
        need(cb && g.callback(cb.url()) && cb.method()==='GET' && !r.fromServiceWorker() &&
            [302,303,307].includes(reply?.status()) && await reply.headerValue('location')===SESSION);
        const before=cb.redirectedFrom(), ack=await before?.response();
        need(before?.url()===last.url && before.method()===last.method && before.frame()===page.mainFrame() &&
            [302,303,307].includes(ack?.status()) && await ack.headerValue('location')===cb.url());
        await page.waitForURL(SESSION,{waitUntil:'commit'});
        const h={}; for (const k of ['user','preferred-username','email','groups']) h[k]=await r.headerValues('x-auth-request-'+k);
        g.checked(p,r.status(),h);
        await observedDenial(await page.goto(QUERY,{waitUntil:'domcontentloaded'}),page); g.done();
    });
    need(browser.contexts().length===0);
    await fresh(browser,[AUTH,EDGE,APP],AUTH,gate(QUERY,'anonymous').policy,async page=>{
        await loginPage(page,QUERY);
        need(await page.locator('#kc-form-login input[name=password]').inputValue()==='' &&
            await page.locator('article, a[href^="https://example.invalid/fixture/"]').count()===0 &&
            await page.getByText(/Otter (habitat|astronomy)|example\.invalid\/fixture\//i).count()===0);
    });
    need(browser.contexts().length===0);
    return {pin:p.pin,phase:p.phase,gateway:'original-ungrouped-subject',search:'direct-empty-403',anonymous:'fresh-issuer-login'};
}
module.exports={witness,guard,packet,claims,observedDenial};
