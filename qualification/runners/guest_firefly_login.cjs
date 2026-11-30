'use strict';
// Internal to a v2 fresh two-origin context, not a login CLI. custody is the
// private, role-scoped host channel; the per-hop gate must arm each exact form.
const {need, parsed, one, nativeSubmit} = require('./guest_multi_origin.cjs');
const {authorization} = require('./guest_searxng.cjs');
const CORE = 'https://firefly.p0.home.arpa', AUTH = 'https://auth.p0.home.arpa';
const issuer = AUTH+'/realms/p0v3', client = 'firefly-sso', callback = CORE+'/oauth2/callback';
const email = a => a.login+'@p0.home.arpa';
const secret = x => typeof x==='string' && /^[a-f0-9]{64}$/.test(x);
function action(raw, kind, exec) {
    const u=parsed(raw), q=u.searchParams;
    return u.origin+u.pathname===issuer+'/login-actions/'+kind && one(q,'client_id',client) &&
        (!exec || one(q,'execution',exec));
}
function codeReturn(raw,state) {
    const u=parsed(raw), q=u.searchParams;
    return u.origin+u.pathname===callback && one(q,'state',state) && q.getAll('code').length===1 &&
        /^[\w.~-]{1,4096}$/.test(q.get('code')) && (!q.has('iss') || one(q,'iss',issuer)) &&
        [...q.keys()].every(k=>['code','state','iss','session_state'].includes(k));
}
function proxyPerson(info,a) {
    // oauth2-proxy's own session read, not a Firefly API call. Do not accept an
    // email/display-name alias for sub or any site-wide group membership.
    need(info?.user===a.subject && info.email===email(a) && Array.isArray(info.groups) &&
        info.groups.length===1 && info.groups[0]==='finance-web');
}
async function session(page,a) {
    const url=CORE+'/oauth2/userinfo', r=await page.goto(url);
    need(r?.status()===200 && r.url()===url && page.url()===url && !r.request().redirectedFrom() &&
        (await r.headerValue('content-type'))?.split(';')[0]==='application/json');
    proxyPerson(await r.json(),a);
}
async function login(page, role, a, phase, custody, spend) {
    const first=phase==='install';
    need(['holder','outsider'].includes(role) && (first || ['reboot','restore'].includes(phase)) &&
        page.url()==='about:blank' && (await page.context().cookies()).length===0);
    await page.goto(CORE+'/');
    await page.locator('#kc-form-login').waitFor();
    const u=parsed(page.url());
    need(authorization(u,client,callback,CORE+'/') && u.searchParams.getAll('scope').length===1 &&
        u.searchParams.get('scope').split(' ').sort().join(' ')==='email groups openid profile');
    const state=u.searchParams.get('state');
    const submit=(sel,kind,exec,fields)=>{
        const doc=parsed(page.url()); need(doc.origin===AUTH && doc.pathname.startsWith('/realms/p0v3/') && one(doc.searchParams,'client_id',client));
        return nativeSubmit(page,sel,doc.href,url=>action(url,kind,exec),fields,url=>custody.armForm(role,url));
    };
    if(first) spend(role,'temporary-login');
    const pw=await custody.password(role,phase); need(secret(pw));
    await submit('#kc-form-login','authenticate',null,{username:a.login,password:pw});
    let finish;
    if(first) {
        const seen=new Set();
        for(let i=0;i<2;i++) {
            const form=page.locator('#kc-passwd-update-form:visible, #kc-totp-settings-form:visible');
            await form.waitFor(); const id=await form.getAttribute('id'); need(!seen.has(id)); seen.add(id);
            if(id==='kc-passwd-update-form') {
                need(action(page.url(),'required-action','UPDATE_PASSWORD'));
                spend(role,'change-password'); const next=await custody.replacement(role); need(secret(next) && pw!==next);
                await submit('#'+id,'required-action','UPDATE_PASSWORD',{'password-new':next,'password-confirm':next});
            } else {
                need(id==='kc-totp-settings-form' && action(page.url(),'required-action','CONFIGURE_TOTP'));
                const link=page.locator('a#mode-manual'), url=new URL(await link.getAttribute('href'),page.url());
                need(action(url.href,'required-action','CONFIGURE_TOTP') && one(url.searchParams,'mode','manual'));
                await link.click(); need(page.url()===url.href);
                const seed=(await page.locator('#kc-totp-secret-key').innerText()).replace(/\s+/g,'').toUpperCase();
                need(/^[A-Z2-7]{16,128}$/.test(seed)); spend(role,'enroll-totp');
                const otp=await custody.enrollTotp(role,seed); need(/^\d{6}$/.test(otp));
                await submit('#'+id,'required-action','CONFIGURE_TOTP',{totp:otp});
            }
        }
        await page.waitForURL(u=>action(u.href,'required-action','VERIFY_EMAIL'));
        await page.getByRole('heading',{name:'Email verification',exact:true}).waitFor();
        await page.locator('p.instruction').filter({hasText:'has been sent to your address '+email(a)}).waitFor();
        spend(role,'redeem-mail');
        // The private verifier must check the unique original message, recipient,
        // issuer, client and subject before releasing/arming the one link.
        const link=await custody.verificationLink(role); need(action(link,'action-token') && parsed(link).searchParams.getAll('key').length===1);
        finish=()=>page.goto(link,{waitUntil:'domcontentloaded'});
    } else {
        await page.locator('#kc-otp-login-form input[name=otp]').waitFor();
        need(action(page.url(),'authenticate'));
        const otp=await custody.originalTotp(role); need(/^\d{6}$/.test(otp));
        finish=()=>submit('#kc-otp-login-form','authenticate',null,{otp});
    }
    const [r]=await Promise.all([page.waitForResponse(r=>r.request().isNavigationRequest() &&
        r.request().frame()===page.mainFrame() && r.request().method()==='GET' && codeReturn(r.url(),state)),finish()]);
    need(r.status()===302); await page.waitForURL(u=>u.origin===CORE && !u.pathname.startsWith('/oauth2/'));
    await session(page,a);
}
module.exports={CORE,issuer,login,session,proxyPerson,codeReturn};
