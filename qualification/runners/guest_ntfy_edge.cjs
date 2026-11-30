'use strict';
// Per-hop allowlist for the existing CDP boundary; no application writes, WS,
// query credentials, arbitrary topic or issuer API. The two native accounts
// MUST NOT be typed into ntfy's JS or passed to the OIDC issuer.
const {APP,TOPIC,need} = require('./guest_ntfy_oracle.cjs');
const {one,parsed,nativeSubmit} = require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback} = require('./guest_searxng.cjs');
const AUTH = 'https://auth.p0.home.arpa', EDGE = 'https://keycloak-auth.p0.home.arpa';
const HOME = APP+'/', CALLBACK = EDGE+'/oauth2/callback', GROUP = EDGE+'/oauth2/auth';
const POLL = APP+'/'+TOPIC+'/json?poll=1&since=all';
const ROSTER = Object.freeze({subscriber:'labowner',nonsubscriber:'ntfyvisitor'});
const isPoll = u => u.origin === APP && u.pathname === '/'+TOPIC+'/json' &&
    one(u.searchParams,'poll','1') && (!u.searchParams.has('since') || one(u.searchParams,'since','all')) &&
    [...u.searchParams.keys()].every(k => ['poll','since'].includes(k));
function guard(role) {
    need(Object.hasOwn(ROSTER,role) || role === 'anonymous','unknown-actor');
    let phase='entry', state, armed, posts=0, unsafe=false;
    return {
        // Do not let a nominal read pass because the browser boundary happened
        // to mask a foreign call, app write or credential-bearing URL.
        observe(raw,method) {
            try {
                const u=new URL(raw);
                if (['data:','blob:'].includes(u.protocol)) return;
                if (![AUTH,EDGE,APP].includes(u.origin) || u.username || u.password ||
                    u.origin===APP && (method!=='GET' || u.search && !isPoll(u))) unsafe=true;
            } catch { unsafe=true; }
        },
        blockedSocket(raw) {
            try {
                const u=new URL(raw), q=u.searchParams;
                if (role==='anonymous' || u.origin!=='wss://ntfy.p0.home.arpa' || u.username || u.password || u.hash ||
                    u.pathname!=='/'+TOPIC+'/ws' || [...q.keys()].some(k=>k!=='since') ||
                    q.has('since') && !(q.getAll('since').length===1 && /^(all|[0-9]{1,12}|[a-zA-Z0-9]{12})$/.test(q.get('since')))) unsafe=true;
            } catch { unsafe=true; }
        },
        clean() { need(!unsafe,'unsafe-app-transport'); },
        arm(url) { need(phase === 'login' && !armed && authn(url) && posts < 2,'issuer-form'); armed=url; },
        callback(raw) { return state != null && validCallback(parsed(raw),state); },
        admitted() { need(phase === 'returned' && posts === 2,'missing-return'); phase='group'; },
        stock() { need(phase === 'group-check','missing-group'); phase='stock'; },
        policy(u, method, type, main) {
            const doc=type==='Document';
            if (u.username || u.password || u.port || u.hash) return false;
            if (role === 'anonymous') {
                if (phase!=='entry' || method!=='GET' || !doc || !main || u.href!==POLL) return false;
                phase='denied'; return true;
            }
            if (u.origin===APP) {
                if (method!=='GET') return false;
                if (main && doc && phase==='entry' && u.href===HOME) { phase='start'; return true; }
                if (main && doc && phase==='callback' && u.href===HOME) { phase='returned'; return true; }
                if (!['returned','stock'].includes(phase)) return false;
                if (main && doc) return phase==='stock' && [HOME,APP+'/'+TOPIC,POLL].includes(u.href);
                if (!main || doc) return false;
                const p=u.pathname;
                if (isPoll(u)) return phase==='stock';
                if (u.search || /%|\/\./.test(p)) return false;
                return ['/config.js','/favicon.ico','/manifest.webmanifest','/manifest.json','/v1/health','/v1/account',
                    '/'+TOPIC+'/auth'].includes(p) || /^\/(?:static|assets)\/[A-Za-z0-9/_.-]+$/.test(p);
            }
            if (u.origin===EDGE) {
                if (!doc || !main || method!=='GET') return false;
                if (phase==='start' && u.pathname==='/oauth2/start' && one(u.searchParams,'rd',HOME) &&
                    [...u.searchParams.keys()].every(k=>k==='rd')) return true;
                if (phase==='login' && posts===2 && validCallback(u,state)) { phase='callback'; return true; }
                if (phase==='group' && u.href===GROUP) { phase='group-check'; return true; }
                return false;
            }
            if (u.origin!==AUTH) return false;
            if (!doc && method==='GET') return u.pathname.startsWith('/resources/') || u.pathname==='/favicon.ico';
            if (!main || !doc) return false;
            if (method==='GET' && phase==='start' && authorization(u,'p0v3-edge',CALLBACK,HOME)) {
                phase='login'; state=u.searchParams.get('state'); return true;
            }
            if (method==='GET' && phase==='login' && posts===1 && u.pathname==='/realms/p0v3/login-actions/authenticate' &&
                one(u.searchParams,'client_id','p0v3-edge') && [...u.searchParams.keys()].every(k=>
                    ['client_id','execution','tab_id','session_code','client_data'].includes(k))) return true;
            if (method==='POST' && phase==='login' && u.href===armed) { armed=null; posts++; return true; }
            return false;
        },
    };
}
async function groupLogin(page,role,custody,g) {
    const start=await page.goto(HOME,{waitUntil:'domcontentloaded'});
    need(start?.status()===200 && authorization(parsed(page.url()),'p0v3-edge',CALLBACK,HOME),'issuer-entry');
    let req=start.request();
    for (let i=0; req.redirectedFrom(); i++) { need(i<2,'gateway-chain'); req=req.redirectedFrom(); }
    need(req.url()===HOME && [302,303].includes((await req.response())?.status()),'unprotected-entry');
    const password=await custody.password(role);
    need(typeof password==='string' && /^[a-f0-9]{64}$/.test(password),'actor-custody');
    await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:ROSTER[role],password},g.arm);
    await page.locator('#kc-otp-login-form').waitFor({state:'visible'});
    const otp=await custody.otp(role); need(typeof otp==='string' && /^[0-9]{6}$/.test(otp),'actor-custody');
    const [callback,home]=await Promise.all([
        page.waitForResponse(r=>r.request().method()==='GET' && r.request().isNavigationRequest() &&
            r.request().frame()===page.mainFrame() && g.callback(r.url())),
        page.waitForResponse(r=>r.url()===HOME && r.request().method()==='GET' && r.request().isNavigationRequest() &&
            r.request().frame()===page.mainFrame() && r.request().redirectedFrom() && g.callback(r.request().redirectedFrom().url())),
        nativeSubmit(page,'#kc-otp-login-form',page.url(),authn,{otp},g.arm),
    ]);
    need([302,303].includes(callback.status()) && home.status()===200,'group-return');
    await page.waitForURL(HOME); g.admitted();
    const cookies=(await page.context().cookies(APP)).filter(c=>c.name==='_p0v3_edge');
    need(cookies.length===1 && cookies[0].httpOnly && cookies[0].secure && cookies[0].sameSite==='Lax' &&
        cookies[0].domain==='.p0.home.arpa' && cookies[0].path==='/' && cookies[0].expires>Date.now()/1000,'group-session');
    const response=await page.goto(GROUP,{waitUntil:'domcontentloaded'});
    need(response?.status()===202 && response.url()===GROUP && !response.request().redirectedFrom(),'group-readback');
    const subject=await response.headerValue('x-auth-request-user');
    need(subject===custody.subject[role] && await response.headerValue('x-auth-request-preferred-username')===ROSTER[role], 'issuer-subject');
    const groups=(await response.headerValue('x-auth-request-groups') ?? '').split(',').map(s=>s.trim());
    // No grant of admins/operators to a second user to make this test pass.
    need(role==='subscriber' ? groups.some(s=>['admins','operators'].includes(s)) :
        groups.includes('ntfy-web') && !groups.some(s=>['admins','operators'].includes(s)), 'group-admission');
    g.stock();
}
module.exports = {AUTH,EDGE,HOME,CALLBACK,GROUP,POLL,ROSTER,isPoll,guard,groupLogin};
