'use strict';
const {APP,TOPIC,need,sha}=require('./guest_ntfy_oracle.cjs');
const {one,parsed,nativeSubmit}=require('./guest_multi_origin.cjs');
const {authorization,authn,validCallback}=require('./guest_searxng.cjs');
const AUTH='https://auth.p0.home.arpa', EDGE='https://keycloak-auth.p0.home.arpa';
const HOME=APP+'/', CALLBACK=EDGE+'/oauth2/callback', GROUP=EDGE+'/oauth2/auth';
const POLL=APP+'/'+TOPIC+'/json?poll=1', SCRIPT=APP+'/p0-ntfy-client.js';
const ROSTER=Object.freeze({subscriber:'ntfyreader',nonsubscriber:'ntfyvisitor'});
function guard(role,enrollment=null){
    need(Object.hasOwn(ROSTER,role) || role==='anonymous','unknown-actor');
    let phase='entry',state,form,posts=0,tokenPin;
    const signed=()=>enrollment?posts===1 && enrollment.redeemed():posts===2;
    return {
        arm(url){need(phase==='login' && !form && authn(url) && posts<(enrollment?1:2),'issuer-form');
            if(enrollment)enrollment.bindTab(new URL(url).searchParams.get('tab_id'));form=url;},
        callback(raw){return state!=null && validCallback(parsed(raw),state);},
        admitted(){need(phase==='returned' && signed(),'missing-return');phase='before-group';},
        reader(){need(phase==='group-check','missing-group');phase='need-reader';},
        armPoll(pin){need(phase==='reader' && !tokenPin && /^[a-f0-9]{64}$/.test(pin),'unarmed-reader');tokenPin=pin;phase='armed';},
        spent(){need(phase==='spent','missing-page-poll');},
        denied(){need(phase==='denied','missing-edge-read');},
        recheck(){need(phase==='spent','missing-page-poll');phase='before-group';},
        policy(u,method,type,main,headers,body,redirect=false){
            const doc=type==='Document', entries=Object.entries(headers);
            if(!main || u.protocol!=='https:' || u.username || u.password || u.port || u.hash ||
                entries.some(([k])=>k.toLowerCase()==='proxy-authorization') || (method==='GET' && body!=null))return false;
            const auth=entries.filter(([k])=>k.toLowerCase()==='authorization');
            if(phase==='armed'){
                if(redirect || doc || type!=='Fetch' || method!=='GET' || u.href!==POLL || auth.length!==1)return false;
                const match=/^Bearer (tk_[A-Za-z0-9]{29})$/.exec(auth[0][1]);
                if(!match || sha(match[1])!==tokenPin || entries.some(([k,v])=>k!==auth[0][0] &&
                    (/tk_[A-Za-z0-9]{29}/.test(k+v) || k.toLowerCase()==='referer' && v!=='')))return false;
                phase='spent';return true;
            }
            // No Authorization on the issuer, gateway, app entry/assets or an
            // unarmed, duplicate or redirected read. No app content mutations.
            if(auth.length || phase==='spent' || /tk_[A-Za-z0-9]{29}/.test(decodeURIComponent(u.href)+(body??'')) ||
                entries.some(([k,v])=>/tk_[A-Za-z0-9]{29}/.test(k+v)))return false;
            if(role==='anonymous'){
                if(phase!=='entry' || redirect || !doc || method!=='GET' || u.href!==POLL ||
                    entries.some(([k])=>k.toLowerCase()==='cookie'))return false;
                phase='denied';return true;
            }
            if(u.origin===APP){
                if(method!=='GET')return false;
                if(doc && u.href===HOME){
                    if(phase==='entry'){phase='start';return true;}
                    if(phase==='callback'){phase='returned';return true;}
                    if(phase==='need-reader' && !redirect){phase='reader';return true;}
                }
                return !doc && ['returned','before-group','group-check','reader'].includes(phase) &&
                    (type==='Script' && u.href===SCRIPT || u.href===APP+'/favicon.ico');
            }
            if(u.origin===EDGE){
                if(!doc || method!=='GET')return false;
                if(phase==='start' && u.pathname==='/oauth2/start' && one(u.searchParams,'rd',HOME) &&
                    [...u.searchParams.keys()].every(k=>k==='rd'))return true;
                if(phase==='login' && signed() && validCallback(u,state)){phase='callback';return true;}
                if(phase==='before-group' && !redirect && u.href===GROUP){phase='group-check';return true;}
                return false;
            }
            if(u.origin!==AUTH || !['start','login'].includes(phase))return false;
            if(!doc && method==='GET')return u.pathname.startsWith('/resources/') || u.pathname==='/favicon.ico';
            if(!doc)return false;
            if(method==='GET' && phase==='start' && authorization(u,'p0v3-edge',CALLBACK,HOME)){
                phase='login';state=u.searchParams.get('state');return true;
            }
            if(enrollment && phase==='login' && posts===1)return enrollment.policy(u,method);
            if(method==='GET' && phase==='login' && posts===1 && u.pathname==='/realms/p0v3/login-actions/authenticate' &&
                one(u.searchParams,'client_id','p0v3-edge') && [...u.searchParams.keys()].every(k=>
                    ['client_id','execution','tab_id','session_code','client_data'].includes(k)))return true;
            if(method==='POST' && phase==='login' && u.href===form){form=null;posts++;return true;}
            return false;
        },
    };
}
async function groupProof(page,role,custody){
    const cookies=(await page.context().cookies(APP)).filter(c=>c.name==='_p0v3_edge');
    need(cookies.length===1 && cookies[0].value && cookies[0].httpOnly && cookies[0].secure && cookies[0].sameSite==='Lax' &&
        cookies[0].domain==='.p0.home.arpa' && cookies[0].path==='/' && cookies[0].expires>Date.now()/1000,'group-session');
    const r=await page.goto(GROUP,{waitUntil:'domcontentloaded'});
    need(r?.status()===202 && r.url()===GROUP && !r.request().redirectedFrom() &&
        await r.headerValue('x-auth-request-user')===custody.subject[role] &&
        await r.headerValue('x-auth-request-preferred-username')===ROSTER[role],'group-readback');
    const sent=(await r.request().headerValue('cookie')??'').split(';').map(s=>s.trim()).filter(s=>s.startsWith('_p0v3_edge='));
    need(sent.length===1 && sent[0]==='_p0v3_edge='+cookies[0].value,'group-cookie-binding');
    const groups=(await r.headerValue('x-auth-request-groups')??'').split(',').map(s=>s.trim());
    need(groups.length===1 && groups[0]==='ntfyweb','group-admission');
    return sha(cookies[0].value); // memory only, same admitted session on the page's poll
}
async function groupLogin(page,role,custody,g){
    const start=await page.goto(HOME,{waitUntil:'domcontentloaded'});
    need(start?.status()===200 && authorization(parsed(page.url()),'p0v3-edge',CALLBACK,HOME),'issuer-entry');
    let req=start.request();
    for(let i=0;req.redirectedFrom();i++){need(i<2,'gateway-chain');req=req.redirectedFrom();}
    need(req.url()===HOME && [302,303].includes((await req.response())?.status()),'unprotected-entry');
    const password=await custody.password(role); need(typeof password==='string' && /^[a-f0-9]{64}$/.test(password),'actor-custody');
    await nativeSubmit(page,'#kc-form-login',page.url(),authn,{username:ROSTER[role],password},g.arm);
    await page.locator('#kc-otp-login-form').waitFor({state:'visible'});
    const otp=await custody.otp(role);need(typeof otp==='string' && /^[0-9]{6}$/.test(otp),'actor-custody');
    const [callback,home]=await Promise.all([
        page.waitForResponse(r=>r.request().method()==='GET' && r.request().isNavigationRequest() &&
            r.request().frame()===page.mainFrame() && g.callback(r.url())),
        page.waitForResponse(r=>r.url()===HOME && r.request().method()==='GET' && r.request().isNavigationRequest() &&
            r.request().frame()===page.mainFrame() && r.request().redirectedFrom() && g.callback(r.request().redirectedFrom().url())),
        nativeSubmit(page,'#kc-otp-login-form',page.url(),authn,{otp},g.arm),
    ]);
    need([302,303].includes(callback.status()) && home.status()===200,'group-return');
    await page.waitForURL(HOME);g.admitted();const pin=await groupProof(page,role,custody);g.reader();return pin;
}
module.exports={AUTH,EDGE,HOME,CALLBACK,GROUP,POLL,SCRIPT,ROSTER,guard,groupLogin,groupProof};
