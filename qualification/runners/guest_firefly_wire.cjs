'use strict';
// Per-hop policy for guest_multi_origin.fresh, not an HTTP client. Unknown Core
// POSTs (including account setup and withdrawal) remain closed. No importer lane.
const {need,parsed,one}=require('./guest_multi_origin.cjs');
const {authorization}=require('./guest_searxng.cjs');
const {CORE,issuer,codeReturn}=require('./guest_firefly_login.cjs');
const auth=new URL(issuer).origin, cb=CORE+'/oauth2/callback';
// This is a compatibility check on the selected release, not a feature flag.
// The stock save() POST is credentialed Axios, not a Passport bearer. The
// selected native-api.caddyfile strips Cookie/X-* and refuses it (and the
// chooser). Do this BEFORE handing the worker any first-use authority.
function requireStockHandlers() {
    throw Error('selected-r5-refuses-core-6.7.9-browser-autocomplete-and-withdrawal');
}
function walletSubmit(intent,body) {
    if(typeof body!=='string' || body.length>2048)return false;
    const q=new URLSearchParams(body), expected={bank_name:intent.label,bank_balance:intent.opening,
        amount_currency_id_bank_balance:intent.currencyId,savings_balance:'0',language:'en_US',submit:'Submit'};
    return [...q].length===7 && /^[A-Za-z0-9]{40}$/.test(q.get('_token')??'') &&
        Object.entries(expected).every(([k,v])=>one(q,k,v));
}
function wire(phase,originalPaths) {
    const first=phase==='install'; need(first || ['reboot','restore'].includes(phase));
    const details=new Set(originalPaths); need([...details].every(x=>/^\/(accounts|transactions)\/show\/[1-9]\d*$/.test(x)));
    let state,form,redeem,wallet,spent=false,returned=false;
    const kc=(u,part)=>u.origin+u.pathname===issuer+'/login-actions/'+part && one(u.searchParams,'client_id','firefly-sso');
    return {
        allowDetail(raw){const u=parsed(raw);need(first && returned && u.origin===CORE && !u.search &&
            /^\/(accounts|transactions)\/show\/[1-9]\d*$/.test(u.pathname) && !details.has(u.pathname) &&
            [...details].filter(x=>x.split('/')[1]===u.pathname.split('/')[1]).length<(u.pathname.startsWith('/accounts/')?2:1));details.add(u.pathname);},
        armWallet(intent){need(first && returned && !spent && !wallet && /^[1-9]\d*$/.test(intent.currencyId) &&
            /^(?:Private|Separate) wallet [0-9a-f]{24}$/.test(intent.label) && ['100.00','50.00'].includes(intent.opening));wallet={...intent};},
        armForm(raw){const u=parsed(raw);need(state && !form && !returned && (kc(u,'authenticate') || first && kc(u,'required-action') &&
            ['UPDATE_PASSWORD','CONFIGURE_TOTP'].some(x=>one(u.searchParams,'execution',x))));form=raw;},
        armLink(raw){need(first && state && !returned && !redeem && kc(parsed(raw),'action-token'));redeem=raw;},
        policy(u,method,type,main,body){
            if(!main || u.protocol!=='https:' || u.username || u.password || u.port || u.hash) return false;
            const doc=type==='Document', p=u.pathname;
            if(u.origin===auth){
                if(method==='GET' && !doc) return p.startsWith('/resources/') && !returned;
                if(!doc || returned) return false;
                if(method==='POST'){if(!form || u.href!==form)return false;form=null;return true;}
                if(method!=='GET') return false;
                if(!state && authorization(u,'firefly-sso',cb,CORE+'/') && u.searchParams.getAll('scope').length===1 &&
                    u.searchParams.get('scope').split(' ').sort().join(' ')==='email groups openid profile'){
                    state=u.searchParams.get('state');return true;
                }
                if(!state) return false;
                if(first && redeem && u.href===redeem){redeem=null;return true;}
                return kc(u,'authenticate') || first && kc(u,'required-action') &&
                    ['UPDATE_PASSWORD','CONFIGURE_TOTP','VERIFY_EMAIL'].some(x=>one(u.searchParams,'execution',x));
            }
            if(u.origin!==CORE)return false;
            if(method==='POST' && doc && !u.search && returned && wallet && p==='/new-user/submit') {
                const intended=wallet;wallet=null;spent=true;return walletSubmit(intended,body);
            }
            if(method!=='GET')return false;
            if(!doc)return returned && ['Stylesheet','Script','Image','Font'].includes(type) &&
                /^\/(?:build|v[12]|css|js|fonts|images)\/[a-zA-Z0-9._/-]+$/.test(p) && !p.split('/').some(x=>x==='..');
            if(u.origin+p===cb){if(!state || returned || !codeReturn(u.href,state))return false;returned=true;return true;}
            if(u.search)return false;
            return p==='/' || returned && (p==='/oauth2/userinfo' || details.has(p) || first &&
                ['/new-user','/accounts/asset','/transactions/create/withdrawal'].includes(p));
        },
        done(){need(returned && !form && !redeem && !wallet);}
    };
}
module.exports={wire,requireStockHandlers};
