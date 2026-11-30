'use strict';
// Per-hop policy for guest_multi_origin.fresh, not an HTTP client. Unknown Core
// POSTs (including account setup and withdrawal) remain closed. No importer lane.
const {need,parsed,one}=require('./guest_multi_origin.cjs');
const {authorization}=require('./guest_searxng.cjs');
const {CORE,issuer,codeReturn}=require('./guest_firefly_login.cjs');
const auth=new URL(issuer).origin, cb=CORE+'/oauth2/callback';
function wire(phase,originalPaths) {
    const first=phase==='install'; need(first || ['reboot','restore'].includes(phase));
    const details=new Set(originalPaths); need([...details].every(x=>/^\/(accounts|transactions)\/show\/[1-9]\d*$/.test(x)));
    let state,form,redeem,returned=false;
    const kc=(u,part)=>u.origin+u.pathname===issuer+'/login-actions/'+part && one(u.searchParams,'client_id','firefly-sso');
    return {
        armForm(raw){const u=parsed(raw);need(state && !form && !returned && (kc(u,'authenticate') || first && kc(u,'required-action') &&
            ['UPDATE_PASSWORD','CONFIGURE_TOTP'].some(x=>one(u.searchParams,'execution',x))));form=raw;},
        armLink(raw){need(first && state && !returned && !redeem && kc(parsed(raw),'action-token'));redeem=raw;},
        policy(u,method,type,main){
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
            if(u.origin!==CORE || method!=='GET')return false;
            if(!doc)return returned && ['Stylesheet','Script','Image','Font'].includes(type) &&
                /^\/(?:build|v[12]|css|js|fonts|images)\/[a-zA-Z0-9._/-]+$/.test(p) && !p.split('/').some(x=>x==='..');
            if(u.origin+p===cb){if(!state || returned || !codeReturn(u.href,state))return false;returned=true;return true;}
            if(u.search)return false;
            return p==='/' || returned && (p==='/oauth2/userinfo' || details.has(p) || first &&
                ['/new-user','/accounts/asset','/transactions/create/withdrawal'].includes(p));
        },
        done(){need(returned && !form && !redeem);}
    };
}
module.exports={wire};
