'use strict';
// Passive pre-forward hooks for a separately admitted *human-controlled* stock
// UI on a fresh opted-in site. No input automation, requests, tokens, choices,
// analytics body, passwords or account decisions returned to the phase runner.
const {need}=require('./guest_multi_origin.cjs');
const {HOME,identity,loginName}=require('./guest_homeassistant_contract.cjs');
const {spend}=require('./guest_homeassistant_intent.cjs');
const steps=new Map([['users','owner-creation'],['core_config','core-settings'],['analytics','analytics-choice'],['integration','integration']]);
const fields=(o,ks)=>o && !Array.isArray(o) && Object.keys(o).every(k=>ks.includes(k));
function manualSetup(root,phase,regularLogin) {
  need(phase==='install' && loginName(regularLogin));
  let pending=null,newId=null,commissioner=null,complete=false,failed=false;
  return {
    // Only the per-hop guard of the dedicated manual onboarding tab may call
    // this hook. The operator chooses the values, including whether to opt in.
    beforeWizardPost(documentURL,requestURL) {
      const d=new URL(documentURL), u=new URL(requestURL);
      need(d.origin===HOME && d.pathname==='/onboarding.html' && !d.username && !d.password &&
        u.href===HOME+u.pathname && u.pathname.startsWith('/api/onboarding/'));
      const action=steps.get(u.pathname.slice('/api/onboarding/'.length));need(action);spend(root,phase,action);
    },
    // The existing human owner (not a setup token) grants exactly one ordinary
    // user through Settings. Correlate the two native operations by server ID.
    beforeUserFrame(documentURL,ownerId,actualUser,f) {
      need(documentURL===HOME+'/config/users' && !failed && !pending && !complete && Number.isSafeInteger(f.id) && f.id>0);
      identity('owner',ownerId,actualUser);need(commissioner===null || commissioner===ownerId);commissioner=ownerId;
      if(f.type==='config/auth/create') {
        need(!newId && fields(f,['id','type','name','group_ids','local_only']) && typeof f.name==='string' &&
          f.name.length>0 && f.name.length<=128 && JSON.stringify(f.group_ids)==='["system-users"]' &&
          (f.local_only===undefined || typeof f.local_only==='boolean'));
        spend(root,phase,'regular-account');
      } else {
        need(f.type==='config/auth_provider/homeassistant/create' && fields(f,['id','type','user_id','username','password']) &&
          newId && f.user_id===newId && f.username===regularLogin && typeof f.password==='string' && f.password.length>=8 && f.password.length<=512);
        spend(root,phase,'regular-credential');
      }
      pending=f.id;
    },
    afterUserReply(reply) {
      need(!failed);failed=true;
      need(pending!==null && reply.id===pending && reply.type==='result' && reply.success===true);
      if(!newId) {
        const user=reply.result?.user;
        need(typeof user?.id==='string' && /^[a-f0-9]{32}$/.test(user.id) && user.id!==commissioner && user.is_owner===false &&
          JSON.stringify(user.group_ids)==='["system-users"]');newId=user.id;
      }else complete=true;
      pending=null;failed=false;
    },
    // Private reference only, not proof of onboarding, group or working login.
    regularId(){need(complete && !pending);return newId;}
  };
}
module.exports={manualSetup};
