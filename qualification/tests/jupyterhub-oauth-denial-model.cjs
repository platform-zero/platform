'use strict';
// Offline only. Inputs stand for separately attested original identities,
// worker routing and browser events; this is not a wire guard or a receipt.
const {origin,paths}=require('../runners/guest_jupyterhub_record.cjs');
const need=ok=>{if(!ok)throw Error('Hub OAuth refusal model rejected');};
const id=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(s);
const subject=s=>typeof s==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s);
const exact=(u,k,v)=>u.searchParams.getAll(k).length===1&&u.searchParams.get(k)===v;
const oauthState=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{22}$/.test(s);
const self=origin+'/hub/api/user';

function denialModel({phase,actor,actorSubject,worker,workerSubject,name,context,frame,priorStates=[]}) {
  need(['install','reboot','restore'].includes(phase)&&
    ((actor==='alice'&&worker==='bob'&&phase==='install')||(['bob','outsider'].includes(actor)&&worker==='alice'))&&
    subject(actorSubject)&&subject(workerSubject)&&actorSubject!==workerSubject&&id(context)&&id(frame)&&
    Array.isArray(priorStates)&&priorStates.length<=8&&priorStates.every(oauthState));
  const target=worker==='alice'?paths(name).tree:origin+'/user/bob/lab';
  const authorize=origin+'/hub/api/oauth2/authorize';
  const scopeMessage=`You do not have permission to access Server at /user/${worker}/`;
  const used=new Set(priorStates);let spent=false;
  const plain=(event,url)=>event?.context===context&&event.frame===frame&&event.mainDocument===true&&
    event.method==='GET'&&event.url===url&&event.fromServiceWorker===false;
  // The future collector must join the native Hub self result to the separately
  // retained issuer identity; Hub's self API alone does not attest that subject.
  const selfRead=(e,r)=>plain(e,self)&&e.status===200&&e.redirectedFrom===null&&
    e.person?.name===actor&&e.person.admin===false&&e.person.subject===actorSubject&&e.session===r;
  const active=w=>w?.running===true&&w.pending===null&&w.worker===worker&&w.subject===workerSubject&&
    w.route===`/user/${worker}/`&&id(w.instance);
  return function review({before,after,activeBefore,activeAfter,chain,terminal}) {
    need(!spent);spent=true; // A bad or incomplete attempt is not reusable.
    need(id(before?.session)&&selfRead(before,before.session)&&selfRead(after,before.session)&&
      active(activeBefore)&&active(activeAfter)&&activeBefore.instance===activeAfter.instance&&
      Array.isArray(chain)&&chain.length===2);
    const [entry,end]=chain;
    need(plain(entry,target)&&entry.redirectedFrom===null&&entry.status===302&&id(entry.requestId)&&
      typeof entry.location==='string'&&entry.location.length<=4096&&typeof end?.url==='string'&&end.url.length<=4096);
    const u=new URL(end.url);
    need(u.href===end.url&&!u.username&&!u.password&&!u.hash&&u.origin+u.pathname===authorize&&
      new URL(entry.location,target).href===u.href&&plain(end,u.href)&&id(end.requestId)&&end.requestId!==entry.requestId&&
      end.redirectedFrom===entry.requestId&&end.status===403&&end.location===null);
    const keys=['client_id','redirect_uri','response_type','state','code_challenge','code_challenge_method'];
    need([...u.searchParams].length===keys.length&&keys.every(k=>u.searchParams.getAll(k).length===1)&&
      exact(u,'client_id',`jupyterhub-user-${worker}`)&&exact(u,'redirect_uri',`/user/${worker}/oauth_callback`)&&
      exact(u,'response_type','code')&&exact(u,'code_challenge_method','S256')&&
      /^[A-Za-z0-9_-]{43}$/.test(u.searchParams.get('code_challenge')??''));
    const state=u.searchParams.get('state');need(oauthState(state)&&!used.has(state));
    need(terminal?.context===context&&terminal.frame===frame&&terminal.url===u.href&&
      terminal.nativeMessage===scopeMessage&&terminal.callbackSeen===false&&terminal.authorizationCodeSeen===false&&
      terminal.loginOrConsentSeen===false&&terminal.protectedContentSeen===false);
    return true; // Test assertion only. No browser or app authority is minted.
  };
}

module.exports={denialModel};
