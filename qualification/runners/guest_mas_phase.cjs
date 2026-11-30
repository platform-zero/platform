'use strict';
// One registered-client authorization, not an Element room/key test. No token is
// intercepted, exchanged or injected. Only a MAS account cookie may leave a context.
const {firstUse,action}=require('./guest_mas_enrollment.cjs');
const {upstreamState,observeReturn,denialPage,accountRecord}=require('./guest_mas_account.cjs');
const {one,nativeSubmit,need}=require('./guest_multi_origin.cjs');
const MAS='https://matrix-auth.p0.home.arpa', AUTH='https://auth.p0.home.arpa', CHAT='https://chat.p0.home.arpa', MATRIX='https://matrix.p0.home.arpa';
const REALM='/realms/p0v3', callback='/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA', CLIENT='01J00000000000000000000001';
const roles=['member-a','member-b','nonmember'];
function grant(u){
  const q=u.searchParams;
  need(u.origin===MAS && u.pathname==='/authorize' && one(q,'client_id',CLIENT) && one(q,'response_type','code') &&
    one(q,'code_challenge_method','S256') && q.getAll('code_challenge').length===1 && /^[\w-]{43}$/.test(q.get('code_challenge')) &&
    q.getAll('redirect_uri').length===1 && [CHAT+'/',CHAT+'/?no_universal_links=true'].includes(q.get('redirect_uri')) &&
    q.getAll('state').length===1 && /^[\w.~-]{8,512}$/.test(q.get('state')) && q.getAll('scope').length===1);
  const scopes=q.get('scope').split(' '), device=scopes.filter(s=>/^urn:matrix:client:device:[A-Za-z0-9_-]{1,80}$/.test(s));
  need(device.length===1 && scopes.includes('openid') && scopes.includes('urn:matrix:client:api:*') &&
    scopes.every(s=>['openid','offline_access','urn:matrix:client:api:*',device[0]].includes(s)));
  return {device:device[0].split(':').pop(),state:q.get('state')};
}
// Per-hop policy is for the existing CDP/fresh boundary, not just Playwright's first redirect.
function hops(role,first,g){return (u,verb,type,main,body)=>{
  const doc=type==='Document', p=u.pathname, q=u.searchParams;
  if(u.origin===AUTH){
    if(!first && role!=='nonmember')return false;
    if(!doc)return verb==='GET' && (p.startsWith('/resources/') || p.startsWith(REALM+'/'));
    if(!main)return false;
    if(verb==='POST'){if(!g.form || u.href!==g.form)return false;g.form=null;return true;}
    if(verb!=='GET')return false;
    if(p===REALM+'/protocol/openid-connect/auth'){need(!g.up);g.up=upstreamState(u.href);return true;}
    if(action(u.href,'action-token')){if(!first || u.href!==g.link)return false;g.link=null;return true;}
    return !!g.up && (action(u.href,'authenticate') || (first && action(u.href,'required-action')));
  }
  if(u.origin===MAS){
    if(verb==='POST' && p==='/graphql' && !doc && body && body.length<=131072){
      const op=JSON.parse(body);return !Array.isArray(op) && typeof op.query==='string' && /^\s*(query\b|\{)/.test(op.query) && !/\b(mutation|subscription)\b/.test(op.query);
    }
    if(verb==='POST' && main && doc && first && role!=='nonmember' && g.consent && u.href===g.consent){g.consent=null;return true;}
    if(verb==='POST' && first && role!=='nonmember' && !doc && p==='/oauth2/token' && g.clientReturn && !g.exchanged){
      const form=new URLSearchParams(body); if(!one(form,'grant_type','authorization_code')||!one(form,'client_id',CLIENT))return false;g.exchanged=true;return true;
    }
    if(verb!=='GET')return false;
    if(p==='/authorize'){if(!first || role==='nonmember' || g.grant || !doc || !main)return false;g.grant=grant(u);return true;}
    if(p===callback){if(!doc||!main||!g.up||g.returned||!one(q,'state',g.up)||q.getAll('code').length!==1)return false;g.returned=true;return true;}
    return p.startsWith('/account/') || p.startsWith('/assets/') || p.startsWith('/.well-known/') ||
      (first || role==='nonmember') && (p==='/login'||p.startsWith('/upstream/')||p.startsWith('/oauth2/')||p.startsWith('/consent/'));
  }
  if(!first || role==='nonmember')return false;
  if(verb==='OPTIONS')return !doc && u.origin===MATRIX && p.startsWith('/_matrix/client/');
  if(verb!=='GET')return false;
  if(u.origin===MATRIX)return !doc && (p.startsWith('/.well-known/matrix/') || p.startsWith('/_matrix/client/'));
  if(u.origin!==CHAT)return false;
  if(!doc)return true;
  if(!main || p!=='/')return false;
  if(q.has('code')){need(g.returned && !g.clientReturn && g.grant && one(q,'state',g.grant.state) && q.getAll('code').length===1 && !q.has('error'));g.clientReturn=true;}
  return true;
};}
function cookies(rows){
  need(Array.isArray(rows) && rows.length>0 && rows.length<=8 && rows.every(c=>c.domain==='matrix-auth.p0.home.arpa' && c.secure===true && c.httpOnly===true && c.path==='/' && /^[\w.-]{1,100}$/.test(c.name) && typeof c.value==='string' && c.value.length>0 && c.value.length<=8192));
  return rows;
}
async function existingDenied(p,actor,custody,g){
  const nav=p.waitForRequest(r=>r.frame()===p.mainFrame() && r.isNavigationRequest() && r.url().split('?')[0]===AUTH+REALM+'/protocol/openid-connect/auth');
  const [req]=await Promise.all([nav,(async()=>{await p.goto(MAS+'/account/');if(new URL(p.url()).origin===MAS)await p.getByRole('link',{name:'Private Keycloak',exact:true}).click();})()]);
  const state=upstreamState(req.url());
  await nativeSubmit(p,'#kc-form-login',p.url(),u=>action(u,'authenticate'),{username:actor.login,password:await custody.originalPassword()},u=>{need(!g.form);g.form=u;});
  await p.locator('#kc-otp-login-form input[name=otp]').waitFor({state:'visible'});
  need(action(p.url(),'authenticate') && !g.form);
  await observeReturn(p,state,async()=>nativeSubmit(p,'#kc-otp-login-form',p.url(),u=>action(u,'authenticate'),{otp:await custody.originalOtp()},u=>{need(!g.form);g.form=u;}));
  await denialPage(p);
}
async function finishGrant(p,g,actor){
  // No blanket Continue/terms click. The selected application alone owns its
  // PKCE verifier. Consent, if presented, must target this exact MAS document.
  await p.waitForURL(u=>u.origin===CHAT || u.origin===MAS && u.pathname.startsWith('/consent/'));
  if(new URL(p.url()).origin===MAS){
    need(g.grant && !g.consent && !/terms of (use|service)|legal agreement/i.test(await p.locator('body').innerText()));
    const button=p.getByRole('button',{name:/^(Authorize|Authorise|Allow)$/});
    const target=await button.evaluate(b=>b.form && b.form.method==='post' && !b.hasAttribute('formaction') && b.form.action);
    need(target===p.url());g.consent=target;await button.click();
  }
  await p.waitForURL(u=>u.origin===CHAT && u.pathname==='/');need(g.clientReturn && g.grant && !g.consent);
  // Wait for the real registered client to finish its one exchange. No body or bearer is read.
  await p.waitForFunction(mxid=>window.mxMatrixClientPeg?.get()?.getUserId()===mxid,'@'+actor.login+':matrix.p0.home.arpa');
  need(g.exchanged);
}
async function projectPhase(input,withPage,io){
  const {phase,roster,root,policyPin,original}=input, first=phase==='install';
  need((first && original===null || ['reboot','restore'].includes(phase) && original) && Object.keys(roster).length===3);
  const observations={};
  for(const role of roles){
    const actor=roster[role], g={}, custody=io(role,g);need(actor?.email===actor.login+'@p0.home.arpa');
    observations[role]=await withPage(role,hops(role,first,g),async(p,ctx)=>{
      if(first){
        await firstUse(p,phase,role,roster,custody,root,policyPin,async()=>{
          await p.goto(CHAT+'/#/login');if(new URL(p.url()).origin===CHAT)await p.getByRole('button',{name:/^Continue with (OIDC|single sign-on)$/i}).click();
        });
        if(role!=='nonmember')await finishGrant(p,g,actor);
      }else if(role==='nonmember')await existingDenied(p,actor,custody,g);
      else await ctx.addCookies(cookies(await custody.cookies()));
      if(role==='nonmember'){need(g.returned && !g.form && !g.link);return {status:'signed-in-MAS-refusal'};}
      const device=first?g.grant.device:original[role].device;
      const response=await p.goto(MAS+'/account/');need(response?.status()===200 && p.url().startsWith(MAS+'/account/'));
      const session=await accountRecord(p,{...actor,device});
      if(first)await custody.sealCookies(cookies((await ctx.cookies(MAS)).filter(c=>c.httpOnly)));
      else need(original[role].session===session && !g.grant && !g.up);
      return {client:CLIENT,device,session};
    });
  }
  return observations;
}
module.exports={MAS,AUTH,CHAT,MATRIX,CLIENT,roles,hops,grant,cookies,projectPhase};
