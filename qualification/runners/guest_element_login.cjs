'use strict';
// Shared MAS primitives are pinned to the public peer interface by the v2 closure.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {nativeSubmit,parsed,one,need}=require('./guest_multi_origin.cjs');
const peer=require('./guest_mas_account.cjs'), C=require('./guest_element_contract.cjs');
const mas=C.registration.masIssuer.slice(0,-1), issuer=C.registration.issuer, auth=new URL(issuer).origin;
const cb=mas+'/upstream/callback/'+C.registration.providerId, client=C.registration.elementClient;
const opaque=s=>typeof s==='string'&&/^[A-Za-z0-9._~%-]{8,1024}$/.test(s);
function uuid(sub){if(/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(sub)){const n=[...sub].reduce((a,c)=>32n*a+BigInt('0123456789ABCDEFGHJKMNPQRSTVWXYZ'.indexOf(c)),0n);
 return n.toString(16).padStart(32,'0').replace(/^(.{8})(.{4})(.{4})(.{4})(.*)$/,'$1-$2-$3-$4-$5');}return sub;}
function guard(role,roster,firstUse,originalDevice=null){
 const who=roster[role],mxid='@'+who.login+':'+C.server;
 let form,mail,state,returned=false,authorization,code,exchanged=false,device;
 const logins=new Set(Object.values(roster).map(a=>'@'+a.login+':'+C.server));
 function arm(url,values,document){need(!form && new URL(document).origin===auth);form={url,values,document};}
 function check(u,m,type,main,body,committed){
  if(!main || !committed)return false;
  const source=new URL(committed).origin;
  const doc=type==='Document'&&main,q=u.searchParams,p=u.pathname,to=u.origin+p;
  if(u.origin===auth){
   if(m==='GET'&&!doc)return source===auth && p.startsWith('/resources/');if(!doc)return false;
   if(m==='POST'){if(source!==auth || committed!==form?.document || u.href!==form?.url || typeof body!=='string'||body.length>8192)return false;
    const data=new URLSearchParams(body);if(!Object.entries(form.values).every(([k,v])=>one(data,k,v)))return false;
    form=null;return true;}
   if(m!=='GET')return false;
   if(to===issuer+'/protocol/openid-connect/auth'){need(!state && [mas,C.chat].includes(source));state=peer.upstreamState(u.href);return true;}
   if(to===issuer+'/login-actions/action-token'){need(firstUse && source===auth && u.href===mail);mail=null;return true;}
   return source===auth && !!state && (to===issuer+'/login-actions/authenticate'||(firstUse&&to===issuer+'/login-actions/required-action')) && one(q,'client_id','matrix-mas');
  }
  if(u.origin===mas){
   if(to===cb){need(source===auth&&doc&&m==='GET'&&state&&!returned&&(!q.has('iss')||one(q,'iss',issuer))); // same callback checked against actual 302 in peer.observeReturn
    need(one(q,'state',state)&&opaque(q.get('code'))&&!q.has('error'));returned=true;return true;}
   if(m==='POST'){
    if(source!==C.chat||firstUse||doc||!main||to!==mas+'/oauth2/token'||!code||exchanged||typeof body!=='string'||body.length>8192)return false;
    const b=new URLSearchParams(body),v=b.get('code_verifier');need([...b].length===5&&one(b,'grant_type','authorization_code')&&one(b,'code',code)&&one(b,'client_id',client)&&one(b,'redirect_uri',authorization.redirect)&&
      /^[A-Za-z0-9._~-]{43,128}$/.test(v)&&createHash('sha256').update(v).digest('base64url')===authorization.challenge);exchanged=true;return true;
   }
   if(m!=='GET')return m==='OPTIONS'&&source===C.chat&&!doc&&p==='/oauth2/token'&&!!code;
   if(!doc)return (source===mas&&p.startsWith('/assets/'))||(source===C.chat&&['/.well-known/openid-configuration','/oauth2/keys.json'].includes(p));
   if(p==='/authorize'){need(source===C.chat&&!firstUse&&!authorization&&one(q,'response_type','code')&&one(q,'client_id',client)&&one(q,'code_challenge_method','S256')&&
      /^[\w-]{43}$/.test(q.get('code_challenge'))&&opaque(q.get('state'))&&opaque(q.get('nonce'))&&
      [C.chat+'/',C.chat+'/?no_universal_links=true'].includes(q.get('redirect_uri')));
    need(['scope','state','nonce','code_challenge','redirect_uri'].every(k=>q.getAll(k).length===1));
    const scopes=q.get('scope').split(' ');need(new Set(scopes).size===scopes.length && scopes.includes('openid') && scopes.includes('urn:matrix:client:api:*') && scopes.every(s=>['openid','urn:matrix:client:api:*','offline_access','email','profile'].includes(s)||/^urn:matrix:client:device:[\w-]{1,128}$/.test(s)));
    authorization={state:q.get('state'),nonce:q.get('nonce'),challenge:q.get('code_challenge'),redirect:q.get('redirect_uri')};return true;}
   return (firstUse||!!authorization) && ((p==='/account/' && firstUse && ['null',mas,auth].includes(source)) ||
     ([mas,C.chat,auth].includes(source) && (p==='/login'||p==='/upstream/authorize/'+C.registration.providerId||/^\/oauth2\/authorize\/[0-9A-HJKMNP-TV-Z]{26}$/.test(p))));
  }
  if(firstUse)return false;
  if(u.origin===C.chat && m==='GET'){
   if(doc && q.has('code')){need([mas,auth].includes(source)&&authorization&&returned&&!code&&p==='/'&&one(q,'state',authorization.state)&&opaque(q.get('code'))&&!q.has('error'));code=q.get('code');return true;}
   return doc ? p==='/'&&!u.search : !p.startsWith('/_matrix/')&&!q.has('code');
  }
  if(u.origin!==C.matrix||source!==C.chat||!main||doc)return false;
  if(m==='OPTIONS')return true;
  if(m==='GET'){
   if(['/.well-known/matrix/client','/_matrix/client/versions','/_matrix/client/unstable/org.matrix.msc2965/auth_issuer','/_matrix/client/v1/auth_metadata'].includes(p))return true;
   if(!exchanged||!p.startsWith('/_matrix/client/v3/'))return false;
   const parts=p.slice('/_matrix/client/v3/'.length).split('/').map(decodeURIComponent);
   const [a,b,c,d,e]=parts;
   if(['sync','devices','capabilities','pushrules'].includes(a))return parts.length===1 || parts.length===2&&b==='';
   if(a==='account')return parts.length===2&&b==='whoami';
   if(a==='profile')return logins.has(b)&&(parts.length===2||parts.length===3&&['displayname','avatar_url'].includes(c));
   if(a==='user')return b===mxid && ((parts.length===4&&c==='account_data'&&/^[A-Za-z0-9._-]{1,200}$/.test(d))||(parts.length===4&&c==='filter'&&/^\d+$/.test(d)));
   if(a==='room_keys')return (b==='version'&&(parts.length===2||parts.length===3&&/^\d+$/.test(c))) ||
     (b==='keys'&&parts.length===4&&C.roomId(c)&&/^[A-Za-z0-9+/]{43}=?$/.test(d));
   return a==='rooms'&&C.roomId(b)&&((parts.length===3&&['messages','members','joined_members','state'].includes(c))||
     (parts.length===4&&['context','event'].includes(c)&&C.eventId(d))||
     (c==='state'&&['m.room.member','m.room.join_rules','m.room.encryption','m.room.name','m.room.history_visibility'].includes(d)&&(parts.length===4||parts.length===5&&(e===''||logins.has(e)))));
  }
  if(!exchanged||typeof body!=='string'||body.length>262144)return false;
  const data=JSON.parse(body),path=p.replace('/_matrix/client/v3/','');
  const permitted=logins;
  if(path==='keys/query'||path==='keys/claim'){const map=path==='keys/query'?data.device_keys:data.one_time_keys;
   return !!map && Object.keys(map).length>0 && Object.keys(map).every(k=>permitted.has(k));}
  if(path==='user_directory/search')return role==='creator' && [roster.member.login,'@'+roster.member.login+':'+C.server].includes(data.search_term);
  if(path==='keys/upload'){
   if(data.device_keys){const d=data.device_keys;need(d.user_id===mxid && /^[A-Za-z0-9_-]{1,128}$/.test(d.device_id)&&d.device_id!==originalDevice&&(!device||d.device_id===device));device=d.device_id;}
   return !!device && Object.keys(data).every(k=>['device_keys','one_time_keys','fallback_keys'].includes(k));}
  if(path==='keys/signatures/upload')return device && Object.keys(data).length===1 && Object.keys(data)[0]===mxid &&
    Object.keys(data[mxid]).length===1 && data[mxid][device]?.user_id===mxid && data[mxid][device]?.device_id===device;
  if(path==='keys/device_signing/upload')return true; // exclusively behind install-only empty-server-key bootstrap gate
  if(path.startsWith('sendToDevice/'))return role!=='nonmember' && Object.keys(data.messages??{}).every(k=>k!== '@'+roster.nonmember.login+':'+C.server && permitted.has(k));
  if(path.startsWith('user/'))return path.startsWith('user/'+encodeURIComponent(mxid)+'/account_data/');
  return path==='room_keys/version'||path==='room_keys/keys';
 }
 return {policy:check,arm,mail:url=>{need(!mail);mail=url;},state:()=>state,grant:()=>{need(returned&&exchanged&&!form&&!mail);return authorization;}};
}
function claims(jwt,jwks,grant,actor){
 need(typeof jwt==='string'&&jwt.length<=16384);const [h,p,s,...extra]=jwt.split('.');need(s&&!extra.length);
 const parse=x=>JSON.parse(Buffer.from(x,'base64url'));const header=parse(h),body=parse(p),keys=jwks.keys.filter(k=>k.kid===header.kid&&k.kty==='RSA');
 need(header.alg==='RS256'&&keys.length===1&&verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key:keys[0],format:'jwk'}),Buffer.from(s,'base64url')));
 need(body.iss===C.registration.masIssuer&&body.aud===client&&body.exp>Date.now()/1000&&body.nonce===grant.nonce&&uuid(body.sub)===actor.masSub);
 return uuid(body.sub);
}
async function signIn(page,role,actor,person,g,ask){
 const token=page.waitForResponse(r=>r.url()===mas+'/oauth2/token'&&r.request().method()==='POST'&&r.status()===200);token.catch(()=>{});
 await page.goto(C.chat+'/#/login');if(new URL(page.url()).origin===C.chat)await page.getByRole('button',{name:/^Continue/}).click();
 if(new URL(page.url()).origin===mas)await page.getByText('Private Keycloak',{exact:true}).click();
 const login=page.locator('#kc-form-login');await login.waitFor();need(new URL(page.url()).origin===auth&&g.state());
 const action=u=>{const x=parsed(u);return x.origin+x.pathname===issuer+'/login-actions/authenticate'&&one(x.searchParams,'client_id','matrix-mas');};
 const loginDoc=page.url();need(action(loginDoc)||peer.upstreamState(loginDoc)===g.state());
 const passwordForm={username:person.login,password:await ask(role,'password')};
 await nativeSubmit(page,'#kc-form-login',loginDoc,action,passwordForm,url=>g.arm(url,passwordForm,loginDoc));
 await page.locator('#kc-otp-login-form').waitFor();const otpDoc=page.url();need(action(otpDoc));const otpForm={otp:await ask(role,'otp')};
 await peer.observeReturn(page,g.state(),async()=>nativeSubmit(page,'#kc-otp-login-form',otpDoc,action,otpForm,url=>g.arm(url,otpForm,otpDoc)));
 // Only an existing original grant auto-return is accepted: never click an unknown consent/link/reset.
 await page.waitForURL(u=>u.origin===C.chat);const reply=await token;
 // Public JWKS via the pinned browser context. No credential in the request, no bearer exported.
 const jwks=await page.evaluate(async url=>{const r=await fetch(url,{credentials:'omit',redirect:'error',signal:AbortSignal.timeout(5000)});if(!r.ok)throw Error();const t=await r.text();if(t.length>65536)throw Error();return JSON.parse(t);},mas+'/oauth2/keys.json');
 const sub=claims((await reply.json()).id_token,jwks,g.grant(),actor);
 await page.waitForFunction(id=>window.mxMatrixClientPeg?.get()?.getUserId()===id,actor.mxid);
 return {...C.registration,upstreamSub:person.sub,masSub:sub,mxid:actor.mxid};
}
module.exports={guard,signIn,claims};
