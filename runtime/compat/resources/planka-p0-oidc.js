'use strict';
// Platform Zero private-site extension for PLANKA Community 2.2.1. The
// standard application still owns membership, session creation and deletion.
const fs = require('node:fs');
const https = require('node:https');
const {createHash, createPublicKey, randomBytes, timingSafeEqual} = require('node:crypto');
const jwt = require('jsonwebtoken');
const {getRemoteAddress} = require('../../../utils/remote-address');
const origin = 'https://planka.p0.home.arpa';
const issuer = 'https://auth.p0.home.arpa/realms/p0v3';
const client = 'planka-web';
const start = '/p0/board/sign-in';
const callback = '/p0/board/callback';
const redirect = origin + callback;
const stateCookie = '__Host-p0-planka-state';
const opts = {path:'/', httpOnly:true, secure:true, sameSite:'lax'};
const random = () => randomBytes(32).toString('base64url');
const equal = (a,b) => typeof a === 'string' && typeof b === 'string' &&
    Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a),Buffer.from(b));
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
function request(path, ca, payload) {
  return new Promise((resolve,reject) => {
    const encoded = payload && new URLSearchParams(payload).toString();
    const req = https.request(issuer+path, {ca, timeout:5000, method:payload?'POST':'GET',
      headers:{Accept:'application/json',...(payload?{'Content-Type':'application/x-www-form-urlencoded',
        'Content-Length':Buffer.byteLength(encoded)}:{})}}, res => {
      if (res.statusCode !== 200 || !/^application\/json\b/i.test(res.headers['content-type']||'')) {
        res.resume(); reject(new Error('issuer response')); return;
      }
      let size=0; const chunks=[];
      res.on('data', c => { size+=c.length; if(size>65536) res.destroy(new Error('issuer response too large')); else chunks.push(c); });
      res.on('error',reject);
      res.on('end', () => {try {resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));} catch(e) {reject(e);} });
    });
    req.on('error',reject); req.on('timeout',()=>req.destroy(new Error('issuer timeout'))); req.end(encoded);
  });
}
async function subject(code, tx, ca, secret) {
  const {id_token: token} = await request('/protocol/openid-connect/token',ca,{
    grant_type:'authorization_code',code,client_id:client,client_secret:secret,redirect_uri:redirect,code_verifier:tx.verifier});
  if (typeof token !== 'string' || token.length>16384) throw Error('ID token required');
  const header = jwt.decode(token,{complete:true})?.header;
  if (header?.alg !== 'RS256' || typeof header.kid !== 'string' || !/^[\w-]{1,128}$/.test(header.kid)) throw Error('ID token header');
  const {keys} = await request('/protocol/openid-connect/certs',ca);
  const matches = keys.filter(k=>k.kid===header.kid && k.alg==='RS256' && k.kty==='RSA' && k.use==='sig');
  if (matches.length!==1) throw Error('ID token key');
  const key = createPublicKey({key:matches[0],format:'jwk'});
  if (key.asymmetricKeyDetails.modulusLength<2048) throw Error('ID token key size');
  const claims = jwt.verify(token,key,{issuer,audience:client,algorithms:['RS256'],maxAge:'5m',clockTolerance:5});
  if (claims.aud!==client || claims.azp!==client || !uuid.test(claims.sub) ||
    !Number.isInteger(claims.iat) || !Number.isInteger(claims.exp) || claims.iat>Date.now()/1000+5 || !equal(claims.nonce,tx.nonce)) throw Error('ID token claims');
  return claims.sub;
}
const sessionCookie = (res,token) => {
  const {exp} = jwt.decode(token);
  if (!Number.isInteger(exp)) throw Error('invalid native token expiry');
  const flags={secure:true,sameSite:'strict',path:'/',expires:new Date(exp*1000)};
  res.cookie('accessToken',token,flags); res.cookie('accessTokenVersion','1',flags);
};
function termsApprovedForDisplay(terms, operatorNotice) {
  if (terms?.language!=='en-US' || typeof terms.content!=='string' || !/^[0-9a-f]{64}$/.test(terms.signature||'')) return false;
  return operatorNotice === null ? terms.content.trim()==='Disposable browser test site.' :
    terms.content===operatorNotice && terms.signature===createHash('sha256').update(operatorNotice,'utf8').digest('hex');
}
const clean = res => res.set({'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'});
const refuse = (res,reason) => {
  if(reason) console.warn(`BOARD-OIDC callback ${reason}`);
  return clean(res).status(403).type('text').send('Board sign-in refused');
};
const escape = s => String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const termsScript = `document.querySelector('button').onclick=async()=>{
 const button=document.querySelector('button');button.disabled=true;
 try{const r=await fetch('/api/access-tokens/accept-terms',{method:'POST',headers:{'Content-Type':'application/json'},body:document.querySelector('#payload').textContent});
 if(!r.ok)throw Error();const {item}=await r.json();
 const payload=JSON.parse(atob(item.split('.')[1].replaceAll('-','+').replaceAll('_','/')));
 const attrs='; Path=/; Secure; SameSite=Strict; Expires='+new Date(payload.exp*1000).toUTCString();
 document.cookie='accessToken='+encodeURIComponent(item)+attrs;document.cookie='accessTokenVersion=1'+attrs;
 location.replace('/');}catch{document.querySelector('[role=status]').textContent='Board sign-in refused';}
};`;
function termsPage(res,terms,pendingToken) {
  const nonce = random();
  const payload = JSON.stringify({pendingToken,signature:terms.signature,initialLanguage:terms.language});
  return clean(res).set('Content-Security-Policy',`default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'`)
    .type('html').send(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Board notice</title><h1>Board notice</h1><pre>${escape(terms.content)}</pre><button type="button">Continue</button><p role="status"></p><div hidden id="payload">${escape(payload)}</div><script nonce="${nonce}">${termsScript}</script></html>`);
}
module.exports = sails => {
  const transactions = new Map();
  const ca = fs.readFileSync('/run/secrets/identity-ca.pem');
  const secret = process.env.P0_BOARD_OIDC_SECRET;
  if(!/^[0-9a-f]{64}$/.test(secret||'') || sails.config.custom.baseUrl !== origin) throw Error('Invalid board issuer configuration');
  const siteMode=process.env.P0_BOARD_SITE_MODE;
  if (siteMode!==undefined && siteMode!=='operator-only-v1') throw Error('Invalid board site mode');
  const notice=siteMode==='operator-only-v1' ? fs.readFileSync('/app/terms/custom/en-US.md','utf8') : null;
  if (notice!==null && (!notice.trim() || Buffer.byteLength(notice,'utf8')>2048 || /[<>\x00-\x09\x0b-\x1f\x7f\ufffd]/u.test(notice) ||
      notice.trim()==='Disposable browser test site.')) throw Error('Invalid board operator notice');
  return {routes:{before:{
    'GET /': {fn(req,res,next) {
      if(req.isSocket || req.cookies?.accessToken) return next();
      return clean(res).set('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        .type('html').send(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Private board</title><h1>Private board</h1><p><a href="${start}">Sign in with Keycloak</a></p><footer>Uses PLANKA Community with a Platform Zero sign-in extension.</footer></html>`);
    }},
    [`GET ${start}`]: {async fn(req,res) {
      if(req.isSocket || req.get('host')!==new URL(origin).host) return refuse(res);
      const now=Date.now();
      for(const [k,v] of transactions) if(v.expires<=now) transactions.delete(k);
      const prior=req.cookies?.[stateCookie]; if(prior) transactions.delete(prior);
      if(transactions.size>=256) return clean(res).sendStatus(503);
      const state=random(), nonce=random(), verifier=random();
      transactions.set(state,{nonce,verifier,expires:now+300000});
      const challenge=createHash('sha256').update(verifier).digest('base64url');
      const query=new URLSearchParams({client_id:client,redirect_uri:redirect,scope:'openid',response_type:'code',
        state,nonce,code_challenge:challenge,code_challenge_method:'S256'});
      clean(res).cookie(stateCookie,state,{...opts,maxAge:300000}).redirect(302,issuer+'/protocol/openid-connect/auth?'+query);
    }},
    [`GET ${callback}`]: {async fn(req,res) {
      if(req.isSocket || req.get('host')!==new URL(origin).host) return refuse(res,'authority');
      const {state,code}=req.query;
      const seen=req.cookies?.[stateCookie];
      if(!seen) return refuse(res,'cookie');
      if(!equal(seen,state) || !/^[A-Za-z0-9_-]{43}$/.test(state)) return refuse(res,'state');
      const tx=transactions.get(state);transactions.delete(state);res.clearCookie(stateCookie,opts);
      if(!tx || tx.expires<=Date.now()) return refuse(res,'transaction');
      if(typeof code!=='string' || code.length>2048 || req.query.error) return refuse(res,'code');
      let stage='issuer';
      try {
        const sub=await subject(code,tx,ca,secret);
        stage='binding-query';
        const {rows}=await sails.sendNativeQuery('SELECT user_id::text, role FROM p0_board_subject WHERE issuer=$1 AND subject=$2',[issuer,sub]);
        if(rows.length!==1) return refuse(res,'unbound-subject');
        stage='account-read';
        const user=await User.qm.getOneById(rows[0].user_id,{withDeactivated:false});
        if(!user || user.role!==rows[0].role || user.isTotpEnabled) return refuse(res,'native-account');
        stage='native-session';
        const native=sails.helpers.accessTokens.handleSteps.with({user,request:req,response:res,
          remoteAddress:getRemoteAddress(req),withHttpOnlyToken:true});
        let pending;
        const result=await native.tolerate('termsAcceptanceRequired',e=>{pending=e.raw?.pendingToken??e.raw?.termsAcceptanceRequired?.pendingToken;});
        if(pending){
          stage='native-notice';
          const terms=await sails.hooks.terms.getPayload('en-US');
          if(!termsApprovedForDisplay(terms,notice)) return refuse(res,'native-notice');
          return termsPage(res,terms,pending);
        }
        sessionCookie(res,result.item);
        return clean(res).redirect(302,'/');
      }catch(e) {
        const reason = /^(?:CERT_HAS_EXPIRED|ERR_TLS_CERT_ALTNAME_INVALID|UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|42P01|42501|22P02)$/.test(e?.code||'') ? e.code :
          /^(?:issuer response|issuer timeout|ID token required|ID token header|ID token key|ID token key size|ID token claims)$/.test(e?.message||'') ? e.message.replaceAll(' ','-') :
          /^(?:TypeError|JsonWebTokenError|TokenExpiredError|NotBeforeError)$/.test(e?.name||'') ? e.name : 'refused';
        console.warn(`BOARD-OIDC ${stage} ${reason}`); return refuse(res);
      }
    }}
  }}};
};
