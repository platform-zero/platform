'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,credential,issuerStep,origin:route,issuer}=require('../../journey_core/browser.cjs');
const {logout:issuerLogout,clientLogout}=require('../keycloak/web.cjs');
const terminal=process.env.PW_CASE_ROSTER==='qbt-terminal';
const {identity}=require('../../journey_core/fixtures.cjs');
const origin=route('qbittorrent');
const start='/p0/qbt/sign-in',callback='/p0/qbt/callback',account=issuer+'/realms/p0v3/account/';
let stage='browser';
async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1500,height:900}});await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
async function login(c,role,profile,{denied=false,warm=false}={}){
 const p=await c.newPage();p.setDefaultTimeout(13000);p.setDefaultNavigationTimeout(45000);let status=0,pkce=false,posts=0;
 p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==issuer)return;
  if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='qbittorrent-web'&&q.get('redirect_uri')===origin+callback&&q.get('code_challenge_method')==='S256'&&!!q.get('state')&&!!q.get('nonce');
  if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))posts++;});
 p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&u.pathname===callback&&u.searchParams.has('code'))status=r.status();});
 await p.goto(origin);await p.getByRole('link',{name:'Sign in with Keycloak',exact:true}).click();
 for(let i=0;i<175;i++){
  const at=new URL(p.url());
  if(at.origin===issuer)await issuerStep(p,role,credential(role,'issuer'),profile,origin);
  if(at.origin===origin&&status){
   assert(pkce);assert.equal(status,denied?403:303);assert.equal(posts===0,warm);
   if(denied){await p.getByText('Operator sign-in refused',{exact:true}).waitFor();assert(!(await c.cookies(origin)).some(x=>x.name.startsWith('QBT_SID')));}
   else{await p.locator('#torrentsTableDiv').waitFor();assert.equal(await p.locator('#loginButton').count(),0);
    const sid=(await c.cookies(origin)).find(x=>x.name.startsWith('QBT_SID'));assert(sid?.httpOnly&&sid.secure);}
   return p;
  }
  await p.waitForTimeout(250);
 }
 throw Error('transfer login incomplete');
}
async function api(p,suffix,form){return p.evaluate(async ({suffix,form})=>{
 const r=await fetch('/api/v2/'+suffix,form?{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(form)}:{cache:'no-store'});
 return {status:r.status,tags:r.ok&&suffix==='torrents/tags'?await r.json():null};
 },{suffix,form});}
async function logout(p){assert([200,204].includes((await api(p,'auth/logout',{})).status));assert.equal((await api(p,'torrents/tags')).status,403);}
async function run(){const b=await launch(origin);try{
 if(terminal){assert.equal(credential('owner','issuer').user,'transferoperator');assert.equal(credential('outsider','issuer').user,'transferdenied');}
 const c=await context(b),profile={};stage='operator sign-in';const p=await login(c,'owner',profile);
 stage='native tag action';const tag='handoff-'+randomBytes(8).toString('hex');const before=await api(p,'torrents/tags');assert.equal(before.status,200);assert(!before.tags.includes(tag));
 assert([200,204].includes((await api(p,'torrents/createTags',{tags:tag})).status));
 assert((await api(p,'torrents/tags')).tags.includes(tag));
 stage='unbound issuer and native route denial';const o=await context(b);const out=await login(o,'outsider',{}, {denied:true});
 assert.equal((await api(out,'torrents/tags')).status,403);
 assert.equal((await api(out,'torrents/deleteTags',{tags:tag})).status,403);
 assert.equal((await api(out,'auth/login',{username:identity.owner,password:'not-available'})).status,403);
 stage='fresh native session with warm issuer';await logout(p);assert((await c.cookies(account)).some(k=>k.name==='KEYCLOAK_SESSION'));
 const q=await login(c,'owner',profile,{warm:true});const readback=await api(q,'torrents/tags');assert.deepEqual(new Set(readback.tags),new Set([...before.tags,tag]));
 stage='issuer logout keeps app session';
 if(terminal)await clientLogout(c,'qbittorrent-web');
 else{const a=await c.newPage();a.setDefaultTimeout(13000);await a.goto(account);await issuerLogout(a);}
 assert((await api(q,'torrents/tags')).tags.includes(tag));
 await require('../../journey_core/review.cjs')(q,origin,async()=>{
   await q.getByText(tag,{exact:false}).first().waitFor({state:'visible',timeout:4000}).catch(()=>{});
 });
 stage='remove tag, native logout, issuer challenge';assert([200,204].includes((await api(q,'torrents/deleteTags',{tags:tag})).status));
 assert.deepEqual(new Set((await api(q,'torrents/tags')).tags),new Set(before.tags));await logout(q);
 const next=await c.newPage();await next.goto(origin+start);await next.locator('#password').waitFor({timeout:15000});assert.equal(new URL(next.url()).origin,issuer);
 console.log(JSON.stringify({journey:'qbittorrent-sso-tags',tag,pkce:true,callback:303,excluded:[403,403,403,403],warmPasswordPosts:0,removed:true,separateLogout:true}));
 }finally{await b.close();}}
run().catch(e=>{console.error('qBittorrent SSO failed:',stage,e.name,String(e.stack).match(/(?:sso|browser|web)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
