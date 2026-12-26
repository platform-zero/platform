'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,credential,issuerStep,returningStep,origin:route,issuer}=require('../../journey_core/browser.cjs');
const {logout:issuerLogout,clientLogout}=require('../keycloak/web.cjs');
const terminal=process.env.PW_CASE_ROSTER==='qbt-terminal';
const {identity}=require('../../journey_core/fixtures.cjs');
const origin=route('qbittorrent');
const start='/p0/qbt/sign-in',callback='/p0/qbt/callback',account=issuer+'/realms/p0v3/account/';
let stage='browser',grant;
const principal=role=>grant?grant[role]:credential(role,'issuer');
async function context(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1500,height:900}});await c.route('**/*',r=>[origin,issuer].includes(new URL(r.request().url()).origin)?r.continue():r.abort());return c;}
async function login(c,role,profile,{denied=false,warm=false}={}){
 const p=await c.newPage();p.setDefaultTimeout(supervision.limit(13000));p.setDefaultNavigationTimeout(supervision.limit(45000));let status=0,pkce=false,posts=0;
 p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin!==issuer)return;
  if(u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='qbittorrent-web'&&q.get('redirect_uri')===origin+callback&&q.get('code_challenge_method')==='S256'&&!!q.get('state')&&!!q.get('nonce');
  if(r.method()==='POST'&&u.pathname.includes('/login-actions/')&&new URLSearchParams(r.postData()||'').has('password'))posts++;});
 p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&u.pathname===callback&&u.searchParams.has('code'))status=r.status();});
 await p.goto(origin);await p.getByRole('link',{name:'Sign in with Keycloak',exact:true}).click();
 for(let i=0;i<supervision.polls(175);i++){
  const at=new URL(p.url());
  if(at.origin===issuer){
   if(warm&&grant)assert(!await p.locator('#password,input[name=otp]').first().isVisible());
   else if(grant)await returningStep(p,principal(role).user,profile);
   else await issuerStep(p,role,principal(role),profile,origin);
  }
  if(at.origin===origin&&status){
   assert(pkce);assert.equal(status,denied?403:303);assert.equal(posts===0,warm);
   if(grant&&!warm)assert(posts===1&&profile.submitted&&profile.otpSubmitted);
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
async function requireEmpty(p){
 const empty=await p.evaluate(async()=>{
  const r=await fetch('/api/v2/torrents/info',{cache:'no-store',redirect:'error'});
  if(r.status!==200)return false;
  const items=await r.json();return Array.isArray(items)&&items.length===0;
 });
 assert(empty);
}
async function run(actors=null,{privateFixture=false}={}){
 assert(!grant);grant=actors;
 if(grant)assert(terminal&&!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT&&grant.binding.journey==='qbittorrent.manage-tags');
 const b=await launch(origin);try{
 if(terminal){assert.equal(principal('owner').user,'transferoperator');assert.equal(principal('outsider').user,'transferdenied');}
 const state=role=>grant?{password:grant[role].password,secret:grant[role].secret,singleLogin:true}:{};
 const c=await context(b),profile=state('owner'),denied=state('outsider');stage='operator sign-in';const p=await login(c,'owner',profile);
 stage='native tag action';const tag='handoff-'+randomBytes(8).toString('hex');const before=await api(p,'torrents/tags');assert.equal(before.status,200);if(grant||privateFixture){assert.deepEqual(before.tags,[]);await requireEmpty(p);}assert(!before.tags.includes(tag));
 const op=supervision.journey('qbittorrent.manage-tags');
 await op('create',async()=>assert([200,204].includes((await api(p,'torrents/createTags',{tags:tag})).status)));
 assert((await api(p,'torrents/tags')).tags.includes(tag));
 stage='unbound issuer and native route denial';const o=await context(b);const out=await login(o,'outsider',denied, {denied:true});
 assert.equal((await api(out,'torrents/tags')).status,403);
 await op('deny-remove',async()=>assert.equal((await api(out,'torrents/deleteTags',{tags:tag})).status,403));
 assert.equal((await api(out,'auth/login',{username:identity.owner,password:'not-available'})).status,403);
 stage='fresh native session with warm issuer';await logout(p);assert((await c.cookies(account)).some(k=>k.name==='KEYCLOAK_SESSION'));
 const q=await login(c,'owner',profile,{warm:true});const readback=await op('retained',()=>api(q,'torrents/tags'));assert.deepEqual(new Set(readback.tags),new Set([...before.tags,tag]));
 stage='issuer logout keeps app session';
 if(terminal)await clientLogout(c,'qbittorrent-web');
 else{const a=await c.newPage();a.setDefaultTimeout(supervision.limit(13000));await a.goto(account);await issuerLogout(a);}
 assert((await api(q,'torrents/tags')).tags.includes(tag));
 await require('../../journey_core/review.cjs')(q,origin,async()=>{
   await q.getByText(tag,{exact:false}).first().waitFor({state:'visible',timeout:supervision.limit(4000)}).catch(()=>{});
 });
 stage='remove tag, native logout, issuer challenge';await op('remove',async()=>assert([200,204].includes((await api(q,'torrents/deleteTags',{tags:tag})).status)));
 await op('restored',async()=>assert.deepEqual(new Set((await api(q,'torrents/tags')).tags),new Set(before.tags)));op.finish();
 if(grant||privateFixture)await requireEmpty(q);
 await logout(q);
 const next=await c.newPage();await next.goto(origin+start);await next.locator('#password').waitFor({timeout:supervision.limit(15000)});assert.equal(new URL(next.url()).origin,issuer);
 console.log(JSON.stringify({journey:'qbittorrent-sso-tags',tag,pkce:true,callback:303,excluded:[403,403,403,403],warmPasswordPosts:0,removed:true,separateLogout:true}));
 return {owner:profile,outsider:denied};
 }finally{await b.close();}}
module.exports={run};
if(require.main===module)run().catch(e=>{console.error('qBittorrent SSO failed:',stage,e.name,String(e.stack).match(/(?:sso|browser|web)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
