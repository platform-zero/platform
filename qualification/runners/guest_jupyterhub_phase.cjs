'use strict';
// Internal phase body, not an entry point or an appliance receipt. Intersect the pinned
// v2 context's per-hop policy with a non-expanding case-specific recovery restriction.
const crypto=require('node:crypto');
const fs=require('node:fs'); const path=require('node:path');
const {need,nativeSubmit,fresh}=require('./guest_multi_origin.cjs');
const rec=require('./guest_jupyterhub_record.cjs');
const {edgeLogin,entry:login,formGate}=require('./guest_jupyterhub_login.cjs');
const roles=['alice','bob','outsider'], phases=['install','reboot','restore'];
const hub=rec.origin, home=hub+'/hub/home';
const hex=v=>typeof v==='string' && /^[a-f0-9]{64}$/.test(v);
function binding(site,subjects) {
  need(hex(site) && Object.keys(subjects).sort().join()===roles.join() && roles.every(r=>
    typeof subjects[r]==='string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(subjects[r])) &&
    new Set(Object.values(subjects)).size===3);
  return rec.digest(JSON.stringify([site,...roles.map(r=>subjects[r])]));
}
function recordPin({people,name,id,count,hash}) {
  return rec.digest(JSON.stringify([people,name,id,count,hash]));
}
function original(phase,pin,oracle,people) {
  need(phases.includes(phase)); if(phase==='install'){need(pin==null && oracle==null);return;}
  need(hex(pin) && oracle && Object.keys(oracle).sort().join()==='count,hash,id,name,people' && oracle.people===people &&
    hex(oracle.hash) && typeof oracle.id==='string' && /^[\w-]{8,128}$/.test(oracle.id) && Number.isSafeInteger(oracle.count) && oracle.count>0);
  rec.paths(oracle.name); need(recordPin(oracle)===pin);
}
function permitted(phase,action) {
  return phases.includes(phase) && (['begin','start-alice','stop-alice','login-alice','login-bob','login-outsider'].includes(action) ||
    phase==='install' && (['start-bob','retire-bob','quota-outsider','create','rename','execute','save'].includes(action) ||
      /^(change|enroll|redeem)-(alice|bob|outsider)$/.test(action)));
}
// root is the v2 executor's existing private case directory, never a guest mount or caller URL.
function journal(root,phase) {
  need(phases.includes(phase) && path.resolve(root)===root && fs.realpathSync(root)===root);
  const dir=fs.openSync(root,fs.constants.O_NOFOLLOW|fs.constants.O_DIRECTORY|fs.constants.O_RDONLY);
  try {
    const st=fs.fstatSync(dir); need(st.uid===process.getuid() && (st.mode & 0o7777)===0o700);
    return {close:()=>fs.closeSync(dir),claim:(a,people)=>{
      need(permitted(phase,a) && hex(people)); const fd=fs.openSync(`/proc/self/fd/${dir}/hub-${phase}-${a}.intent`,
        fs.constants.O_NOFOLLOW|fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600);
      try{fs.writeFileSync(fd,people+'\n'); fs.fsyncSync(fd);}finally{fs.closeSync(fd);} fs.fsyncSync(dir);
    }};
  } catch(e){fs.closeSync(dir);throw e;}
}
async function signed(page,role) {
  const w=page.locator('#login_widget'); need(await w.getByText(role,{exact:true}).isVisible() &&
    await w.locator('a[href="/hub/logout"]').isVisible());
}
// Restriction only, NOT a stand-alone allowlist. In particular no worker write on recovery.
function recoveryHop(role,name,u,method) {
  if(u.origin!==hub) return true;
  const p=u.pathname;
  if(role!=='alice') return (method==='GET' && (u.href===login || p==='/hub/home' || p==='/hub/api/user' || p.startsWith('/hub/static/') ||
    u.href===rec.paths(name).tree)) || (method==='POST' && (u.href===login || u.href===hub+'/hub/login'));
  if(p.startsWith('/user/')) return p.startsWith('/user/alice/') && method==='GET';
  if(p.startsWith('/hub/user/')) return false;
  if(p.startsWith('/hub/spawn')) return /^\/hub\/spawn(?:-pending)?(?:\/alice)?$/.test(p);
  if(method!=='GET') return (method==='POST' && p==='/hub/login') ||
    (method==='DELETE' && p==='/hub/api/users/alice/server');
  return true;
}
// Apply on EVERY app hop (also redirects). Only the normal person's own slot
// may be operated, and only after the corresponding durable action intent.
function slotHop(role,name,u,method,spent) {
  if(u.origin!==hub) return true;
  const p=u.pathname;
  if(p.startsWith('/hub/admin') || p.startsWith('/hub/user/')) return false;
  if(p.startsWith('/hub/spawn')) return ['GET','POST'].includes(method) &&
    spent.has(role==='outsider'?'quota-outsider':'start-'+role) &&
    ['/hub/spawn','/hub/spawn/'+role,'/hub/spawn-pending/'+role].includes(p);
  if(p.startsWith('/hub/api/users/')) return method==='DELETE' && p==='/hub/api/users/'+role+'/server' &&
    ((role==='alice' && spent.has('stop-alice')) || (role==='bob' && spent.has('retire-bob')));
  if(p.startsWith('/user/') && (role==='outsider' || !p.startsWith('/user/'+role+'/')))
    return method==='GET' && (u.href===rec.paths(name).tree || role==='alice' && u.href===hub+'/user/bob/lab');
  return true;
}
// Downstream of the v2 per-hop allowlist. Consume a save/rename/spawn authority
// when its first matching request is sent, even if no response ever arrives.
function writeFence(role,phase,name,spent,created) {
  const sent=new Set();
  function once(a,key=a){if(!spent.has(a) || sent.has(key))return false; sent.add(key);return true;}
  return (u,method,body)=>{
    if(method==='GET' || u.origin!==hub)return true;
    const p=u.pathname;
    if(p==='/hub/login')return method==='POST'; // exact one-use formGate applies too
    if(p==='/hub/spawn' || p==='/hub/spawn/'+role)return method==='POST' && once(role==='outsider'?'quota-outsider':'start-'+role);
    if(p==='/hub/api/users/'+role+'/server')return method==='DELETE' && once(role==='alice'?'stop-alice':'retire-bob');
    if(role!=='alice' || phase!=='install')return false;
    const root='/user/alice/api/contents';
    if(p===root && method==='POST')return JSON.parse(body).type==='notebook' && once('create');
    if(created.path && p===root+'/'+created.path && method==='PATCH')return JSON.parse(body).path===name && once('rename');
    if(p===root+'/'+name && method==='PUT')return once('save');
    // A normal launcher can request a kernel session for the new document. No
    // raw kernel/terminal operations, extra sessions or session writes at recovery.
    if(p==='/user/alice/api/sessions' && method==='POST'){
      const m=JSON.parse(body);return m.type==='notebook' && created.path && m.path===created.path && once('create','session');
    }
    return false;
  };
}
async function loginHub(page,role,io) {
  need(page.url()===login); const password=await io.nativePassword(role);need(hex(password));
  await nativeSubmit(page,'form[action][method="post"]',login,u=>u===login || u===hub+'/hub/login',
    {username:role,password},u=>io.armLogin(role,u));
  await page.waitForURL(home); await signed(page,role);
}
async function atHome(page,role,stopped) {
  // Supplemental self read via this person's Hub cookie. Never use an admin API token.
  const self=hub+'/hub/api/user', r=await page.goto(self);
  need(r?.status()===200 && r.url()===self && page.url()===self && !r.request().redirectedFrom());
  const m=await r.json();need(m.name===role && m.admin===false && m.pending===null &&
    m.server===(stopped?null:'/user/'+role+'/'));
  const nav=await page.goto(home); need(nav?.status()===200 && page.url()===home); await signed(page,role);
  const start=page.locator('#start'); await start.waitFor();
  if(stopped) need(['/hub/spawn','/hub/spawn/'+role].includes(await start.getAttribute('href')) && !await page.locator('#stop').isVisible());
  else need(await page.locator('#stop').isVisible());
}
async function start(page,role,claim,quota=false) {
  need(roles.includes(role) && (quota === (role==='outsider')));await atHome(page,role,true);
  // One intent covers entry and submission; never repeat after timeout or uncertain spawn.
  await claim(quota?'quota-outsider':'start-'+role); await page.locator('#start').click();
  const form=page.locator('form#spawn_form'); await form.waitFor();
  const action=await form.evaluate(f=>({url:f.action,doc:f.ownerDocument.URL,method:f.method}));
  need(action.method==='post' && [hub+'/hub/spawn',hub+'/hub/spawn/'+role].includes(action.url) && action.doc===page.url());
  const submit=form.locator('input[type="submit"],button[type="submit"]');
  need(await submit.count()===1 && !await submit.evaluate(e=>['formaction','formtarget','formmethod'].some(a=>e.hasAttribute(a))));
  if(quota){
    const [r]=await Promise.all([page.waitForResponse(r=>r.url()===action.url && r.request().method()==='POST' && r.request().frame()===page.mainFrame()),submit.click()]);
    need(r.status()===403 && page.url()===action.url); await signed(page,role);
    await page.getByText('No allocated notebook for this principal',{exact:true}).waitFor(); return;
  }
  await submit.click();await page.waitForURL(hub+'/user/'+role+'/lab');await page.locator('.jp-LabShell').waitFor();
}
async function denied(page,role,target) {
  const r=await page.goto(target);need(r?.status()===403 && !r.request().redirectedFrom() && r.request().frame()===page.mainFrame() && r.url()===target && page.url()===target);
  await signed(page,role); await page.getByRole('heading',{name:/^403\s*:\s*Forbidden$/i}).waitFor();
  const text=await page.locator('body').innerText(); need(!text.includes(rec.code) && !text.includes('55') && await page.locator('.jp-Notebook').count()===0);
}
async function stopped(io,role) {
  const {journal,pending}=await io.workerState(role);  // native worker journal bytes; null only for absent .pending
  need(Buffer.isBuffer(journal) && journal.equals(Buffer.from('stopped\n')) && pending===null);
}
async function hubPhase({phase,site,subjects,source,sourcePin},io) {
  try {
    const people=binding(site,subjects); original(phase,sourcePin,source,people);
    const log=journal(io.intentDirectory,phase);
    try {return await run(phase,source,subjects,people,log,io);} finally {log.close();}
  } catch (_) {
    // Browser, mail and file errors can carry private URLs, forms and paths.
    throw Error('Hub phase uncertain; retain intents; no replay');
  }
}
async function run(phase,source,subjects,people,log,io) {
  const first=phase==='install', contexts=new Set(), spent=new Set(), created={path:null};
  const claim=async a=>{need(permitted(phase,a) && !spent.has(a)); spent.add(a); log.claim(a,people);};
  await claim('begin'); // Must be O_EXCL + durable before first use, including edge enrollment.
  let name=first?'p0v3-'+crypto.randomBytes(12).toString('hex')+'.ipynb':source.name;
  let oracle=source;
  const actor=async(role,fn)=>{
    await claim('login-'+role);
    const auth='https://auth.p0.home.arpa', forms=formGate(phase), writes=writeFence(role,phase,name,spent,created);
    return fresh(io.browser,[hub,auth,'https://keycloak-auth.p0.home.arpa'],auth,
      (u,m,type,main,body)=>io.policy(role,u,m,type,main,body)===true && slotHop(role,name,u,m,spent) &&
        (first || recoveryHop(role,name,u,m)) && forms.policy(u,m,type,main) && writes(u,m,body),async page=>{
      need(!contexts.has(page.context()) && page.context().pages().length===1); contexts.add(page.context());
      await edgeLogin(page,role,phase,subjects[role],{grant:io.grant,...forms},claim);
      await loginHub(page,role,{nativePassword:io.nativePassword,...forms}); forms.done(); await fn(page);
    });
  };
  // Read-only export of the target member's actual stopped journal and original home;
  // never use a stopped source mount as the independent restore witness.
  if(!first) {
    for(const role of ['alice','bob']) await stopped(io,role);
    need(rec.native(await io.aliceFile(name),source)===source.hash);
  }
  await actor('alice',async a=>{
    await start(a,'alice',claim);
    if(first){const c=await rec.create(a,name,claim,path=>{need(created.path===null);created.path=path;}); oracle={people,name,...c,hash:rec.native(await io.aliceFile(name),c)};}
    await rec.read(a,name,oracle); need(rec.native(await io.aliceFile(name),oracle)===oracle.hash);
    await actor('bob',async b=>{
      if(first){await start(b,'bob',claim);await denied(a,'alice',hub+'/user/bob/lab');}
      else await atHome(b,'bob',true); // No request for Bob's worker or spawn route.
      const names=await io.bobWorkNames(); need(Array.isArray(names) && names.length<=256 && !names.includes(name));
      await denied(b,'bob',rec.paths(name).tree);
      if(first){await atHome(b,'bob',false);await claim('retire-bob');await b.locator('#stop').click();
        await b.locator('#stop').waitFor({state:'hidden'});}
      await atHome(b,'bob',true);await stopped(io,'bob');
    });
    await actor('outsider',async u=>{if(first) await start(u,'outsider',claim,true);
      await atHome(u,'outsider',true);await denied(u,'outsider',rec.paths(name).tree);await atHome(u,'outsider',true);});
    await atHome(a,'alice',false);await claim('stop-alice');await a.locator('#stop').click();
    await a.locator('#stop').waitFor({state:'hidden'});await atHome(a,'alice',true);
    await stopped(io,'alice');
  });
  need(contexts.size===3 && rec.native(await io.aliceFile(name),oracle)===oracle.hash);
  await stopped(io,'bob');
  return oracle; // Private result for existing executor; not a phase verdict.
}
module.exports={hubPhase,original,binding,recordPin,permitted,denied,journal,recoveryHop,slotHop,writeFence};
