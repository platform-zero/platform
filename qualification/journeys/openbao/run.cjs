'use strict';
// No VM lifecycle, setup, site directory, environment credentials or live mode.
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {X509Certificate}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const c=require('./contract.cjs');
const cases=require('./scoped.json');
const {need,keys,digest}=c;
const pin=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const tool='/usr/bin/bao';
function admission(raw,expected,behavior,now) {
  need(Object.hasOwn(cases,behavior)&&pin(expected)&&digest(raw)===expected);
  const doc=JSON.parse(raw);
  keys(doc,['fixture','trust','expires','projectionSha256','imageSha256','planSha256','cliSha256','authority']);
  const {fixture:f,trust:t}=doc;
  c.validate(f,cases[behavior].client);
  need(doc.authority==='disposable-private-bao-principals-v2' && f.profile!=='integrated-domain');
  need(Number.isSafeInteger(doc.expires)&&doc.expires>now&&doc.expires-now<=900);
  for(const hash of [doc.imageSha256,doc.planSha256,doc.projectionSha256]) need(pin(hash));
  need(f.case==='cli'?pin(doc.cliSha256):doc.cliSha256===null);
  keys(t,['baoCa','baoLeaf','issuerCa','issuerLeaf']);
  for(const ca of [t.baoCa,t.issuerCa]) {
    need(typeof ca==='string' && /^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?$/.test(ca));
    need(new X509Certificate(ca).ca);
  }
  need(pin(t.baoLeaf)&&pin(t.issuerLeaf)&&t.issuerLeaf!==t.baoLeaf);
  return doc;
}
function project(raw,doc) {
  need(digest(raw)===doc.projectionSha256);
  const p=JSON.parse(raw), agent=doc.fixture.case==='agent';
  keys(p,['observer','reader','operator','alice',...(agent?[c.machine,c.control]:['bob'])]);
  const secrets=[p.observer,p.reader,p.operator];
  for(const who of agent?['alice']:['alice','bob']) {
    const actor=p[who];keys(actor,['user','password','secret']);
    need(actor.user==='bao'+who && /^[A-Z2-7 ]{16,128}$/.test(actor.secret));
    secrets.push(actor.password,actor.secret);
  }
  if(agent) for(const id of [c.machine,c.control]) {need(pin(p[id]));secrets.push(p[id]);}
  need(new Set(secrets).size===secrets.length && secrets.every(s=>typeof s==='string'&&s.length>=12&&s.length<=8192));
  return p;
}
function evidence(doc,behavior,write) {
  const f=doc.fixture, steps=cases[behavior].witnesses;
  let index=0;
  const actors=Object.fromEntries(Object.entries(f.actors).map(([who,a])=>[who,a.id]));
  const header={behavior,profile:f.profile,siteId:f.siteId,actors,imageSha256:doc.imageSha256,planSha256:doc.planSha256,scored:false};
  write({...header,status:'started'});
  return {
    mark(step) {need(step===steps[index] && index<steps.length);write({step});index++;},
    complete() {need(index===steps.length);write({...header,status:'diagnostic-complete',versions:f.case==='agent'?[1,2,3,4]:[1,2]});}
  };
}
function pipe(fd) {
  const stat=fs.fstatSync(fd);need(stat.isFIFO());
  const bytes=Buffer.alloc(131073);let n=0;
  try {while(n<bytes.length) {const got=fs.readSync(fd,bytes,n,bytes.length-n);if(!got) break;n+=got;}}
  finally {fs.closeSync(fd);}
  need(n>0 && n<bytes.length);return bytes.subarray(0,n);
}
async function run() {
  const [behavior,expected,out]=process.argv.slice(2);
  need(process.argv.length===5&&Object.hasOwn(cases,behavior)&&pin(expected));
  const doc=admission(pipe(3),expected,behavior,Math.floor(Date.now()/1000));
  const f=doc.fixture;
  // A pre-provisioned, unprivileged disposable namespace only. Never add a
  // listener/forward or replace the normal VM admission checks here.
  const networks=os.networkInterfaces();
  need(process.getuid()!==0 && Object.keys(networks).length===1 && networks.lo?.every(e=>e.internal));
  need(!process.execArgv.length && process.env.PW_JOURNEY_SITE===f.site);
  for(const k of Object.keys(process.env)) need(['HOME','PATH','LANG','TMPDIR','PW_JOURNEY_SITE'].includes(k));
  need(path.isAbsolute(process.env.HOME) && ['/usr/bin:/bin','/usr/local/bin:/usr/bin:/bin'].includes(process.env.PATH));
  const parent=path.dirname(out),stat=fs.lstatSync(parent);
  need(path.isAbsolute(out)&&fs.realpathSync(parent)===parent&&stat.isDirectory()&&stat.uid===process.getuid()&&(stat.mode&0o777)===0o700);
  if(f.case==='cli') need(digest(fs.readFileSync(tool))===doc.cliSha256);
  // Recompute the exact app/core selection before accepting the private pipe.
  // The independent owner, not this unprivileged process, pins the actual VM.
  const selected=JSON.parse(execFileSync('/usr/bin/python3',['-IB',path.join(__dirname,'openbao_scoped.py'),f.profile,behavior],
    {stdio:['ignore','pipe','ignore'],env:{PATH:'/usr/bin:/bin'},timeout:15000}));
  need(selected.planSha256===doc.planSha256 && selected.site===f.site);
  const p=project(pipe(4),doc);
  need(doc.expires>Math.floor(Date.now()/1000));
  const fd=fs.openSync(out,'wx',0o600);
  const write=row=>{fs.writeFileSync(fd,JSON.stringify(row)+'\n');fs.fsyncSync(fd);};
  const events=evidence(doc,behavior,write), cleanup=[];
  try {
    const api=require('./transport.cjs').transport(f,doc.trust);
    await api.preflight();
    const owner=require('./observe.cjs').fixture(f,Object.fromEntries(['observer','reader','operator'].map(k=>[k,api.session(p[k])])),doc.trust.issuerCa);
    const browser=await require('./browser.cjs').launch(f);
    try {
      const clients=new Map();
      async function login(who,mode) {
        if(who==='agent') return require('./agent.cjs').agent(api,f,{[c.machine]:p[c.machine],[c.control]:p[c.control]});
        if(!clients.has(who)) {
          const actor={who,...p[who]};
          const client=f.case==='cli'?await require('./cli.cjs').cli(browser,api,f,actor,tool,doc.trust.baoCa,cleanup):
            await require('./web.cjs').web(browser,api,f,actor);
          clients.set(who,client);
        }
        return clients.get(who)(mode);
      }
      await require('./exercise.cjs').exercise(f,owner,login,events.mark);
    } finally {await browser.close();}
    need(doc.expires>Math.floor(Date.now()/1000));
    events.complete();
  } catch {
    write({status:'incomplete-do-not-replay'});throw Error('incomplete');
  } finally {fs.closeSync(fd);for(const erase of cleanup) erase();}
}
if(require.main===module) {
  function stop() {
    process.stderr.write('OpenBao blocked or incomplete; no credit. Do not replay.\n');
    process.exitCode=2;
  }
  // Even a late browser event or transport failure must not dump a URL or body.
  process.once('uncaughtException',()=>{stop();process.exit(2);});
  run().catch(stop);
}
module.exports={admission,project,evidence};
