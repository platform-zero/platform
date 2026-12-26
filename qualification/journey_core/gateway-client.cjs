'use strict';
// No first-use fallback. Fresh is an explicit, disposable two-pass exercise;
// the installed path never receives an initial password or private mailbox.
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {login,returningLogin,finishRead,readEntry}=require('./gateway.cjs');
const corpus='searxng.search-local';
const identity='keycloak.return-to-consumer';
const drivers={
  [identity]:()=>require('../journeys/keycloak/web.cjs'),
  'prometheus.query-window':()=>require('../journeys/prometheus/web.cjs'),
  'node-exporter.scrape-exporter':()=>require('../journeys/node-exporter/web.cjs'),
  [corpus]:()=>require('../journeys/searxng/web.cjs'),
};
const phases=require('./gateway-steps.json');
let phase='fresh-launch';
async function main(){
  const [mode,id]=process.argv.splice(2,2);
  assert(Object.hasOwn(drivers,id));
  // Capture only the private marker path before dropping PW_SITE on return.
  const record=require('../full_stack/client-stage.cjs').clientMarker(id.split('.')[0]);
  let grant,completed=0,pass=mode==='returning'?'returning':'fresh';
  const mark=step=>{
    phase=step==='receipt'?step:pass+'-'+step;
    assert(phases.includes(phase));record(phase);
  };
  mark('launch');
  const driver=drivers[id](),home=process.env.PW_SITE;
  const op=mode==='fresh'&&['prometheus.query-window','node-exporter.scrape-exporter'].includes(id)
    ?require('./progress.cjs').journey(id):(_,fn)=>fn();
  const witness=async(...pages)=>{mark('logout');await op(pass+'-logout',()=>finishRead(id,...pages));completed++;mark('close');};
  // Keep the original SearXNG reader handoff. Only the grant role is
  // normalized, never the login name or the mailbox used at enrollment.
  const run=signin=>id===identity?driver.gatewayRun(signin,witness):driver.run(id===corpus?(browser,role)=>{
    assert(['reader','outsider'].includes(role));
    return signin(browser,readEntry(id),role==='reader'?'owner':'outsider',role==='outsider');
  }:signin,witness,mark,op.finish?{op,pass}:null);
  const observe=signin=>async(...args)=>{
    const owner=args[2]==='owner';
    mark(owner?'operator':'outsider');
    const page=await op(pass+(owner?'-operator':'-outsider'),()=>signin(...args));
    mark(owner?'read':'denial');
    return page;
  };
  const fullCorpus=mode==='commission-full-corpus';
  assert(!fullCorpus||id===corpus);
  const enrolling=mode==='commission'||fullCorpus;
  if(mode==='fresh'||enrolling||mode==='development'){
    assert.equal(process.env.PW_CA_FRESH,'1');
    assert(id!==corpus||enrolling);
    grant={journey:id};
    await run(observe(async(browser,entry,role,excluded=false)=>{
      assert(!Object.hasOwn(grant,role));
      const state={},actor=id===corpus&&!excluded?'reader':role;
      if(id===identity&&!excluded){
        const account=require('./identity.cjs').credential(actor,'issuer');
        assert.equal(account.user,'identityoperator');
        const page=await driver.gatewayRead(browser,account,state,true);
        grant[role]={user:account.user,password:state.password,secret:state.secret,subject:state.subject};
        return page;
      }
      const page=id===corpus?await require('../journeys/searxng/access.cjs').session(browser,actor,undefined,state)
        :await login(browser,entry,role,excluded,state);
      const {user}=require('./identity.cjs').credential(actor,'issuer');
      grant[role]={user,password:state.password,secret:state.secret,lastCode:state.lastCode};
      return page;
    }));
    if(enrolling){
      // Disposable full-site diagnostic only. Never export the original owner,
      // a mailbox credential, or an OTP. The root supervisor validates again.
      assert.equal(completed,1);
      delete grant.journey;
      const prefix=id===identity?'identity':id==='prometheus.query-window'?'metrics':'exporter';
      const names=fullCorpus?['searchreader','searchvisitor']:
        id===corpus?['cacorpusreader','cacorpusdenied']:[prefix+'operator',prefix+'denied'];
      for(const [role,user] of [['owner',names[0]],['outsider',names[1]]]){
        assert.equal(grant[role].user,user);
        grant[role].secret=grant[role].secret.replace(/\s/g,'').toUpperCase();
        delete grant[role].lastCode;
      }
      fs.writeFileSync(path.join(home,'enrolled.json'),JSON.stringify(grant),{flag:'wx',mode:0o600});
      return;
    }
    delete process.env.PW_MAIL_PORT;
    delete process.env.PW_SITE;
  }else{
    assert.equal(mode,'returning');
    grant=JSON.parse(fs.readFileSync(path.join(home,'grant.json'),'utf8'));
  }
  assert.equal(grant.journey,id);
  pass='returning';mark('launch');
  const signin=returningLogin(grant);
  await run(observe((browser,entry,role,excluded=false)=>{
    if(id!==identity||excluded)return signin(browser,entry,role,excluded);
    assert.equal(role,'owner');assert.equal(entry,readEntry(id));
    const {password,secret}=grant.owner;
    return driver.gatewayRead(browser,grant.owner,{password,secret,singleLogin:true},false);
  }));
  mark('receipt');
  assert.equal(completed,mode==='returning'?1:2);op.finish?.();
  if(mode==='development'){
    // Only the disposable handoff directory, after both logouts. Never
    // install this grant, re-open the mailbox, or continue after failure.
    fs.writeFileSync(path.join(home,'dev-read'),JSON.stringify(grant),{flag:'wx',mode:0o600});
  }
  fs.writeFileSync(path.join(home,'observed'),id+'\nprovider.keycloak-auth-gateway\n',{flag:'wx',mode:0o600});
}
main().catch(()=>{const index=phases.indexOf(phase);process.exitCode=index<0?1:40+index;});
