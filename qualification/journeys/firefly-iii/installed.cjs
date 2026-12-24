'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch,issuer,credential}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const {origin,login,onboard,starter}=require('./web.cjs');
const file=n=>path.join(process.env.PW_SITE,n);
const mark=require('../../full_stack/client-stage.cjs').clientMarker('firefly-iii');
const save=(n,s)=>fs.writeFileSync(file(n),s,{flag:'wx',mode:0o600});
const importer=process.env.PW_CASE_ROSTER==='finance-importer';
const key='firefly-iii.'+(importer?'import-once':'record-expense');
const names=importer?{owner:'importwriter',outsider:'importpeer'}:{owner:'ledgerwriter',outsider:'ledgerpeer',nonmember:'ledgerdenied'};
async function commission(){
 assert.equal(process.env.PW_CA_FRESH,'1');
 const seed=require('node:crypto').randomBytes(6).toString('hex');
 const actors={seed,accounts:{}},b=await launch(origin);
 try{
  for(const [role,user] of Object.entries(names)){
   const state={},id=credential(role,'issuer');assert.equal(id.user,user);
   if(role==='nonmember'){
    mark('excluded-member');
    const c=await b.newContext({serviceWorkers:'block'});
    await c.route('**/*',r=>new URL(r.request().url()).origin===issuer?r.continue():r.abort());
    const a=await accountPage(c,id,state,true,{role,email:mailbox(user)});
    actors[role]={subject:a.subject};await logout(a.page);await c.close();
   }else{
    mark(role==='owner'?'owner-signin':'peer-signin');
    const p=await login(b,role,state);
    mark(role==='owner'?'owner-first-use':'peer-first-use');
    const label=(importer?(role==='owner'?'Separate ':'Member starter '):(role==='owner'?'Starter ':'Separate '))+seed;
    await onboard(p,label);actors.accounts[role]=await starter(p,label);await p.context().close();
   }
   assert(state.password&&state.secret);
   actors[role]={...actors[role],user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase()};
  }
 }finally{await b.close();}
 save('enrolled.json',JSON.stringify(actors));
}
async function main(mode){
 assert(['finance-importer','original'].includes(process.env.PW_CASE_ROSTER));
 assert.equal(process.env.PW_FINANCE_MODE,'sso');assert.equal(process.env.PW_FINANCE_CONTROLS,'1');
 mark('start');if(mode==='commission')return commission();
 assert.equal(mode,'returning');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));assert.equal(g.binding.journey,key);
 const {seed,subjects}=g.binding;assert.match(seed,/^[a-f0-9]{12}$/);assert.notEqual(g.tag,seed);
 assert.deepEqual(subjects,Object.keys(names).map(r=>g[r].subject));
 for(const [role,user] of Object.entries(names))assert.equal(g[role].user,user);
 if(!importer)save('finance-sub',subjects[0]+'\n');
 await require(importer?'./importer.cjs':'./web.cjs').run({...g,seed});
 save('observed',key+'\n');
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
