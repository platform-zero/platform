'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch,origin,issuer,credential}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const file=n=>path.join(process.env.PW_SITE,n),key='erpnext.create-customer';
const save=(n,data)=>fs.writeFileSync(file(n),data,{flag:'wx',mode:0o600});
const names={owner:'deskwriter',outsider:'deskvisitor'};
async function main(mode){
 assert.equal(process.env.PW_CASE_ROSTER,'desk-customer-writer');assert.equal(process.env.ERP_SUITE,'erpnext-sso');
 if(mode==='commission'){
  assert.equal(process.env.PW_CA_FRESH,'1');
  const browser=await launch(origin('erp')),actors={};
  try{
   for(const [role,user] of Object.entries(names)){
    const id=credential(role,'issuer'),state={};assert.equal(id.user,user);
    if(role==='owner'){
     const c=await browser.newContext({serviceWorkers:'block'});
     await c.route('**/*',r=>new URL(r.request().url()).origin===issuer?r.continue():r.abort());
     const account=await accountPage(c,id,state,true,{role,email:mailbox(user)});
     actors[role]={subject:account.subject};await logout(account.page);await c.close();
    }else{
     const p=await require('./sso.cjs').actor(browser,role,null,state);
     await p.context().close();
    }
    assert(state.password&&state.secret);
    actors[role]={...actors[role],user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase()};
   }
  }finally{await browser.close();}
  save('enrolled.json',JSON.stringify(actors));return;
 }
 assert.equal(mode,'returning');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));assert.equal(g.binding.journey,key);
 assert.deepEqual(g.binding.subjects,[g.owner.subject,g.outsider.subject]);
 for(const [role,user] of Object.entries(names))assert.equal(g[role].user,user);
 save('erp-owner-name',mailbox(names.owner)+'\n');
 await require('./web.cjs').run({...g,journey:key});save('observed',key+'\n');
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
