'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const [mode]=process.argv.slice(2);
assert(['commission','returning'].includes(mode));
if(mode==='commission')assert(['home-web','home-phone'].includes(process.env.PW_CASE_ROSTER));
else process.env.PW_CASE_ROSTER='home-web';
const {run,context,enter,roles,states,record,lamp}=require('./sso.cjs');
const {launch,home,credential}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
function store(name,data){fs.writeFileSync(path.join(process.env.PW_SITE,name),data,{mode:0o600,flag:'wx'});}
async function main(){
  if(mode==='returning'){
    await run();assert(!process.exitCode);store('observed','homeassistant.toggle-virtual\n');return;
  }
  assert.equal(process.env.PW_CA_FRESH,'1');
  const browser=await launch(home),actors={};
  try{
    for(const [role,user] of Object.entries(roles)){
      const c=await context(browser);
      try{
        const id=credential(role,'issuer');assert.equal(id.user,user);
        if(role==='outsider'&&process.env.PW_CASE_ROSTER==='home-phone'){
          const denied=await enter(c,role);
          assert.equal(await denied.evaluate(async()=>(await fetch('/api/')).status),401);
        }else if(role==='outsider'){
          const a=await accountPage(c,id,states[role],true,{role,email:mailbox(user)});
          assert.equal(a.subject,record[role].sub);await enter(c,role,{warm:true});await logout(a.page);
        }else{
          const p=await enter(c,role);await p.getByText('Hall switch',{exact:true}).first().waitFor();
          const state=await lamp(p);assert.equal(state.hall,'off');assert.equal(state.lamp,'off');
        }
        const {password,secret}=states[role];assert(password&&secret);
        actors[role]={user,password,secret:secret.replace(/\s/g,'').toUpperCase()};
      }finally{await c.close();}
    }
  }finally{await browser.close();}
  store('enrolled.json',JSON.stringify(actors));
}
main().catch(()=>{process.exitCode=1;});
