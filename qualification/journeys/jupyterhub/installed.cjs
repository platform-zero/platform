'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const [mode,key]=process.argv.slice(2);
const notebook=key==='jupyter-notebook.execute-notebook';
assert(notebook||key==='jupyterhub.isolate-workspace');
const home=process.env.PW_SITE;
process.env.PW_HUB_MODE='sso';
process.env.PW_CASE_ROSTER=notebook?'hub-notebook':'original';
const hub=require('./web.cjs');
const {credential,launch}=require('../../journey_core/browser.cjs');
const store=(file,data)=>fs.writeFileSync(path.join(home,file),data,{flag:'wx',mode:0o600});
async function commission(){
 assert.equal(process.env.PW_CA_FRESH,'1');
 const browser=await launch(hub.origin),actors={};
 try{
  for(const [role,name] of Object.entries(hub.roles)){
   const {user}=credential(role,'issuer');assert.equal(user,name);
   const page=await hub.home(browser,role);
   const {password,secret}=hub.states[role];assert(password&&secret);
   actors[role]={user,password,secret:secret.replace(/\s/g,'').toUpperCase()};
   await page.context().close();
  }
 }finally{await browser.close();}
 store('enrolled.json',JSON.stringify(actors));
}
async function main(){
 if(mode==='commission')return commission();
 assert.equal(mode,'returning');
 const grant=JSON.parse(fs.readFileSync(path.join(home,'grant.json'),'utf8'));
 assert.equal(grant.binding.journey,key);assert.match(grant.nonce,/^[a-f0-9]{12}$/);
 hub.bindReturning(grant);
 if(notebook){
   const stages=require('../../full_stack/failure-steps.json')['jupyter-notebook'];
   const mark=require('../../full_stack/client-stage.cjs').clientMarker('jupyter-notebook');
   await require('../jupyter-notebook/web.cjs').run(stage=>{
     const step=stages.find(([name])=>name===stage);if(step)mark(step[1]);
   },grant.nonce);
 }
 else await hub.run(grant.nonce);
 store('observed',key+'\n');
}
main().catch(()=>{process.exitCode=1;});
