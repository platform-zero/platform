'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const [mode]=process.argv.slice(2),home=process.env.PW_SITE;
assert(['commission','returning'].includes(mode));
process.env.PW_CASE_ROSTER='qbt-terminal';
const {run}=require('./sso.cjs');
const {credential}=require('../../journey_core/browser.cjs');
function store(name,data){fs.writeFileSync(path.join(home,name),data,{mode:0o600,flag:'wx'});}
async function main(){
  if(mode==='commission'){
    assert.equal(process.env.PW_CA_FRESH,'1');
    const states=await run(null,{privateFixture:true});const actors={};
    for(const role of ['owner','outsider']){
      const {password,secret}=states[role];assert(password&&secret);
      actors[role]={user:credential(role,'issuer').user,password,secret:secret.replace(/\s/g,'').toUpperCase()};
    }
    store('enrolled.json',JSON.stringify(actors));return;
  }
  const grant=JSON.parse(fs.readFileSync(path.join(home,'grant.json'),'utf8'));
  assert.equal(grant.operation,'isolated-tags-once');
  await run(grant);store('observed','qbittorrent.manage-tags\n');
}
main().catch(()=>{process.exitCode=1;});
