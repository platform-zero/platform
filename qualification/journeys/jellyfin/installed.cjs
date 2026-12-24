'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const [mode]=process.argv.slice(2);
assert(['commission','returning'].includes(mode));
if(mode==='commission')assert(['media-web','media-phone'].includes(process.env.PW_CASE_ROSTER));
else process.env.PW_CASE_ROSTER='media-web';
const {launch,origin,context,enter,catalog,states,signOut,excluded,web}=require('./sso.cjs');
const {credential}=require('../../journey_core/browser.cjs');
function store(name,data){fs.writeFileSync(path.join(process.env.PW_SITE,name),data,{mode:0o600,flag:'wx'});}
async function main(){
  if(mode==='returning'){
    assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
    await web();assert(!process.exitCode);store('observed','jellyfin.play-resume\n');return;
  }
  assert.equal(process.env.PW_CA_FRESH,'1');
  const browser=await launch(origin),result={};
  try{
    for(const role of ['reader','outsider','nonmember']){
      if(role==='nonmember')await excluded(browser,()=>{});
      else{
        const c=await context(browser);
        try{
          const {p}=await enter(c,role);
          if(role==='reader'){
            const {asset,position}=await catalog(p);assert.equal(position,0);result.asset=asset;
          }
          await signOut(p);
        }finally{await c.close();}
      }
      const {user}=credential(role,'issuer'),{password,secret}=states[role];assert(password&&secret);
      result[role]={user,password,secret:secret.replace(/\s/g,'').toUpperCase()};
    }
  }finally{await browser.close();}
  store('enrolled.json',JSON.stringify(result));
}
main().catch(()=>{process.exitCode=1;});
