'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const file=n=>path.join(process.env.PW_SITE,n);
const save=(n,s)=>fs.writeFileSync(file(n),s,{flag:'wx',mode:0o600});
const phone=process.env.PW_CASE_ROSTER==='social-phone';
const names=phone?{owner:'socialphonereceiver',reader:'socialphoneposter',outsider:'socialphonevisitor'}:{owner:'socialwriter',reader:'labreader',outsider:'labvisitor',nonmember:'socialexcluded'};
const key='mastodon.private-mention';
async function main(mode){
 assert.equal(process.env.PW_CASE_ROSTER,phone?'social-phone':'social-web');assert.equal(process.env.PW_SOCIAL_MODE,'sso');
 if(mode==='commission'){
  const actors=await require('./web.cjs').commission(names);
  save('enrolled.json',JSON.stringify(actors));return;
 }
 assert(!phone);assert.equal(mode,'returning');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));assert.equal(g.binding.journey,key);
 assert.deepEqual(g.binding.subjects,Object.keys(names).map(r=>g[r].subject));
 for(const [role,user] of Object.entries(names)){
  assert.equal(g[role].user,user);
  if(role!=='nonmember')assert.equal(g.binding.native[user].sub,g[role].subject);
 }
 save('social-bindings',JSON.stringify(g.binding.native));
 await require('./web.cjs').returning(g);save('observed',key+'\n');
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
