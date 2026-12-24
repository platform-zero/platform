'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch}=require('../../journey_core/browser.cjs');
const ui=require('../sogo/mail-ui.cjs');
const key='mailserver.local-delivery',names={owner:'sogosender',reader:'sogoreceiver',outsider:'sogoother',nonmember:'sogopostdenied'};
const file=n=>path.join(process.env.PW_SITE,n);
const save=(n,s)=>fs.writeFileSync(file(n),s,{flag:'wx',mode:0o600});
const mark=require('../../full_stack/client-stage.cjs').clientMarker('mailserver');
async function main(mode){
 assert.equal(process.env.PW_SOGO_MODE,'sso');assert.equal(process.env.PW_SOGO_DELIVERY,'shared');
 assert.match(fs.readFileSync(file('envelope-result'),'ascii'),/^local=250 relay=5\d\d\n$/);
 if(mode==='commission'){
  assert.equal(process.env.PW_CA_FRESH,'1');
  const browser=await launch(ui.origin);
  try{
   for(const role of Object.keys(names)){
    mark(role+'-signin');const p=await ui.login(browser,role);
    if(role==='owner')await p.getByText('Sent',{exact:true}).first().click();
    await p.context().close();
   }
   const actors=ui.enrolled();
   for(const [role,name] of Object.entries(names))assert.equal(actors[role].user,name);
   save('enrolled.json',JSON.stringify(actors));
  }finally{await browser.close();}
  return;
 }
 assert.equal(mode,'returning');const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
 assert.equal(g.binding.journey,key);assert.match(g.tag,/^[a-f0-9]{12}$/);
 assert.deepEqual(g.binding.subjects,Object.keys(names).map(r=>g[r].subject));
 for(const [role,name] of Object.entries(names))assert.equal(g[role].user,name);
 ui.returning(g);mark('compose');const ids=await require('./web.cjs').run('ca00'+g.tag);
 assert.equal(ids.length,2);for(const id of ids)assert.match(id,/^[1-9][0-9]{0,9}$/);
 save('mail.uids',ids.join(':'));save('observed',key+'\n');
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
