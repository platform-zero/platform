'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch,credential,origin}=require('../../journey_core/browser.cjs');
const {login}=require('./sso.cjs');
const roles={owner:'boardlead','member-a':'boardeditor','member-b':'boardviewer',outsider:'boardoutsider',nonmember:'boardexcluded'};
const key='planka.move-card',file=n=>path.join(process.env.PW_SITE,n);
const save=(n,s)=>fs.writeFileSync(file(n),s,{flag:'wx',mode:0o600});
async function main(mode){
 assert.equal(process.env.PW_BOARD_MODE,'sso');assert.equal(process.env.PW_CASE_ROSTER,'board-project-lead');
 if(mode==='commission'){
  assert.equal(process.env.PW_CA_FRESH,'1');const b=await launch(origin('planka'));
  try{
   const actors={},native={};
   for(const [role,user] of Object.entries(roles)){
    const state={},blocked=role==='nonmember';assert.equal(credential(role,'issuer').user,user);
    const actor=await login(b,role,{firstUse:state,blocked});
    if(blocked)assert.equal(actor.callback,403);
    else{
     const {status,item}=await actor.api('/users/me');assert.equal(status,200);
     assert.equal(item.username,user);assert.equal(item.role,role==='owner'?'projectOwner':'boardUser');
     assert.match(item.id,/^[1-9][0-9]*$/);native[user]=item.id;
    }
    assert(state.password&&state.secret);actors[role]={user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase()};
    await actor.c.close();
   }
   save('enrolled.json',JSON.stringify({...actors,native}));
  }finally{await b.close();}
  return;
 }
 assert.equal(mode,'returning');const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
 assert.equal(g.binding.journey,key);assert.deepEqual(g.binding.subjects,Object.keys(roles).map(r=>g[r].subject));
 for(const [role,name] of Object.entries(roles))assert.equal(g[role].user,name);
 const ids=await require('./web.cjs').main(g);assert.equal(ids.length,5);
 for(const id of ids)assert.match(id,/^[1-9][0-9]*$/);
 save('board.ids',ids.join(':'));save('observed',key+'\n');
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
