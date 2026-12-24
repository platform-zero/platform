'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {launch,session,credential}=require('./browser.cjs');
const file=n=>path.join(process.env.PW_SITE,n);
const save=(n,s)=>fs.writeFileSync(file(n),s,{flag:'wx',mode:0o600});
async function main(mode,office=false){
  const phone=!office&&mode==='commission'&&process.env.PW_CASE_ROSTER==='files-phone';
  const key=office?'onlyoffice.coedit':'seafile.share-revoke',prefix=office?'office':phone?'phonefiles':'files';
  const roles={owner:prefix+'writer',reader:prefix+'reader',outsider:prefix+'outsider'};
  assert.equal(process.env.PW_FILES_MODE,'sso');assert.equal(process.env.PW_CASE_ROSTER,office?'office-files':phone?'files-phone':'files-web');
  if(mode==='commission'){
    assert.equal(process.env.PW_CA_FRESH,'1');const b=await launch(undefined,office),actors={};
    const mark=require('../../full_stack/client-stage.cjs').clientMarker(office?'onlyoffice':'seafile');
    try{
      for(const [role,user] of Object.entries(roles)){
        mark(office?'start':{owner:'writer-library',reader:'reader-download',outsider:'outsider-denial'}[role]);
        assert.equal(credential(role,'issuer').user,user);
        const state={},actor=await session(b,role,state,undefined,office);
        assert.equal(actor.oidc.passwordPosts,1);assert.equal(state.user,user);assert(state.password&&state.secret);
        actors[role]={user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase()};
        await actor.context.close();
      }
      save('enrolled.json',JSON.stringify(actors));
    }finally{await b.close();}
    return;
  }
  assert.equal(mode,'returning');if(!office)assert.equal(process.env.PW_SHARED_ISSUER_LOGOUT,'1');
  const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
  assert.equal(g.binding.journey,key);assert.deepEqual(g.binding.subjects,Object.keys(roles).map(r=>g[r].subject));
  for(const [role,user] of Object.entries(roles))assert.equal(g[role].user,user);
  let rid;
  if(office){
    const result=await require('../onlyoffice/web.cjs').run(g);
    assert.match(result.digest,/^[a-f0-9]{64}$/);rid=result.rid;
  }else rid=await require('./journey.cjs').run(g);
  save('library.id',rid);save('observed',key+'\n');
}
module.exports={main};
if(require.main===module)main(process.argv[2]).catch(()=>{process.exitCode=1;});
