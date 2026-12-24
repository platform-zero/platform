'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {launch,origin,credential,issuer}=require('../../journey_core/browser.cjs');
const {accountPage,logout,clientLogout}=require('../keycloak/web.cjs');
const {login}=require('../../journey_core/gateway.cjs');
const {mailbox}=require('../../journey_core/fixtures.cjs');
const site=origin('donetick');
const file=name=>path.join(process.env.PW_SITE,name);
const cast={owner:'tasklead',reader:'taskdoer',outsider:'taskvisitor'};
async function commission(){
  assert.equal(process.env.PW_CA_FRESH,'1');
  const mark=require('../../full_stack/client-stage.cjs').clientMarker('donetick');
  mark('launch');
  const browser=await launch(site),actors={};
  try{
    for(const [role,user] of Object.entries(cast)){
      mark(role+'-entrance');
      const id=credential(role,'issuer'),state={};assert.equal(id.user,user);
      if(role!=='owner'){
        // Only the lead has account-console access. The visitor must pass
        // the gateway; the application, not the gateway, denies the task.
        const page=await login(browser,site+'/login',role,false,state);
        try{
          await page.getByRole('button',{name:/site account/i}).waitFor();
          await clientLogout(page.context(),'p0v3-edge');
          actors[role]={user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase()};
        }finally{await page.context().close();}
        continue;
      }
      const c=await browser.newContext({serviceWorkers:'block'});
      try{
        await c.route('**/*',r=>new URL(r.request().url()).origin===issuer?r.continue():r.abort());
        const account=await accountPage(c,id,state,true,{role,email:mailbox(user)});
        await logout(account.page);
        actors[role]={user,password:state.password,secret:state.secret.replace(/\s/g,'').toUpperCase(),subject:account.subject};
      }finally{await c.close();}
    }
  }finally{await browser.close();}
  fs.writeFileSync(file('enrolled.json'),JSON.stringify(actors),{mode:0o600,flag:'wx'});
}
async function main(mode){
  if(mode==='commission'){
    assert.equal(process.env.PW_CASE_ROSTER,'chore-circle-lead');
    return commission();
  }
  assert.equal(mode,'returning');assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
  process.env.PW_CASE_ROSTER='chore-circle-lead';
  const grant=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
  assert.equal(grant.binding.journey,'donetick.complete-task');
  for(const [role,user] of Object.entries(cast)){
    assert.equal(grant[role].user,user);assert.equal(grant[role].subject,grant.binding.subjects[user]);
  }
  await require('./web.cjs').journey({site,sso:require('./sso.cjs'),grant:{...grant,journey:grant.binding.journey}}).web();
  fs.writeFileSync(file('observed'),'donetick.complete-task\n',{mode:0o600,flag:'wx'});
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
