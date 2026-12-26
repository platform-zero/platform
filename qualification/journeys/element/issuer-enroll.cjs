'use strict';
// First-use identity enrollment only. Do not create a second Matrix device for the phone user.
const fs=require('node:fs'),path=require('node:path');
const {launch,chat,credential,issuerStep,issuer:origin}=require('../../journey_core/browser.cjs');
async function enroll(){const browser=await launch(chat);try{
  const ctx=await browser.newContext(),p=await ctx.newPage(),role='member-b',id=credential(role,'issuer'),state={};
  await p.goto(origin+'/realms/p0v3/account/');
  const supervision=require('../../journey_core/progress.cjs');
  let started=false;
  for(let i=0;i<supervision.polls(240);i++){
    const u=new URL(p.url());if(u.origin!==origin)throw Error('unexpected identity origin');
    if(u.pathname.startsWith('/realms/p0v3/account')&&state.password&&state.secret){
      fs.writeFileSync(path.join(process.env.PW_SITE,'phone-issuer'),JSON.stringify({user:id.user,password:state.password,secret:state.secret,last:state.lastCode}),{mode:0o600,flag:'wx'});return;
    }
    if(!started&&await p.getByRole('button',{name:'Sign in',exact:true}).isVisible()&&!await p.locator('#username').isVisible()){
      started=true;await p.getByRole('button',{name:'Sign in',exact:true}).click();
    }
    else await issuerStep(p,role,id,state,chat);
    await p.waitForTimeout(250);
  }throw Error('issuer enrollment timed out');
}finally{await browser.close();}}
enroll().catch(e=>{console.error('Phone identity enrollment failed',e.name);process.exitCode=1;});
