'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Drive the browser opened by SeaDroid. The app owns the polling token.
const assert=require('node:assert/strict');
const {setTimeout:pause}=require('node:timers/promises');
const {issuer,files}=require('../../journey_core/routes.cjs');
const {attach,issuerForm,drive}=require('../../journey_core/phone-tab.cjs');
const handoff=require('./phone-state.cjs');
const complete=/^\/client-sso\/[a-f0-9]{60}\/complete\/$/;
function exchange(page){
  // Require the same authorization on the committed issuer page and the
  // callback, whether the browser was attached before or after the redirect.
  let state,callback=false;
  page.on('response',response=>{
    const u=new URL(response.url()),q=u.searchParams;
    if(u.origin===files&&u.pathname==='/oauth/callback/'){
      callback=!!state&&q.getAll('state').length===1&&q.get('state')===state&&
        q.getAll('code').length===1&&!!q.get('code')&&!q.has('error')&&response.status()===302;
    }
  });
  return {
    authorize(){
      const {origin,pathname,searchParams:q}=new URL(page.url());
      assert.equal(origin,issuer);
      if(!pathname.endsWith('/openid-connect/auth'))return;
      for(const key of ['client_id','code_challenge_method','code_challenge','redirect_uri','nonce','state']){
        assert.equal(q.getAll(key).length,1);assert(q.get(key));
      }
      assert(q.get('client_id')==='seafile-web'&&q.get('code_challenge_method')==='S256'&&
             q.get('redirect_uri')===files+'/oauth/callback/');
      assert(!state||q.get('state')===state);state=q.get('state');
    },
    ready(){return !!state;},
    returned(){return callback;},
  };
}
async function run(mark){
  mark('tab-connect');
  const role=process.argv[3],enrolled=handoff.phone(role);
  const p=await attach(Number(process.argv[2]),[issuer,files],mark);
  const flow=exchange(p);
  mark('tab-issuer');
  const end=supervision.until(Date.now(),155000);
  while(Date.now()<end){
    const u=new URL(p.url());
    if(u.origin===issuer){
      if(!enrolled.submitted){mark('tab-pkce');flow.authorize();assert(flow.ready());}
      await issuerForm(p,enrolled,mark);
    }else if(u.origin===files&&complete.test(u.pathname)){
      mark('tab-callback');
      assert(flow.returned()&&enrolled.submitted&&enrolled.otpSubmitted);
      mark('tab-consent');
      const accept=p.getByRole('button',{name:'Yes',exact:true});
      await accept.waitFor();
      mark('tab-submit');
      await accept.evaluate((el,expected)=>{
        if(location.href!==expected||!el.isConnected||el.disabled||el.form?.method!=='post'||new URL(el.form.action).origin!==location.origin)
          throw Error('unexpected confirmation form');
        el.click();
      },u.href).catch(error=>{
        // A committed navigation can retire the JS context before click returns.
        // Observe the confirmation below, never click again.
        if(!String(error).includes('Execution context was destroyed'))throw error;
      });
      mark('tab-result');
      await p.getByText(/the client has logged in/i).waitFor();
      assert.equal(new URL(p.url()).origin,files);
      mark('tab-handoff');handoff.confirmed(role,enrolled);return;
    }else if(u.origin!==files)throw Error('files callback refused');
    await pause(250);
  }
  throw Error('no native client confirmation');
}
if(require.main===module)drive('seafile',run);
module.exports={exchange};
