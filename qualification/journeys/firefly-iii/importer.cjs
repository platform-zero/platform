'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Shipped importer, manual CSV only. Do not print request URLs or OAuth state.
const assert = require('node:assert/strict');
const {randomBytes} = require('node:crypto');
const {launch,origin:route} = require('../../journey_core/browser.cjs');
const {origin,issuer,login,onboard,visit,createWallet,balance,shownLink,peerDenial} = require('./web.cjs');
const importer=route('firefly-importer');
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
let stage='start';
const mark=require('../../full_stack/client-stage.cjs').clientMarker('firefly-iii');
async function consent(ledger){
  const c=ledger.context(),p=await c.newPage();p.setDefaultTimeout(supervision.limit(24000));
  assert.equal((await c.cookies(importer)).length,0);
  const flow={oidc:false,passport:false,oidcReturn:false,passportReturn:false,passwordPosts:0};
  p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;
    if(u.origin===issuer && r.method()==='POST' && new URLSearchParams(r.postData()||'').has('password'))flow.passwordPosts++;
    if(!r.isNavigationRequest() || r.method()!=='GET')return;
    const pkce=q.get('code_challenge_method')==='S256' && /^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'') && !!q.get('state') && q.get('response_type')==='code';
    if(u.origin===issuer && u.pathname==='/realms/p0v3/protocol/openid-connect/auth')flow.oidc ||= pkce && q.get('client_id')==='firefly-importer-sso' && q.get('redirect_uri')===importer+'/oauth2/callback';
    if(u.origin===origin && u.pathname==='/oauth/authorize')flow.passport ||= pkce && uuid.test(q.get('client_id')||'') && q.get('redirect_uri')===importer+'/callback';
  });
  let consentStatus;const steps=[];
  p.on('response',r=>{const u=new URL(r.url());if(r.request().isNavigationRequest() && u.origin===origin && u.pathname==='/oauth/authorize')consentStatus=r.status();
    if((u.origin===origin && u.pathname==='/oauth/authorize') || (u.origin===importer && ['/','/callback','/token','/token/validate','/api/import-flows','/api/import-flows/validate/file','/api/firefly-iii/validate','/validate/file'].includes(u.pathname))) {
      steps.push([u.pathname,r.request().method(),r.status()]);if(steps.length>20)steps.shift();
    }
    if(!r.request().isNavigationRequest()||u.origin!==importer||![302,303].includes(r.status())||!u.searchParams.has('code')||!u.searchParams.has('state'))return;
    if(u.pathname==='/oauth2/callback')flow.oidcReturn=true;
    if(u.pathname==='/callback')flow.passportReturn=true;
  });
  await p.goto(importer+'/');
  await p.waitForURL(u=>u.origin===origin&&u.pathname==='/oauth/authorize');
  try {
    await p.locator('strong').filter({hasText:/^"P0 fresh manual-file importer"$/}).waitFor();
    assert.equal(consentStatus,200);
    assert.equal(await p.locator('.card-body code').first().innerText(),importer+'/callback');
  } catch(e) {
    console.error('Consent document:',consentStatus,'OIDC request/return and Passport request:',flow.oidc,flow.oidcReturn,flow.passport);throw e;
  }
  const direct=process.env.PW_FINANCE_MODE==='direct';
  assert(flow.passport);assert.equal(flow.oidc,!direct);assert.equal(flow.oidcReturn,!direct);
  await p.getByRole('button',{name:/^authorize$/i}).click();
  const start=p.locator('a[href="'+importer+'/new-import/file"],a[href="/new-import/file"]').filter({hasText:/start/i});
  try {await start.waitFor();} catch(e) {console.error('Importer navigation:',JSON.stringify(steps));throw e;}
  assert(flow.passportReturn&&flow.passwordPosts===0);
  return {p,start};
}
async function action(p,base,job){
  await p.waitForURL(u=>u.origin===importer&&u.pathname===`/${base}/${job}`);
}
async function convert(p,job){
  const steps=[];
  const phases=new Map([[`/data-conversion/${job}/start`,'start'],[`/data-conversion/${job}/status`,'status'],[`/submit-data/${job}`,'submit']]);
  function record(request,result){const u=new URL(request.url()),phase=phases.get(u.pathname);
    if(!phase)return;steps.push([phase,u.origin===importer?'site':'other origin',request.method(),result]);if(steps.length>16)steps.shift();}
  const response=r=>record(r.request(),r.status()), failed=r=>record(r,'failed');
  p.on('response',response);p.on('requestfailed',failed);
  try {
    const next=await p.locator('#data-helper').getAttribute('data-url');
    assert.equal(next,`${importer}/submit-data/${job}`);
    // The stock conversion UI polls concurrently and may schedule the same
    // redirect twice. Wait for the destination document and its own rendered
    // controls, not a load event from the first (possibly superseded) navigation.
    await Promise.all([p.waitForResponse(r=>r.url()===next && r.request().isNavigationRequest() && r.request().method()==='GET' && r.status()===200),
      p.getByRole('button',{name:/^start job/i}).click()]);
    await p.getByText(/your converted content will be submitted/i).first().waitFor();
    assert.equal(p.url(),next);
  } catch(e){console.error('Conversion responses:',JSON.stringify(steps));throw e;}
  finally {p.off('response',response);p.off('requestfailed',failed);}
}
// The stock page can show both a completed job and a failed status poll.
// A valid ledger entry alone cannot authorize another file submission.
async function submitOnce(p,job,readback){
  const url=importer+'/submit-data/'+job;
  assert(uuid.test(job)&&p.url()===url,'unexpected importer job');
  let failed=false,starts=0,completed=false,activity=0;
  const pending=new Set();
  function endpoint(request){
    const target=request.url();
    if(target===url+'/start')return 'start';
    if(target===url+'/status')return 'status';
    if(/^\/submit-data\/[^/]+\/(start|status)\/?$/.test(new URL(target).pathname))failed=true;
  }
  function begin(request){
    const step=endpoint(request);if(!step)return;
    activity++;pending.add(request);
    if(step==='start')starts++;
    if(request.method()!==(step==='start'?'POST':'GET'))failed=true;
  }
  function lost(request){if(endpoint(request))failed=true;}
  async function response(r){
    const request=r.request(),step=endpoint(request);if(!step)return;
    try{
      if(r.status()!==200)failed=true;
      else if(step==='status'){
        const {status}=await r.json();
        if(status==='submission_done'&&starts===1&&pending.has(request))completed=true;
        if(!['waiting_to_start','submission_running','submission_done'].includes(status))failed=true;
      }
    }catch{failed=true;}
    finally{activity++;pending.delete(request);}
  }
  const done=p.getByText(/submission routine has finished/i).first();
  async function check(){
    const error=p.getByText(/the submission could not be started|AxiosError:/i).filter({visible:true});
    assert(await done.isVisible()&&await error.count()===0&&!failed&&starts===1&&completed&&
      !pending.size&&p.url()===url,'unconfirmed importer submission');
  }
  p.on('request',begin);p.on('response',response);p.on('requestfailed',lost);
  try{
    // The status poll can finish before the start response is delivered.
    const [start]=await Promise.all([
      p.waitForResponse(r=>r.url()===url+'/start'&&r.request().method()==='POST'),
      p.getByRole('button',{name:/^start job/i}).click()
    ]);
    assert(start.status()===200,'importer start refused');
    const receipt=await start.json();
    assert(receipt.identifier===job&&receipt.status==='submission_running','wrong importer receipt');
    await done.waitFor();
    // The stock UI schedules the next poll 1 s *before* processing the
    // current response. Observe the trailing polls without issuing our own.
    let quiet=false;
    for(let i=0;i<supervision.polls(8)&&!failed&&!quiet;i++){
      const previous=activity;
      await p.waitForTimeout(1250);
      quiet=previous===activity&&!pending.size;
    }
    assert(quiet,'unsettled importer submission');
    await check();
    const result=await readback();
    await check();
    return result;
  }finally{p.off('request',begin);p.off('response',response);p.off('requestfailed',lost);}
}
async function freshRead(p,note,merchant,wallet){
  await visit(p,'/transactions/withdrawal/all');
  const row=p.locator('tr').filter({has:p.getByRole('link',{name:note,exact:true})});await row.waitFor();
  assert.equal(await row.count(),1);const text=await row.innerText();assert(text.includes(merchant)&&/€\s*4\.56/.test(text));
  const tx=await shownLink(row,note,'transactions');const account=await balance(p,wallet,'95.44');return {tx,account};
}
async function run(grant=null){
  const {principal,nextLogin,starter}=require('./web.cjs');
  const state=principal(grant,'outsider'),independent=principal(grant,'owner');
  const b=await launch(origin),tag=grant?grant.tag:randomBytes(6).toString('hex');
  const wallet='Import wallet '+tag,note='CSV groceries '+tag,merchant='Garden market '+tag;
  try {
    mark('member-login');stage='member ledger';const member=await login(b,'outsider',state,{importer:true});
    if(grant)await starter(member,'Member starter '+grant.seed,grant.binding.accounts.outsider);
    else await onboard(member,'Member starter '+tag);
    await createWallet(member,wallet);
    mark('other-login');stage='independent ledger';const other=await login(b,'owner',independent,{importer:true});
    if(grant)await starter(other,'Separate '+grant.seed,grant.binding.accounts.owner);
    else await onboard(other,'Separate '+tag);
    const op=require('../../journey_core/progress.cjs').journey('firefly-iii.import-once');
    mark('member-consent');stage='member importer consent';const {p,start}=await op('consent',()=>consent(member));
    const csv=Buffer.from(`Date,Description,Amount,Merchant\n${new Date().toISOString().slice(0,10)},${note},-4.56,${merchant}\n`);
    async function upload(){
    mark('upload');stage='manual file upload';await start.click();
    await p.locator('#importable_file').setInputFiles({name:'groceries.csv',mimeType:'text/csv',buffer:csv});
    await p.getByRole('button',{name:/^next/i}).click();await p.locator('#default_account').waitFor();
    const target=new URL(p.url()),[,step,job]=target.pathname.split('/');assert.equal(target.origin,importer);assert.equal(step,'configure-import');assert(uuid.test(job));
    return job;
    }
    const job=await op('first-upload',()=>upload());
    mark('independent-consent');stage='independent importer consent';const {p:visitor}=await consent(other);
    mark('job-denial');stage='job denial';const refused=await visitor.goto(importer+'/configure-import/'+job);assert.equal(refused.status(),404);assert.equal(new URL(visitor.url()).pathname,'/configure-import/'+job);
    async function submit(job,readback){
    mark('configure');stage='configure CSV';await p.reload();await p.locator('#duplicate_detection_method').selectOption('classic');await p.locator('#default_account').selectOption({label:wallet});await p.locator('#headers').check();await p.locator('#delimiter').selectOption('comma');await p.locator('input[name=date]').fill('Y-m-d');
    for(const id of ['rules','webhooks','map_all_data']){const box=p.locator('#'+id);if(await box.count())await box.uncheck();}
    await p.getByRole('button',{name:/^submit/i}).click();await action(p,'configure-roles',job);
    mark('column-roles');stage='column roles';for(const [i,role] of ['date_transaction','description','amount','opposing-name'].entries()){
      await p.locator('#roles_'+i).selectOption(role);const map=p.locator('#do_mapping_'+i);if(await map.isVisible())await map.uncheck();}
    await p.getByRole('button',{name:/^submit/i}).click();await action(p,'data-conversion',job);
    mark('conversion');stage='convert';await convert(p,job);
    mark(job===firstJob?'submission':'duplicate');stage='submit';return submitOnce(p,job,readback);
    }
    const firstJob=job;
    const first=await op('submit',()=>submit(job,async()=>{
      const record=await freshRead(member,note,merchant,wallet);
      await require('../../journey_core/review.cjs')(p,importer);
      return record;
    }));
    stage='repeat file';await p.goto(importer+'/');const repeatJob=await op('second-upload',()=>upload());assert.notEqual(job,repeatJob);
    await op('duplicate-witness',()=>submit(repeatJob,()=>p.getByText(/duplicate/i).filter({visible:true}).first().waitFor()));
    let logoutEvidence={};
    if(process.env.PW_FINANCE_CONTROLS==='1'){
      mark('logout');stage='live importer and ledger logout';logoutEvidence=await require('./sso-controls.cjs').importerExit(p,job,first.account);
    }
    await member.context().close();mark('ledger-read');stage='fresh ledger read';const fresh=await login(b,'outsider',nextLogin(state));const {tx,account}=await freshRead(fresh,note,merchant,wallet);
    assert.deepEqual({tx,account},first);
    mark('peer-denial');stage='independent ledger denials';const peerAccount=await op('peer-denial',()=>peerDenial(other,account)),peerExpense=await peerDenial(other,tx);
    assert.deepEqual(await freshRead(fresh,note,merchant,wallet),{tx,account});
    op.finish();
    console.log(JSON.stringify({journey:'firefly-manual-import',...logoutEvidence,job,repeatJob,identicalFileSubmissions:2,matchingWithdrawals:1,wallet,note,account,tx,amount:'4.56',balance:'95.44',mode:process.env.PW_FINANCE_MODE||'sso',importerOidcS256:process.env.PW_FINANCE_MODE!=='direct',passportConsentS256:true,peerJob:refused.status(),peerAccount,peerExpense}));
  }finally{await b.close();}
}
module.exports={submitOnce,run};
if(require.main===module)run().catch(e=>{console.error('Importer failed:',stage,e.name,String(e.stack).match(/(?:importer|web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
