'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Use the provider's shipped device challenge/confirmation UI, not a browser
// session export. The auth browser and the independent History reader are isolated.
const assert=require('node:assert/strict');
const {createInterface}=require('node:readline');
const {launch,home,issuerStep,returningStep,issuer}=require('../../journey_core/browser.cjs');
const {context,enter,provision,lamp,transition,evidence,states,observe,roles,record,cast,hall,porch,principal,phoneReturn,resetControls}=require('./sso.cjs');
const devicePath='/auth/oidc/device', confirmPath=devicePath+'/confirm';
const emit=line=>process.stdout.write(line+'\n');
const mark=require('../../full_stack/client-stage.cjs').clientMarker('homeassistant');
// Keep this channel strictly bounded: control messages and the final receipt.
console.log=(...parts)=>console.error(...parts);

async function approve(browser,code,steps){
  assert.match(code,/^\d{6}$/);
  let c;
  try{
    const {p,seen,id}=await steps.once(2,async()=>{
      c=await context(browser);
      const p=await c.newPage();p.setDefaultTimeout(supervision.limit(16000));const seen=observe(p);
      const id=principal('reader');assert.equal(id.user,roles.reader);
      mark('device-code');
      await p.goto(home+devicePath);
      const entry=new URL(p.url());assert.equal(entry.origin,home);assert.equal(entry.pathname,devicePath);
      await p.locator('#device-code-input').fill(code);await p.locator('#device-code-continue').click();
      return {p,seen,id};
    });
    const end=supervision.until(performance.now(),90000);
    const proof=await steps.once(3,async()=>{
    mark('device-issuer');
    while(performance.now()<end){
      const u=new URL(p.url());
      if(u.origin===issuer){
        // A single password POST can outlast the ordinary 16 s locator
        // budget under emulator pressure. Wait for its frame commit, never
        // re-submit it. The challenge and OTP clocks remain independent.
        const left=Math.floor(end-performance.now());assert(left>0);
        // Infinity is a loop horizon, not a valid Playwright timeout: Node
        // clamps an overflowing timer to 1 ms. The device grant still expires
        // at the server; never request another code or repeat the login.
        p.setDefaultTimeout(supervision.limit(left));
        if(phoneReturn)await returningStep(p,id.user,states.reader);
        else await issuerStep(p,'reader',id,states.reader,home);
      }
      else if(u.origin===home&&u.pathname===confirmPath)break;
      else if(u.origin!==home)throw Error('unexpected device authorization origin');
      await new Promise(r=>setTimeout(r,250));
    }
    p.setDefaultTimeout(supervision.limit(16000));
    mark('device-callback');
    const u=new URL(p.url());assert.equal(u.origin,home);assert.equal(u.pathname,confirmPath);
    assert.equal((await p.locator('#device-confirm-code').innerText()).trim(),code);
    assert.match(await p.locator('#device-confirm-device').innerText(),/android/i);
    const w=seen();assert.deepEqual(w,{s256:true,callbackStatus:302,passwordPosts:1,nativePassword:false});
    if(phoneReturn)assert(states.reader.submitted&&states.reader.otpSubmitted);
    return w;
    });
    return await steps.once(4,async()=>{
    mark('device-submit');
    const remaining=Math.floor(end-performance.now());assert(remaining>0,'device confirmation expired');
    const [finished]=await Promise.all([
      p.waitForResponse(r=>{const u=new URL(r.url());return u.origin===home&&u.pathname===confirmPath&&r.request().method()==='POST';}),
      p.locator('#device-confirm-button').click({timeout:supervision.limit(remaining)}),
    ]);
    assert.equal(finished.status(),200);
    return {deviceS256:proof.s256,deviceConfirmed:true};
    });
  }finally{if(c)await c.close();}
}
async function main(){
  const b=await launch(home), input=createInterface({input:process.stdin});
  const lines=input[Symbol.asyncIterator]();let stage='owner setup';
  try{
    // Resident precondition, one code submission, validated issuer return,
    // one device confirmation, independent history and outsider denial.
    const steps=cast?supervision.namedProcedure('homeassistant.phone-trigger'):supervision.procedure(Array(5).fill('once'));
    const {p,before}=await steps.once(1,async()=>{
    if(!cast)await provision(b);else assert.equal(cast,'phone');
    stage='independent history reader';const c=await context(b);const p=await enter(c,cast?'owner':'reader');
    if(cast)assert.notEqual(record.owner.id,record.reader.id);
    await p.getByText('Hall switch',{exact:true}).first().waitFor();const before=await lamp(p);assert.equal(before.hall,'off');assert.equal(before.lamp,'off');
    return {p,before};
    });
    emit('READY resident');
    supervision.verified('authenticated');
    stage='device confirmation';const req=(await lines.next()).value;
    if(!/^pair \d{6}$/.test(req||''))throw Error('missing device challenge');
    const controls=await approve(b,req.slice(5),steps);emit('CONFIRMED device');
    stage='phone action';const action=(await lines.next()).value;
    if(action==='phone-uncertain'){
      // Read only in the existing observer session. No new sign-in, device
      // grant, control tap or successful journey receipt on this path.
      await transition(p,before);emit('RECORDED transition');return;
    }
    assert.equal(action,'phone-toggled');
    stage='independent recorder and denial';const e=await steps.once(5,()=>evidence(p,before));
    if(cast)await steps.once(6,async()=>{
      const outside=await context(b);try{const q=await enter(outside,'outsider');assert.equal(await q.evaluate(async()=>(await fetch('/api/')).status),401);}
      finally{await outside.close();}
    });
    if(phoneReturn)await resetControls(p,e.at);
    steps.finish();
    emit(JSON.stringify({journey:'homeassistant-companion-to-web-history',mode:'sso',...controls,webUserList:e.userList,recorded:e.at,
      trigger:hall,result:porch,transition:'off→on'}));
  }catch(e){console.error('Paired SSO failed:',stage,e.name,(e.stack||'').match(/(?:paired-sso|sso|browser|history)\.cjs:\d+/)?.[0]||'');process.exitCode=1;}
  finally{input.close();process.stdin.destroy();await b.close();}
}
main().catch(e=>{console.error('Paired SSO launch failed:',e.name);process.exitCode=1;});
