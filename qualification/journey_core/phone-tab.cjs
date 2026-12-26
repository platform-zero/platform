'use strict';
const supervision=require('./progress.cjs');

// Only the native app opens the tab. No browser launch, navigation or credential retry.
const assert=require('node:assert/strict');
const {setTimeout:pause}=require('node:timers/promises');
const {connectPhoneTab,returningStep,issuer}=require('./browser.cjs');
const {secureTab}=require('./tab-security.cjs');
const stages=require('./tab-stages.json');
const verifiedIssuer=new WeakSet();
const connections=new Set();

async function attach(port,origins,mark){
  mark('tab-transport');
  const browser=await connectPhoneTab(port);
  connections.add(browser);
  mark('tab-authority');
  const deadline=supervision.until(performance.now(),18000);
  while(performance.now()<deadline){
    const tabs=browser.contexts().flatMap(c=>c.pages()).filter(p=>origins.includes(new URL(p.url()).origin));
    if(!tabs.length){await pause(250);continue;}
    assert.equal(tabs.length,1);
    const [page]=tabs,origin=new URL(page.url()).origin;
    assert(origins.includes(origin));
    page.setDefaultTimeout(supervision.limit(12000));
    await secureTab(page,origin,mark);
    if(origin===issuer)verifiedIssuer.add(page);
    mark('tab-authority');
    return page;
  }
  throw Error('Missing application tab');
}

// A DOM click returns before the navigation commits. Wait for the *next*
// visible form; never issue the same action twice on a slow or stale tree.
async function issuerForm(page,state,mark){
  assert.equal(new URL(page.url()).origin,issuer);
  if(state.otpSubmitted)return;
  const otp=!!state.submitted;
  if(!await page.locator(otp?'input[name=otp]':'#username').isVisible())return;
  // SeaDroid and Mastodon can initially open a product page. Its TLS
  // response cannot attest to the issuer reached through a later redirect.
  if(!otp&&!verifiedIssuer.has(page)){
    await secureTab(page,issuer,mark);
    verifiedIssuer.add(page);
  }
  mark(otp?'tab-otp':'tab-password');
  state.singleLogin=true;
  await returningStep(page,state.user,state,{androidDom:true});
  assert(otp?state.otpSubmitted:state.submitted);
  if(otp)mark('tab-redirect');
}

function drive(app,run){
  const allowed=[...stages.common,...stages.tls,...stages[app]];
  let phase;
  const mark=label=>{assert(allowed.includes(label));phase=label;};
  // For connectOverCDP the pinned driver closes its transport, not the
  // native browser. Drain context events before sealing the process.
  async function finish(code){
    for(const browser of connections){
      try{await browser.close();}catch{code=code||1;}
    }
    process.exit(code);
  }
  run(mark).then(()=>finish(0),()=>{
    const index=allowed.indexOf(phase);
    return finish(index<0?1:stages.base+index);
  });
}
module.exports={attach,issuerForm,drive};
