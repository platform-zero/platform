'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises'),os=require('node:os'),path=require('node:path');
const {issuer,files,hostsFor,origin,returningStep,resolverRules}=require('./browser.cjs');
const {verifyFile,readDownload,hash}=require('../journeys/seafile/readback.cjs');

test('reviewed endpoint bindings retain direct-only entry, parent access and no DNS fallback',()=>{
  assert.deepEqual(hostsFor(files,true,{PW_FILES_MODE:'direct'}),['files.datamancy.net','office.datamancy.net']);
  assert.deepEqual(hostsFor(files,true,{PW_FILES_MODE:'sso'}),['files.datamancy.net','auth.datamancy.net','office.datamancy.net']);
  assert.deepEqual(hostsFor(origin('donetick-native')),['donetick-native.p0.home.arpa']);
  assert.throws(()=>hostsFor(origin('wiki'),true));
  assert.throws(()=>hostsFor('https://files.example.invalid'));
  assert.throws(()=>resolverRules(['auth.example,MAP * x'],443));
  assert.equal(resolverRules(hostsFor(origin('prometheus')),443).at(-1),'MAP * ~NOTFOUND');
});
test('ordinary hairpin uses system resolution only with the explicit disposable domain route',()=>{
  const {networkArgs}=require('./browser.cjs');
  const settings={PW_ORDINARY_HAIRPIN:'1',PW_WEB_PORT:'443',PW_REAL_DOMAIN:'yes',PW_JOURNEY_SITE:'disposable'};
  assert.deepEqual(networkArgs(hostsFor(files),settings),['--no-proxy-server','--disable-quic']);
  for(const key of Object.keys(settings))assert.throws(()=>networkArgs(hostsFor(files),{...settings,[key]:'other'}));
  assert(networkArgs(hostsFor(files),{PW_WEB_PORT:'23456'}).at(-1).includes('127.0.0.1:23456'));
});

test('both endpoint adapters use exact reviewed labels and an alternate test zone',()=>{
  const {routesFor}=require('./routes.cjs');
  const alt=routesFor('isolated-test');
  assert.equal(alt.files,'https://files.journey.test');
  assert.equal(alt.issuer,'https://auth.journey.test');
  assert.equal(alt.origin('home-native'),'https://home-native.native.journey.test');
  assert.throws(()=>alt.host('foreign'));
  assert.throws(()=>routesFor('https://files.journey.test'));
  assert.throws(()=>alt.hostsFor(files));
});

test('fixture roles are scoped, and different capabilities do not share mail identities',()=>{
  const {fixture,mailActors,mailbox,accountEmail}=require('./fixtures.cjs');
  assert.notEqual(fixture('homeassistant','home-web').roles.reader,fixture('homeassistant','home-phone').roles.reader);
  assert.notEqual(fixture('sogo','drafts').owner,mailActors('shared').owner);
  assert.notEqual(mailActors('sso').reader,mailActors('shared').reader);
  assert.equal(accountEmail(fixture('grafana','original').outsider),'labowner@p0.invalid');
  assert.equal(mailbox(fixture('mastodon','social-phone').partner),'socialphoneposter@p0.home.arpa');
  assert.equal(mailbox(fixture('erpnext','desk-customer-writer').writer),'deskwriter@p0.home.arpa');
  assert.throws(()=>fixture('homeassistant','media-web'));
  assert.throws(()=>mailActors('unbound'));
  assert.throws(()=>mailbox('member@foreign.invalid'));
});

function pageFor(fields,userInput){
  const locator=s=>({first(){return this;},filter(){return this;},locator,
    isVisible:async()=>s.split(',').some(key=>fields.includes(key)),
    fill:async value=>userInput.push([s,value]),click:async()=>userInput.push(['submit'])});
  return {url:()=>issuer+'/realms/p0v3/login-actions/authenticate',locator,getByText:()=>locator('verify')};
}
test('returning login has no initial credential, consent, verification or setup fallback',async()=>{
  const input=[],state={password:'synthetic-returning',secret:'ABCDABCDABCDABCD'};
  for(const bad of ['#password-new','#mode-manual','#kc-totp-secret-key','#kc-oauth','verify','input[name=firstName]'])
    await assert.rejects(returningStep(pageFor([bad,'#username'],input),'member',state),/unexpected first use/);
  await assert.rejects(returningStep(pageFor(['#username'],input),'member',{}));
  await assert.rejects(returningStep({url:()=>files},'member',state));
  assert.deepEqual(input,[]);
  await returningStep(pageFor(['#username','#password'],input),'member',state);
  await returningStep(pageFor(['input[name=otp]'],input),'member',state);
  assert.deepEqual(input.slice(0,3),[['#username','member'],['#password',state.password],['submit']]);
  assert.match(input[3][1],/^\d{6}$/);assert.deepEqual(input[4],['submit']);
});

test('issuer forms cannot repeat on stale documents or after an uncertain click',async()=>{
  const {issuerStep}=require('./identity.cjs');
  const id={user:'member',password:'synthetic'};
  for(const fields of [['#username','#password'],['input[name=otp]'],['#password-new'],['#mode-manual']]){
    const input=[],page=pageFor(fields,input),state={secret:'ABCDABCDABCDABCD'};
    const step=()=>issuerStep(page,'owner',id,state,files);
    await step();const n=input.length;assert(n>0);
    await assert.rejects(step(),/already submitted/);assert.equal(input.length,n);
  }
  const input=[],page=pageFor(['#username','#password'],input);
  const locate=page.locator;
  page.locator=s=>s!=='form'?locate(s):{filter(){return this;},locator(){return this;},first(){return this;},
    click(){input.push(['uncertain']);throw Error('disconnected');}};
  const step=()=>issuerStep(page,'owner',id,{},files);
  await assert.rejects(step(),/disconnected/);
  await assert.rejects(step(),/already submitted/);
  assert.equal(input.length,3);
  await returningStep(pageFor(['#username','#password'],input),id.user,{password:'changed',secret:'ABCDABCDABCDABCD'});
  assert.equal(input.length,6);
});

test('a returning owner cannot resubmit a rejected password or OTP',async()=>{
  const input=[],state={password:'synthetic',secret:'ABCDABCDABCDABCD',singleLogin:true};
  for(const fields of [['#username','#password'],['input[name=otp]']]){
    const page=pageFor(fields,input);
    await returningStep(page,'labowner',state);
    const count=input.length;
    await assert.rejects(returningStep(page,'labowner',state),/already submitted/);
    assert.equal(input.length,count);
  }
});

test('shared Files/Office byte witness is repeatable, checks the exact file and always discards the download',async()=>{
  const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'dry-file-'));
  const filename='sample.txt',file=path.join(tmp,filename),data=Buffer.from('non-secret proof');
  let downloads=0,deletes=0;
  const row={or(){return this;},getByLabel(){return this;},locator(){return this;},filter(){return this;},first(){return this;},
    hover(){},waitFor(){},isVisible:()=>true,click(){}};
  const p={url:()=>files+'/library/example/',getByRole:()=>row,locator:()=>row,async waitForEvent(kind){
    assert.equal(kind,'download');downloads++;
    return {suggestedFilename:()=>filename,path:()=>file,delete(){deletes++;}};
  }};
  try{
    await fs.writeFile(file,data);
    await verifyFile(p,filename,data);
    for(let i=0;i<2;i++)assert.equal(await verifyFile(p,filename,hash(data)),hash(data));
    assert.equal((await readDownload(p,filename,f=>fs.readFile(f,'utf8'))).observation,data.toString());
    await assert.rejects(verifyFile(p,filename,'0'.repeat(64)),/digest/);
    await assert.rejects(readDownload(p,filename,()=>{throw Error('parser');}),/parser/);
    await assert.rejects(readDownload({...p,url:()=>issuer},filename));
    assert.equal(downloads,6);assert.equal(deletes,downloads);
  }finally{await fs.rm(tmp,{recursive:true,force:true});}
});
