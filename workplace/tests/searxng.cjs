'use strict';
const assert=require('node:assert/strict');
const {randomBytes,createHash}=require('node:crypto');
const {setTimeout:wait}=require('node:timers/promises');
const {issuer}=require('../../qualification/journey_core/browser.cjs');
const {origin,session,deniedQuery}=require('../../qualification/journeys/searxng/access.cjs');
const {formSearch,reviewResults,counts,viewport}=require('../../qualification/journeys/searxng/real-web.cjs');
const {jsonResults,term}=require('../../qualification/journeys/searxng/real-results.cjs');
const callback=require('./oauth-return.cjs');
const request=require('./client-link.cjs');
const native=require('./native.cjs')('searxng');
const realm='/realms/p0v3',protocol=realm+'/protocol/openid-connect/',client_id='p0-search-native';
let stage='private admission';
function mark(s){stage=s;console.log('Search native:',s);}

async function principal(role){
  const state=randomBytes(32).toString('base64url'),code_verifier=randomBytes(48).toString('base64url');
  const receiver=await callback(origin,issuer+realm,state);
  try{
    mark(role+' browser admission');
    const page=await session(receiver.browser,role,viewport);
    if(role==='outsider')await deniedQuery(page,term);
    mark(role+' PKCE');
    const redirect_uri=receiver.redirect_uri;
    const auth=await page.context().newPage();
    const params=new URLSearchParams({client_id,redirect_uri,response_type:'code',state,prompt:'none',
      scope:'openid profile email groups',code_challenge_method:'S256',
      code_challenge:createHash('sha256').update(code_verifier).digest('base64url')});
    await auth.goto(issuer+protocol+'auth?'+params);
    assert(receiver.code);await auth.close();
    const start=Date.now();
    const grant=await request(issuer,'POST',protocol+'token',{client_id,grant_type:'authorization_code',
      code_verifier,redirect_uri,code:receiver.code});
    assert(grant.token_type==='Bearer'&&typeof grant.access_token==='string');
    assert(Number.isInteger(grant.expires_in)&&grant.expires_in>=60&&grant.expires_in<=120);
    const token=grant.access_token;
    mark(role+' native query');
    const before=counts(),result=await native(token,term),after=counts();
    if(role==='outsider'){
      assert.equal(result.status,403);assert.deepEqual(after,before);return;
    }
    const json=jsonResults(result.result,before,after);
    mark('independent browser search');const witness=await formSearch(page);
    mark('natural access expiry');
    await wait(Math.max(0,start+125000-Date.now()));
    const baseline=counts();assert.equal((await native(token,term)).status,401);assert.deepEqual(counts(),baseline);
    await reviewResults(page,witness);
    console.log(JSON.stringify({journey:'searxng.native-search',html:witness.html,json,excluded:403,expired:401}));
  }finally{await receiver.close();}
}
async function workloadAccounts(){
  const fs=require('node:fs'),path=require('node:path');
  assert.equal(process.env.PW_SEARCH_ACCOUNTS,'disposable-v1');
  const file=path.join(process.env.PW_SITE,'search-grants');
  assert(file.startsWith('/dev/shm/p0-pw-'));
  const {parked,research}=JSON.parse(fs.readFileSync(file));fs.unlinkSync(file);
  assert(parked.sub!==research.sub&&parked.token!==research.token);
  const before=counts();
  mark('excluded application account');
  assert.equal((await native(parked.token,term)).status,403);assert.deepEqual(counts(),before);
  mark('reader application account');
  const result=await native(research.token,term);
  const witnessed=jsonResults(result.result,before,counts());
  console.log(JSON.stringify({control:'search-service-accounts',excluded:403,witnessed}));
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(process.env.PW_REVIEW_KIND,'web');
  assert.equal(issuer,'https://auth.p0.home.arpa');assert.equal(origin,'https://websearch.p0.home.arpa');
  assert.equal(term,'Debian documentation');
  if(process.env.PW_SEARCH_ACCOUNTS)await workloadAccounts();
  await principal('outsider');await principal('reader');
}
main().catch(e=>{console.error('Search native failed:',stage,e.name,String(e.stack).match(/(?:searxng|access|real-results|real-web|client-link)\.cjs:\d+/g));process.exitCode=1;});
