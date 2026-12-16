'use strict';
const assert=require('node:assert/strict');
const {randomBytes,randomInt}=require('node:crypto');
const {launch}=require('../../qualification/journey_core/browser.cjs');
const {origin,home,start,stop,denySpawn,roles,controlsReady}=require('../../qualification/journeys/jupyterhub/web.cjs');
const {reopen}=require('../../qualification/journeys/jupyter-notebook/readback.cjs');
const native=require('./native.cjs')('jupyterhub');
let stage='admission';
const worker=roles['member-a'];
function mark(s){stage=s;console.log('Hub native:',s);}
async function issue(page){
  const note='review-'+randomBytes(8).toString('hex');
  await page.goto(origin+'/hub/token');
  await controlsReady(page);
  await page.locator('#token-note').fill(note);
  const expiry=page.locator('#token-expiration-seconds');
  const seconds=await expiry.evaluate(select=>Array.from(select.options).map(x=>Number(x.value))
    .filter(n=>n>=600&&n<=86400).sort((a,b)=>a-b)[0]);
  assert(seconds);await expiry.selectOption(String(seconds));
  await page.locator('#token-scopes').fill(`access:servers!server=${worker}/ read:users:name!user=${worker}`);
  await page.locator('#request-token-form button[type=submit]').click();
  const result=page.locator('#token-result');await result.waitFor();
  const token=await result.innerText();assert(token.length>=20);
  await page.goto(origin+'/hub/token');
  await controlsReady(page);
  return {token,note};
}
async function revoke(page,grant){
  const row=page.locator('#api-tokens-table .token-row').filter({hasText:grant.note});
  await row.waitFor();assert.equal(await row.count(),1);
  const id=await row.getAttribute('data-token-id');assert.match(id,/^a\d+$/);
  const [ack]=await Promise.all([page.waitForResponse(r=>r.request().method()==='DELETE'&&
    new URL(r.url()).pathname===`/hub/api/users/${worker}/tokens/${id}`),row.locator('.revoke-token-btn').click()]);
  assert.equal(ack.status(),204);await row.waitFor({state:'detached'});
  const refused=await native(grant.token,'whoami');assert([401,403].includes(refused.status));return refused.status;
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(process.env.PW_HUB_MODE,'sso');
  assert.equal(origin,'https://notebooks.p0.home.arpa');
  const b=await launch(origin);
  try{
    mark('worker login');const p=await home(b,'member-a');await start(p,worker);
    const settings=await p.context().newPage();
    mark('scoped personal grant');const first=await issue(settings);
    mark('native identity');assert.equal((await native(first.token,'whoami')).result.name,worker);
    const label='field-'+randomBytes(5).toString('hex'),x=randomInt(17,94),y=randomInt(17,94);
    const source=`print("${label}:", ${x} * ${y})`,expected=`${label}: ${x*y}`;
    mark('one native execution');const result=await native(first.token,'execute',{code:source});
    assert.equal(result.result.executionCount,1);const name=result.result.path;
    assert.match(name,/^Untitled[0-9]*\.ipynb$/);
    const {fresh}=await reopen(p,{worker,name,source,expected,withoutKernel:true},mark);
    mark('renew and revoke');const next=await issue(settings);assert(next.token!==first.token);
    const denied=await revoke(settings,first);assert.equal((await native(next.token,'whoami')).result.name,worker);
    assert.equal(await revoke(settings,next),denied);await settings.close();
    mark('unallocated user');const outsider=await home(b,'outsider');await denySpawn(outsider);
    mark('stop worker');await stop(await fresh.context().newPage());
    console.log(JSON.stringify({journey:'jupyterhub.native-cell',persisted:true,executions:1,revoked:denied,unallocated:403}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Notebook native failed:',stage,e.name,String(e.stack).match(/(?:jupyterhub|web|readback)\.cjs:\d+/g));process.exitCode=1;});
