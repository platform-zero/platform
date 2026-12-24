'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch}=require('../../qualification/journey_core/browser.cjs');
const {wiki,signIn,publish,save,denied}=require('../../qualification/journeys/wikijs/web-v3.cjs');
const {content,readRevision,pageAddress,verifyAuthors}=require('../../qualification/journeys/wikijs/readback.cjs');
const native=require('./native.cjs')('wikijs');
let stage='admission';
function mark(s){stage=s;console.log('Wiki native:',s);}
async function profile(page,method,id,fields){
  assert.equal(new URL(page.url()).origin,wiki);
  if(id)assert.match(id,/^[a-f0-9-]{36}$/);
  return page.evaluate(async({method,id,fields})=>{
    const res=await fetch('/_api/users/profile/tokens'+(id?'/'+id:''),{method,cache:'no-store',redirect:'error',
      headers:fields?{'Content-Type':'application/json'}:{},body:fields?JSON.stringify(fields):undefined});
    if(!res.ok)throw Error('token request failed');return res.json();
  },{method,id,fields});
}
async function issue(page,scope){
  const name='Handbook '+randomBytes(6).toString('hex');
  const result=await profile(page,'POST',null,{name,expiration:'7d',scopes:[scope]});
  assert(result.ok&&result.id&&result.token);
  const list=await profile(page,'GET');
  const entries=list.tokens.filter(t=>t.id===result.id&&t.name===name);
  assert.equal(entries.length,1);assert.deepEqual(entries[0].scopes,[scope]);return result;
}
async function revoke(page,grant,site,query){
  assert((await profile(page,'DELETE',grant.id)).ok);
  assert(!(await profile(page,'GET')).tokens.some(t=>t.id===grant.id));
  assert([401,403].includes((await native(grant.token,'search',site,query)).status));
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(process.env.PW_WIKI_MODE,'sso');
  const browser=await launch(wiki);
  const nonce=randomBytes(6).toString('hex'),slug='handbook/field-'+nonce,title='Field guide '+nonce;
  const body='Original instructions '+nonce+'.',revised='Revised instructions '+nonce+'.';
  try{
    mark('owner SSO');const a=await signIn(browser,'member-a');
    const home=await publish(a.page,'home','Handbook home','Find a handbook page using search.');
    const site=home.site;mark('personal API admission');assert.equal((await profile(a.page,'GET')).isApiEnabled,true);
    const grant=await issue(a.page,'pages:write');
    mark('publish one private handbook page');
    const result=await native({token:grant.token,publishSite:site},'publish',site,{path:slug,title,content:body});
    assert(result.result.ok);const row=result.result.page;
    assert.equal(row.path,slug);assert.equal(row.title,title);assert.match(row.id,/^[a-f0-9-]{36}$/);
    mark('independent editor');const b=await signIn(browser,'member-b');assert.notEqual(a.user.id,b.user.id);
    await b.page.goto(home.href);mark('search by title');
    await b.page.goto(wiki+'/_search?q='+encodeURIComponent(title));
    await b.page.locator('.layout-search-results').getByText(title,{exact:true}).click();
    mark('rendered article');await content(b.page,body).waitFor();const url=pageAddress(b.page.url(),slug);
    mark('human revision');await b.page.goto(wiki+'/_edit'+url.pathname);await save(b.page,revised);
    await content(b.page,revised).waitFor();await readRevision(a.page,{href:url.href,slug,text:revised});
    await require('../../qualification/journey_core/review.cjs')(a.page,wiki);
    mark('history');await verifyAuthors(a.page,['handbookalice','handbookbob']);
    mark('reader replacement');const next=await issue(a.page,'pages:read');
    assert.notEqual(next.id,grant.id);await revoke(a.page,grant,site,title);
    assert((await native(next.token,'search',site,title)).result);
    mark('revocation');await revoke(a.page,next,site,title);
    mark('excluded account');const other=await signIn(browser,'nonmember');
    const refusal=await denied(other.page,url.href,revised,site,slug);
    console.log(JSON.stringify({journey:'wikijs.native-page',history:true,excluded:refusal,revoked:true}));
  }finally{await browser.close();}
}
main().catch(e=>{
  console.error('Wiki native failed:',stage,e.name,String(e.stack).match(/(?:wikijs|web-v3|readback)\.cjs:\d+/g));
  const index=['admission','owner SSO','personal API admission','publish one private handbook page',
    'independent editor','search by title','rendered article','human revision','history','reader replacement',
    'revocation','excluded account'].indexOf(stage);
  process.exitCode=process.env.P0_NATIVE_LANE_FD&&index>=0?40+index:1;
});
