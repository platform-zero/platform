'use strict';
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const social=require('../../qualification/journeys/mastodon/web.cjs');
const {origin,login,receive,exclude}=social;
const reverse=!!process.env.P0_NATIVE_LANE_FD;
const [principal,partner]=reverse?[social.partner,social.principal]:[social.principal,social.partner];
const request=require('./client-link.cjs');
const callback=require('./oauth-return.cjs');
const native=require('./native.cjs')('mastodon');
const scope='read:accounts write:statuses';
const random=()=>crypto.randomBytes(32).toString('base64url');
let stage='admission';
function mark(s){stage=s;console.log('Mastodon native:',s);}
async function issue(page,redirect_uri,state){
  mark('native registration');
  const name='Private review '+crypto.randomBytes(6).toString('hex');
  const {client_id,client_secret}=await request(origin,'POST','/api/v1/apps',{client_name:name,redirect_uris:redirect_uri,scopes:scope});
  assert(client_id&&client_secret);
  const code_verifier=random(),code_challenge=crypto.createHash('sha256').update(code_verifier).digest('base64url');
  const query=new URLSearchParams({response_type:'code',client_id,redirect_uri,state,scope,code_challenge,code_challenge_method:'S256'});
  await page.context().route(redirect_uri+'?*',r=>{
    const u=new URL(r.request().url());
    return u.origin+u.pathname===redirect_uri&&u.searchParams.get('state')===state&&r.request().isNavigationRequest()?r.continue():r.abort();
  });
  mark('one consent');await page.goto(origin+'/oauth/authorize?'+query);
  const approve=page.getByRole('button',{name:/^(authorize|allow)$/i});
  await page.getByText(name,{exact:false}).first().waitFor();
  assert(await approve.evaluate(b=>b.form?.method==='post'&&new URL(b.form.action).origin===location.origin&&new URL(b.form.action).pathname==='/oauth/authorize'));
  await approve.click();await page.waitForURL(u=>u.origin+u.pathname===redirect_uri&&u.searchParams.get('state')===state);
  return {client_id,client_secret,code_verifier};
}
async function main(){
  assert.equal(process.env.PW_SOCIAL_MODE,'sso');assert.equal(origin,'https://social.p0.home.arpa');
  const state=random(),receiver=await callback(origin,origin,state);
  const {browser,redirect_uri}=receiver;
  const failures=new Set();
  function observe(response){
    const url=new URL(response.url());
    if(url.origin!==origin||response.status()<500)return;
    // No URLs, IDs, query parameters, payloads or user-selected names in diagnostics.
    const group=url.pathname.match(/^\/api\/v[12]\/(accounts|announcements|annual_reports|bookmarks|conversations|filters|follow_requests|instance|markers|notifications|preferences|push|statuses|suggestions|timelines|trends)(?:\/|$)/)?.[1]??'other';
    const operation=url.pathname.match(/^\/api\/v1\/statuses\/\d+\/(context|source|history|favourited_by|reblogged_by|translate)$/)?.[1];
    const category=[stage,response.status(),group,operation??'other'].join(':');
    if(!failures.has(category))console.error('Social server response',category);
    failures.add(category);
  }
  try{
    mark('poster SSO');const page=await login(browser,reverse?'reader':'owner',principal,observe);
    const {client_id,client_secret,code_verifier}=await issue(page,redirect_uri,state);
    assert(receiver.code);mark('one exchange');
    const grant=await request(origin,'POST','/oauth/token',{client_id,client_secret,redirect_uri,code_verifier,code:receiver.code,grant_type:'authorization_code'});
    const token=grant.access_token;assert(token);assert.deepEqual(grant.scope.split(' ').sort(),scope.split(' ').sort());
    mark('identity and scope');const me=(await native(token,'whoami')).result;assert.equal(me.acct,principal);
    assert.equal((await native(token,'notifications')).status,403);
    mark('one direct mention');const tag='Private review '+crypto.randomBytes(6).toString('hex');
    const post=(await native(token,'direct',{recipient:partner,text:tag})).result;
    assert.match(post.id,/^\d+$/);assert.equal(post.account.id,me.id);assert.equal(post.visibility,'direct');
    assert.deepEqual(post.mentions.map(m=>m.acct),[partner]);
    mark('recipient readback');const {reader,seen}=await receive(browser,post,tag,observe,{reverse});
    assert(seen.data.content.includes(tag));assert.deepEqual(seen.data.mentions.map(m=>m.acct),[partner]);
    await reader.getByText(tag,{exact:false}).first().waitFor();
    const toast=await reader.getByText(/^5\d\d$/).filter({visible:true}).count();
    if(!toast&&!failures.size)await require('../../qualification/journey_core/review.cjs')(reader,origin);
    mark('authenticated exclusion');await exclude(browser,post,tag,observe);
    mark('revoke');await request(origin,'POST','/oauth/revoke',{client_id,client_secret,token});
    assert.equal((await native(token,'whoami')).status,401);
    mark('no server error');assert.equal(toast,0);assert.equal(failures.size,0);
    console.log(JSON.stringify({journey:'mastodon.native-direct',recipient:true,excluded:404,scopeDenied:403,revoked:401}));
  }finally{await receiver.close();}
}
main().catch(e=>{console.error('Social native failed:',stage,e.name,String(e.stack).match(/(?:mastodon|web|client-link)\.cjs:\d+/g));process.exitCode=1;});
