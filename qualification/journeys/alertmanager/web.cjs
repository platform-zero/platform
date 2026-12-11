'use strict';
const assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {launch,credential}=require('../seafile/browser.cjs'),{login,deniedNavigation}=require('../prometheus/gateway.cjs');
const origin='https://alerts.p0.home.arpa';
let stage='start';
function group(p,label){return p.locator('.form-group').filter({has:p.getByText(label,{exact:true})});}
const value=(p,label)=>group(p,label).locator('.col-10').innerText();
async function run(){const b=await launch(origin);try{
  stage='operator admission';const p=await login(b,origin+'/','owner');
  stage='new silence';await p.goto(origin+'/#/silences/new');const tag='handover_'+randomBytes(6).toString('hex'),creator=credential('owner','issuer').user;
  const matcher=p.locator('#filter-bar-matcher');await matcher.fill(`journey="${tag}"`);await matcher.press('Enter');
  const requested=Math.floor(Date.now()/1000)*1000-2000;await group(p,'Start').locator('input').fill(new Date(requested).toISOString());
  await group(p,'Duration').locator('input').fill('1h');await group(p,'Creator').locator('input').fill(creator);
  const expiry=Date.parse(await group(p,'End').locator('input').inputValue());assert.equal(expiry,requested+3600000);
  await group(p,'Comment').locator('textarea').fill(tag);await p.getByRole('button',{name:'Create',exact:true}).click();
  stage='created silence ID';await p.waitForURL(/#\/silences\/[a-f0-9-]{36}$/);const url=p.url(),id=url.split('/').pop();
  stage='fresh detail view';const detail=await p.context().newPage();await detail.goto(url);assert.equal(await value(detail,'ID'),id);
  assert.equal(await value(detail,'Created by'),creator);assert.equal(await value(detail,'Comment'),tag);
  stage='saved matcher';const savedMatcher=(await value(detail,'Matchers')).trim();assert.equal(savedMatcher,`journey="${tag}"`);
  stage='active state';await group(detail,'State').getByText('active',{exact:true}).waitFor();
  stage='saved interval';const start=Date.parse(await value(detail,'Starts at')),end=Date.parse(await value(detail,'Ends at'));assert.equal(end,expiry);assert(start>=requested&&start<requested+15000,'active silence start must be the requested start or admission time');
  stage='excluded admission';const outside=await login(b,origin+'/','outsider',true);await deniedNavigation(outside,origin+'/api/v2/silence/'+id);
  stage='expire and reopen';await detail.getByRole('button',{name:'Expire',exact:true}).click();const expired=detail.waitForResponse(r=>r.url()===origin+'/api/v2/silence/'+id&&r.request().method()==='DELETE');
  await detail.getByRole('button',{name:'Confirm',exact:true}).click();assert.equal((await expired).status(),200);
  await detail.goto(url);assert.equal(await value(detail,'ID'),id);assert.match(await value(detail,'State'),/^expired$/i);
  console.log(JSON.stringify({journey:'alertmanager-silence',id,matcher:tag,creator,start,end,state:'expired',excluded:403}));
}finally{await b.close();}}
run().catch(e=>{console.error('Alertmanager failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
