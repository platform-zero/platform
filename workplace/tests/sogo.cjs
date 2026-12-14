'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const https=require('node:https');
const fs=require('node:fs');
const path=require('node:path');
const {launch,credential}=require('../../qualification/journey_core/browser.cjs');
const {origin,login}=require('../../qualification/journeys/sogo/mail-ui.cjs');
const native=require('./native.cjs')('sogo');
let stage='admission';
function mark(s){stage=s;console.log('DAV:',stage);}
function read(id,user,collection,resource){
  assert.match(resource,/^[a-f0-9-]{36}\.(ics|vcf)$/);
  assert.match(user,/^[a-z0-9._@+-]+$/i);
  const host=new URL(origin).hostname;
  return new Promise((resolve,reject)=>{
    const req=https.get({hostname:'127.0.0.1',port:Number(process.env.PW_WEB_PORT),servername:host,agent:false,
      ca:fs.readFileSync(path.join(process.env.PW_SITE,'sogo-ca.pem')),headers:{Host:host},auth:id.user+':'+id.password,
      path:`/SOGo/dav/${user}/${collection}/personal/${resource}`},res=>{
      let body='';res.setEncoding('utf8');res.on('error',reject);
      res.on('data',chunk=>{body+=chunk;if(body.length>65536)req.destroy(Error('oversize'));});
      res.on('end',()=>resolve({status:res.statusCode,body}));
    });req.on('error',reject);req.setTimeout(15000,()=>req.destroy(Error('timeout')));
  });
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(origin,'https://groupware.p0.home.arpa');
  assert(!process.env.PW_SOGO_MODE);
  const owner=credential('owner','native'),other=credential('outsider','native');assert.notEqual(owner.user,other.user);
  const tag=randomBytes(5).toString('hex'),title='Review '+tag,given='Field',family='Notes'+tag,email=tag+'@example.invalid';
  const now=Date.now(),utc=delta=>new Date(now+delta).toISOString().split('.')[0]+'Z';
  for(const [action,collection,fields,check] of [
    ['event','Calendar',{title,start:utc(3600000),end:utc(7200000)},['BEGIN:VEVENT','SUMMARY:'+title]],
    ['contact','Contacts',{given,family,email},['BEGIN:VCARD',email,family]]]){
    mark(action+' discovery');assert((await native(owner,action==='event'?'calendars':'contacts')).result.length);
    mark(action+' create');const receipt=await native(owner,action,fields);assert(receipt.result);
    mark(action+' readback');const get=id=>read(id,owner.user,collection,receipt.result.resource);
    const saved=await get(owner);assert.equal(saved.status,200);assert(check.every(s=>saved.body.includes(s)));
    assert(!/\nATTENDEE[:;]/i.test(saved.body));
    mark(action+' exclusion');assert([403,404].includes((await get(other)).status));
  }
  mark('address book');const browser=await launch(origin);
  try{
    const p=await login(browser,'owner');
    const page=await p.goto(origin+'/SOGo/so/'+owner.user+'/Contacts/view');
    assert.equal(page.status(),200);
    mark('personal list');
    // Angular Material rewrites list click handlers onto an inner button. Match
    // the visible card rather than the template's pre-compilation directive.
    const cards=p.locator('.view-list .sg-section-list .sg-tile-content:visible');
    const card=cards.filter({hasText:family}).filter({hasText:email});
    try{await card.waitFor({timeout:45000});}catch(err){
      console.error('Address book markers',{personal:new URL(p.url()).hash.includes('/addressbooks/personal'),
        lists:await p.locator('.view-list:visible').count(),cards:await cards.count(),
        name:await p.getByText(family,{exact:false}).count(),address:await p.getByText(email,{exact:true}).count()});
      throw err;
    }
    assert.equal(await card.count(),1);
    mark('open contact');
    // The tile text sits beneath Material's full-row click target. Click the
    // containing list item so its own hit-tested button receives the event.
    const row=p.locator('.view-list .sg-section-list md-list-item:visible').filter({hasText:family}).filter({hasText:email});
    assert.equal(await row.count(),1);await row.click();
    mark('contact detail');
    await p.locator('div.sg-md-display-2--thin:visible').filter({hasText:family}).waitFor();
    const address=p.locator('a[ng-bind="email.value"]:visible');
    await address.waitFor();assert.equal((await address.innerText()).trim(),email);
    await require('../../qualification/journey_core/review.cjs')(p,origin);
    console.log(JSON.stringify({journey:'sogo.direct-dav',privateEvent:true,contact:true,excluded:true}));
  }finally{await browser.close();}
}
main().catch(e=>{console.error('DAV failed:',stage,e.name,String(e.stack).match(/sogo\.cjs:\d+/g));process.exitCode=1;});
