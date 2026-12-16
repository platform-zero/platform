'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch,files,session,openNewLibrary,openLibraryShare,removeLibraryShare,fileAddress}=require('../../qualification/journeys/seafile/browser.cjs');
const {verifyFile,hash}=require('../../qualification/journeys/seafile/readback.cjs');
const native=require('./native.cjs')('seafile');
const witness=require('./native.cjs')('seafile',{witness:true});
const {rootShares,soleReadOnlyShare}=require('../../qualification/journeys/seafile/share-readback.cjs');
const link=(page,name)=>page.getByRole('link',{name,exact:true});
const button=(page,name)=>page.getByRole('button',{name,exact:true});
let stage='admission';
function mark(s){stage=s;console.log('Seafile native:',stage);}
async function authorize(context){
  const request=require('./client-link.cjs');
  const page=await context.newPage();
  try{
    const endpoint=files+'/api2/client-sso-link/';
    const target=new URL((await request(files,'POST',endpoint)).link);
    assert(target.origin===files&&!target.search&&!target.hash&&!target.username&&!target.password);
    const key=/^\/client-sso\/([0-9a-f]{60})\/$/.exec(target.pathname)?.[1];assert(key);
    const complete=target.href+'complete/';
    mark('stock client link');
    await page.goto(target.href);
    await page.waitForURL(complete);
    mark('one confirmation');
    const [confirmed]=await Promise.all([
      page.waitForResponse(r=>r.request().method()==='POST'&&r.url()===complete),button(page,'Yes').click()]);
    assert.equal(confirmed.status(),200);
    mark('client receipt');
    const result=await request(files,'GET',endpoint+key+'/');
    assert(result.status==='success'&&result.username&&result.apiToken);
    return result.apiToken;
  }finally{await page.close();}
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(process.env.PW_FILES_MODE,'sso');
  const b=await launch(files);
  try{
    // In a paired run the independent third Files user owns the new library,
    // never the appliance operator. The recipient remains the read-only reader.
    mark('writer SSO');const writer=await session(b,process.env.P0_NATIVE_LANE_FD?'outsider':'owner',{});
    mark('owner client authorization');const token=await authorize(writer.context);
    const tag=randomBytes(8).toString('hex'),library='Review '+tag,filename='draft-'+tag+'.txt';
    const text='Private review draft '+tag+'\n';
    mark('private library');const p=writer.page;
    await openNewLibrary(p);const dialog=p.getByRole('dialog');
    await dialog.locator('input[type=text]').first().fill(library);await button(dialog,'Submit').click();
    await link(p,library).waitFor();
    const entries=(await native(token,'libraries')).result.filter(x=>x.name===library);
    assert.equal(entries.length,1);const repo=entries[0].id;assert.match(repo,/^[0-9a-f-]{36}$/);
    mark('one native upload');const saved=await native(token,'draft',repo,filename,{text});
    if(saved.error)throw Error('upload not confirmed');
    assert.equal(saved.result.name,filename);
    const listed=await native(token,'files',repo);
    assert.equal(listed.result.filter(x=>x.name===filename&&x.id===saved.result.id).length,1);
    mark('reader SSO and client authorization');const reader=await session(b,'reader',{});
    const other=await authorize(reader.context);assert(other!==token);
    mark('before share');const refusal=await witness(other,'files',repo);assert([403,404].includes(refusal.status));
    mark('owner reopens uploaded draft');await p.goto(files+'/my-libs/');
    await link(p,library).click();await link(p,filename).waitFor();
    assert.equal(new URL(p.url()).pathname.split('/')[2],repo);
    const matches=rootShares(files,p.url());
    mark('grant read only');await p.goto(files+'/my-libs/');await openLibraryShare(p,library);
    const panel=p.locator('#share-to-user-panel'),email=fileAddress('reader');
    await panel.getByText('Search users...',{exact:true}).click();
    await p.getByPlaceholder('Search users',{exact:true}).fill(email);
    const name=email.split('@')[0];assert.match(name,/^[a-z0-9-]+$/);
    const exact=new RegExp(`(?:^|[^a-z0-9._+-])${name}(?=$|[^a-z0-9._+-])`,'i');
    await p.getByRole('option').filter({hasText:exact}).click();
    await panel.locator('.permission-editor__control').click();
    await p.locator('.permission-editor__option').filter({hasText:/^Read-Only/}).click();
    const [savedGrant]=await Promise.all([p.waitForResponse(r=>r.request().method()==='PUT'&&matches(r)),button(panel,'Submit').click()]);
    assert(savedGrant.ok());const created=await savedGrant.json();assert.deepEqual(created.failed,[]);
    soleReadOnlyShare(created.success,email);
    mark('persisted recipient');await p.goto(files+'/my-libs/');
    const [persisted]=await Promise.all([p.waitForResponse(r=>r.request().method()==='GET'&&matches(r)),openLibraryShare(p,library)]);
    assert.equal(persisted.status(),200);
    const nickname=soleReadOnlyShare(await persisted.json(),email);
    const grant=panel.locator('.share-list-container tr').filter({has:p.getByText(nickname,{exact:true})});
    await grant.getByText('Read-Only',{exact:true}).waitFor();
    mark('independent readback');const q=reader.page;
    assert((await witness(other,'files',repo)).result.some(x=>x.id===saved.result.id));
    await q.reload();if(!await link(q,'Shared with me').isVisible())await q.getByLabel('Unfold',{exact:true}).first().click();
    await link(q,'Shared with me').click();await link(q,library).click();await link(q,filename).waitFor();
    await verifyFile(q,filename,hash(Buffer.from(text)));
    await require('../../qualification/journey_core/review.cjs')(q,files);
    mark('membership removal');await removeLibraryShare(grant);
    const after=await witness(other,'files',repo);assert.equal(after.status,refusal.status);
    assert(Array.isArray((await witness(other,'libraries')).result));
    console.log(JSON.stringify({journey:'seafile.native-draft',download:true,denied:refusal.status,removed:after.status}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Seafile native failed:',stage,e.name,/^[A-Z_]{2,64}$/.test(e.code)?e.code:'',String(e.stack).match(/(?:seafile|browser|readback)\.cjs:\d+/g));process.exitCode=1;});
