'use strict';
// Synthetic ledger on a disposable direct site. No importer login, bank connection or real payment.
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {launch}=require('../../qualification/journey_core/browser.cjs');
const {origin,login,visit,onboard,createWallet,balance,register,peerDenial}=require('../../qualification/journeys/firefly-iii/web.cjs');
const native=require('./native.cjs')('firefly-iii');
const collection='/oauth/personal-access-tokens';
let stage='admission';
function mark(s){stage=s;console.log('Ledger native:',s);}
async function personalSettings(page){
  // The shell and trigger are visible before Alpine binds its click handlers.
  // Observe the component's own initialization read, never repeat the token POST.
  mark('token list initialization');
  const [list]=await Promise.all([
    page.waitForResponse(r=>r.url()===origin+collection&&r.request().method()==='GET'),
    visit(page,'/profile/oauth')
  ]);
  assert.equal(list.status(),200);assert(Array.isArray(await list.json()));
  await page.locator('template[x-if="tokens.length === 0"] + p, template[x-if="tokens.length > 0"] + table').first().waitFor();
}
async function issue(page){
  const label='Review '+randomBytes(8).toString('hex');
  await personalSettings(page);
  mark('open token form');await page.locator('a[\\@click="showCreateTokenForm"]:visible').first().click();
  await page.locator('#modal-create-token.show #create-token-name').fill(label);
  mark('one personal token submission');
  const [receipt]=await Promise.all([
    page.waitForResponse(r=>r.url()===origin+collection&&r.request().method()==='POST'),
    page.locator('#modal-create-token button[\\@click="storePat"]').click()
  ]);
  assert([200,201].includes(receipt.status()));
  const box=page.locator('#token_box');await box.waitFor();
  const token=await box.inputValue();assert(token.length>30&&token===(await receipt.json()).accessToken);
  await personalSettings(page);
  const row=page.locator('tr').filter({has:page.getByText(label,{exact:true})});
  await row.waitFor();assert.equal(await row.count(),1);
  return {label,token};
}
async function revoke(page,grant){
  const row=page.locator('tr').filter({has:page.getByText(grant.label,{exact:true})});
  const [receipt]=await Promise.all([
    page.waitForResponse(r=>r.url().startsWith(origin+collection+'/')&&r.request().method()==='DELETE'),
    row.locator('a[\\@click="revoke(token)"]').click()
  ]);
  assert.equal(receipt.status(),204);await row.waitFor({state:'detached'});
  assert.equal((await native(grant.token,'accounts')).status,401);
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(process.env.PW_FINANCE_MODE,'direct');
  assert.equal(origin,'https://firefly.p0.home.arpa');
  const tag=randomBytes(6).toString('hex'),wallet='Household '+tag,note='Market visit '+tag,merchant='Produce stall '+tag;
  const browser=await launch(origin);
  try{
    mark('separate ledgers');const owner=await login(browser,'owner',{});await onboard(owner,'Starter '+tag);
    const peer=await login(browser,'outsider',{});await onboard(peer,'Separate '+tag);await createWallet(owner,wallet);
    mark('personal grant');const first=await issue(owner);
    mark('native asset');const assets=await native(first.token,'accounts');
    if(!assets.result)mark(`native asset HTTP ${Number(assets.status)}`);
    assert(Array.isArray(assets.result?.data));const accounts=assets.result.data.filter(x=>x.attributes.name===wallet);
    assert.equal(accounts.length,1);const id=accounts[0].id;assert.match(id,/^[1-9][0-9]*$/);
    mark('single withdrawal');const reply=await native(first.token,'expense',id,{
      date:new Date().toISOString().split('.')[0]+'Z',description:note,amount:'12.34',destination:merchant,currency:'EUR'});
    if(!reply.result)mark(`withdrawal HTTP ${Number(reply.status)}`);
    const tx=reply.result?.data?.id;assert.match(tx,/^[1-9][0-9]*$/);
    mark('replacement grant');const next=await issue(owner);assert(next.token!==first.token);
    mark('retire first');await revoke(owner,first);
    const stored=(await native(next.token,'transactions')).result.data.filter(x=>x.id===tx);
    assert.equal(stored.length,1);assert.equal(stored[0].attributes.transactions.length,1);
    const row=stored[0].attributes.transactions[0];assert.equal(row.description,note);assert.equal(row.source_id,id);
    assert.equal(row.currency_code,'EUR');assert.equal(row.destination_name,merchant);assert.match(row.amount,/^12\.340*$/);
    mark('retire replacement');await revoke(owner,next);await owner.context().close();
    mark('fresh browser register');const fresh=await login(browser,'owner',{});
    const accountPath=await balance(fresh,wallet,'87.66'),expensePath=await register(fresh,note,merchant);
    assert.equal(accountPath,'/accounts/show/'+id);assert.equal(expensePath,'/transactions/show/'+tx);
    mark('other ledger denial');const account=await peerDenial(peer,accountPath),expense=await peerDenial(peer,expensePath);
    await require('../../qualification/journey_core/review.cjs')(fresh,origin);
    console.log(JSON.stringify({journey:'firefly-iii.native-expense',balance:'87.66',revoked:401,account,expense}));
  }finally{await browser.close();}
}
main().catch(e=>{console.error('Ledger native failed:',stage,e.name,String(e.stack).match(/(?:firefly-iii|web)\.cjs:\d+/g));process.exitCode=1;});
