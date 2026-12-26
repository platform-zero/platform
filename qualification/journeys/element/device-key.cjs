'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Only the recovery credential explicitly presented to the member by Element's
// own UI. Never read app storage, access tokens, signing keys or device sessions.
const assert=require('node:assert/strict');
const {chat}=require('../../journey_core/routes.cjs');
const btn=(p,n)=>p.getByRole('button',{name:n,exact:true});
async function create(p){
  assert.equal(new URL(p.url()).origin,chat);
  await btn(p,'User menu').click();await p.getByText('All settings',{exact:true}).click();
  await p.getByText('Encryption',{exact:true}).last().click();await btn(p,'Create recovery key').click();
  const key=(await p.locator('.mx_KeyPanel_key').innerText()).trim();
  assert(/^[1-9A-HJ-NP-Za-km-z]{46,50}$/.test(key.replace(/ /g,'')),'invalid recovery key display');
  await btn(p,'Continue').click();const form=p.locator('form.mx_KeyForm');await form.locator('input[name=recoveryKey]').fill(key);
  await form.locator('button[type=submit],button:not([type])').first().click();await form.waitFor({state:'hidden',timeout:supervision.limit(40000)});
  await btn(p,'Change recovery key').waitFor({timeout:supervision.limit(30000)});await btn(p,'Close dialog').click();return key;
}
async function verify(p,key){
  assert.equal(new URL(p.url()).origin,chat);
  await btn(p,'Use recovery key').click();const field=p.locator('input:visible:not([type=checkbox]),textarea:visible');
  await field.fill(key);const submit=p.getByRole('button',{name:/^(Continue|Verify|Next|Confirm)$/}).last();await submit.click();
}
module.exports={create,verify};
