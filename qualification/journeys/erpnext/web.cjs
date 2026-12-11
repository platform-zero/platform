'use strict';
const assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {launch,credential}=require('../seafile/browser.cjs'),{login}=require('../prometheus/gateway.cjs');
const origin='https://erp.p0.home.arpa';let stage='start';
const sso=process.env.ERP_SUITE==='erpnext-sso'?require('./sso.cjs'):null;
async function desk(b,role){if(sso)return sso.actor(b,role);let p;
 if(process.env.ERP_SUITE==='erpnext-direct') {
  const ctx=await b.newContext({serviceWorkers:'block'});await ctx.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
  p=await ctx.newPage();await p.goto(origin+'/login');assert.equal(new URL(p.url()).origin,origin);
 }else p=await login(b,origin+'/login',role);
 const id=credential(role,'native');
 await p.locator('#login_email').fill(id.user);await p.locator('#login_password').fill(id.password);await p.locator('.form-login button[type=submit]').click();
 await p.waitForFunction(user=>window.frappe?.session?.user===user,id.user,{timeout:35000});return p;}
async function find(p,path){const result=await p.goto(origin+path);assert.equal(result.status(),200);return p;}
async function run(){const b=await launch(origin),n=randomBytes(6).toString('hex'),name='Workshop client '+n;try{
 stage='ledger login';const p=await desk(b,'owner');stage='commissioned company';await find(p,'/app/company');await p.locator('.list-row-container').getByText('Private Workshop',{exact:true}).first().waitFor();
 stage='customer lookup';await find(p,'/app/customer');await p.locator('.filter-button:visible').click();const filters=p.locator('.filter-popover:visible');await filters.locator('select.condition').selectOption('=');await filters.locator('.filter-field input:visible').fill(name);
 // A native Link lookup can create a missing Customer, retaining the typed name
 // as the title. Stock Add from the list cannot copy this no_copy field.
 stage='create from Customer lookup';await filters.getByText('Create a new Customer',{exact:true}).click();const modal=p.locator('.modal.show').filter({hasText:'New Customer'});await modal.waitFor();
 assert.equal(await p.evaluate(()=>frappe.quick_entry.doc.customer_name),name);
 stage='save customer';const ack=p.waitForResponse(r=>new URL(r.url()).origin===origin&&new URL(r.url()).pathname==='/api/method/frappe.client.save'&&r.request().method()==='POST');await modal.getByRole('button',{name:'Save',exact:true}).click();const reply=await ack;stage+=' ('+reply.status()+')';assert.equal(reply.status(),200);assert.equal((await reply.json()).message.customer_name,name);
 stage='find saved customer';await find(p,'/app/customer');
 const hit=p.locator('.list-row-container').filter({hasText:name}).first();await hit.waitFor();await hit.locator('a').filter({hasText:name}).first().click();
 stage='saved record';await p.waitForFunction(n=>window.cur_frm?.doc?.customer_name===n&&!window.cur_frm.doc.__islocal,name);const doc=await p.evaluate(()=>{const d=cur_frm.doc;return {name:d.name,label:d.customer_name,type:d.customer_type,owner:d.owner};});
 assert.equal(doc.label,name);assert.equal(doc.type,'Company');assert.equal(doc.owner,sso?sso.localUser('owner'):credential('owner','native').user);const path=new URL(p.url()).pathname;
 stage='restricted login';const v=await desk(b,'outsider');stage='direct customer refusal';await find(v,path);await v.getByText(/not permitted|not have permission|not allowed|permission error/i).first().waitFor();
 const denied=await v.evaluate(async id=>(await fetch('/api/resource/Customer/'+encodeURIComponent(id))).status,doc.name);assert.equal(denied,403);assert.equal(await v.locator('input[data-fieldname=customer_name]:visible').count(),0);
 stage='unchanged owner readback';const fresh=await p.evaluate(async id=>{const r=await fetch('/api/resource/Customer/'+encodeURIComponent(id),{cache:'no-store'});if(r.status!==200)return null;const d=(await r.json()).data;return {name:d.name,label:d.customer_name,type:d.customer_type,owner:d.owner};},doc.name);assert.deepEqual(fresh,doc);
 const auth=sso?await sso.finish(p):undefined;
 console.log(JSON.stringify({auth,journey:'erpnext-desk-customer',suite:process.env.ERP_SUITE,customer:doc.name,label:doc.label,author:doc.owner,restricted:denied}));
}finally{await b.close();}}
run().catch(e=>{console.error('ERPNext failed:',stage,e.name,String(e.stack).match(/(?:sso|web|gateway|browser)\.cjs:\d+/)?.[0]||'',/^Desk callback refused: [1-5]\d\d$/.test(e.message)?e.message:'');process.exitCode=1;});
