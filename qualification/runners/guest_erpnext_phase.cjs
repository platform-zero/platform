'use strict';
// Called only from the pinned v2 worker in its isolated namespace. The setup
// user is not a role in this protocol. No service API creation fallback.
const {randomBytes} = require('node:crypto');
const {fresh,need}=require('./guest_multi_origin.cjs');
const C=require('./guest_erpnext_contract.cjs');
const {edgeGate,signIn}=require('./guest_erpnext_signin.cjs');
const origins=Object.freeze([C.AUTH,C.EDGE,C.ERP]);
async function go(page,url) {
  const r=await page.goto(url,{waitUntil:'domcontentloaded'});need(r?.url()===url && r.status()===200 && page.url()===url && !r.request().redirectedFrom());
}
async function json(page,path){need(new URL(page.url()).origin===C.ERP);return page.evaluate(async path=>{
  const r=await fetch(path,{redirect:'error',credentials:'same-origin',headers:{Accept:'application/json'}});return {status:r.status,body:await r.json()};
},path);}
async function who(page,a){const r=await json(page,C.who);need(r.status===200 && r.body.message===a.email);}
async function nativeLogin(page,gate,a,password){
  await go(page,C.ERP+'/login');const f=page.locator('.for-login:visible form.form-login');
  await f.locator('#login_email:visible').fill(a.email);await f.locator('#login_password:visible').fill(password);
  need(page.url()===C.ERP+'/login');gate.login(password);
  await f.getByRole('button',{name:/^log ?in$/i}).click();
  await page.waitForURL(u=>u.origin===C.ERP && /^\/app(?:\/home)?$/.test(u.pathname));await who(page,a);
  await page.waitForFunction(()=>Array.isArray(window.frappe?.user_roles));
  return page.evaluate(()=>frappe.user_roles);
}
async function form(page,dt,id){
  await go(page,C.route(dt,id));await page.waitForFunction(([dt,id])=>window.cur_frm?.doc?.doctype===dt && cur_frm.doc.name===id && !cur_frm.doc.__islocal,[dt,id]);
}
function control(page,field){return page.locator(`.form-layout:visible .frappe-control[data-fieldname="${field}"]:visible`);}
async function text(page,field){const el=control(page,field).locator('.control-value:visible, input:visible, select:visible');await el.waitFor();return el.evaluate(e=>e.matches('input,select')?e.value:e.innerText.trim());}
async function companyRead(page){
  const c=C.company;await form(page,'Company',c.name);need(await text(page,'company_name')===c.company_name && await text(page,'abbr')===c.abbr);
  const {status,body}=await json(page,C.resource('Company',c.name));const d=body.data;
  need(status===200 && d?.doctype==='Company' && Object.keys(c).every(k=>d[k]===c[k]) && C.stamp(d.creation));return d.creation;
}
async function create(page,gate,name,journal){
  need(C.customerName(name));await go(page,C.ERP+'/app/customer');await page.getByRole('button',{name:'Add Customer',exact:true}).click();
  const dialog=page.locator('.modal:visible');await dialog.locator('input[data-fieldname="customer_name"]:visible').fill(name);
  await dialog.getByRole('button',{name:'Edit Full Form',exact:true}).click();await dialog.waitFor({state:'hidden'});
  await control(page,'customer_type').locator('select:visible').selectOption({label:'Individual'});
  for(const [field,value] of [['customer_group',C.group],['territory',C.territory]]){
    const el=control(page,field).locator('input:visible');await el.fill(value);await el.press('Tab');
  }
  for(const [field,value] of [['customer_name',name],['customer_type','Individual'],['customer_group',C.group],['territory',C.territory]])need(await text(page,field)===value);
  await journal(name);gate.arm(name); // await exclusive durable host intent before spending Save
  const [ack]=await Promise.all([page.waitForResponse(r=>r.url()===C.ERP+'/api/method/'+C.saveMethod && r.request().method()==='POST' && r.frame()===page.mainFrame()),
    page.locator('.page-head .primary-action:visible').filter({hasText:/^\s*Save\s*$/}).click()]);
  need(ack.status()===200&&!ack.request().redirectedFrom());const docs=(await ack.json()).docs;
  const rows=docs.filter(d=>d.doctype==='Customer' && d.customer_name===name);need(rows.length===1 && C.key(rows[0].name));
  const id=rows[0].name;await page.waitForFunction(id=>window.cur_frm?.doctype==='Customer'&&cur_frm.doc.name===id&&!cur_frm.doc.__islocal,id);
  return id;
}
async function customerRead(page,a,id,name){
  await form(page,'Customer',id);need(await text(page,'customer_name')===name && await text(page,'customer_type')==='Individual');
  const {status,body}=await json(page,C.resource('Customer',id));const d=body.data;
  need(status===200&&d?.doctype==='Customer'&&d.name===id&&d.customer_name===name&&d.owner===a.email&&C.stamp(d.creation)&&d.customer_type==='Individual'&&d.customer_group===C.group&&d.territory===C.territory);return d.creation;
}
async function denial(page,a,o){
  const url=C.route('Customer',o.customerId),r=await page.goto(url,{waitUntil:'domcontentloaded'});
  need(r?.url()===url && !r.request().redirectedFrom() && [200,403].includes(r.status()) && page.url()===url);
  await page.getByText(/^(Not Permitted|Permission Denied|Not permitted to access this resource)\.?$/i).first().waitFor();
  need(!(await page.locator('body').innerText()).includes(o.customerName) && !(await page.locator('input:visible').evaluateAll(els=>els.map(e=>e.value))).includes(o.customerName));
  await who(page,a);const {status,body}=await json(page,C.resource('Customer',o.customerId));need(status===403 && body.exc_type==='PermissionError' && !Object.hasOwn(body,'data'));
}
async function runErp({browser,phase,projection,setupCreated,original,journal,grant}){
  const binding=C.binding(projection),first=phase==='install';need(C.phases.includes(phase) && C.stamp(setupCreated) && (first?original===null&&typeof journal==='function':journal===null) && browser.contexts().length===0);
  if(!first)C.original(original,binding);
  let observed;
  for(const role of C.roles){const a=projection.actors[role],app=C.appGate(phase,role,a),edge=edgeGate(first,app);
    await fresh(browser,origins,C.AUTH,edge.policy,async page=>{
      const issuerPassword=await signIn(page,edge,phase,role,a,grant);
      const local=await grant(role,'erp-password');need(C.pin(local)&&local!==issuerPassword);
      C.verifyRoles(role,await nativeLogin(page,app,a,local));
      if(role==='operator'){
        const companyCreated=await companyRead(page);need(companyCreated===setupCreated && (first||companyCreated===original.companyCreated));
        const name=first?'Workshop customer '+randomBytes(12).toString('hex'):original.customerName;
        const id=first?await create(page,app,name,journal):original.customerId;app.bind(id);
        const customerCreated=await customerRead(page,a,id,name);
        observed={binding,companyCreated,customerId:id,customerCreated,customerName:name};C.original(observed,binding);
        need(first||Object.keys(observed).every(k=>observed[k]===original[k]));
      }else{app.bind(observed.customerId);await denial(page,a,observed);}edge.done();
    });need(browser.contexts().length===0);
  }
  return observed; // private original only; not an appliance result
}
module.exports={origins,runErp,companyRead,customerRead,create,denial};
