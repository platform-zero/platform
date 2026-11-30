'use strict';
// No browser or product. Exercise the phase's request and visible-document predicates.
const {test}=require('node:test'), A=require('node:assert/strict');
const C=require('./guest_erpnext_contract.cjs'), UI=require('./guest_erpnext_phase.cjs');
const {edgeGate}=require('./guest_erpnext_signin.cjs');
const p={siteId:'00000000-0000-4000-8000-000000000001',company:C.company.name,policySha256:'a'.repeat(64),bundleSha256:'b'.repeat(64),
 actors:Object.fromEntries(['operator','restricted'].map((r,i)=>[r,{login:r,email:r+'@'+(i?'p0.home.arpa':'p0.invalid'),subject:'00000000-0000-4000-8000-00000000000'+(i+2)}]))};
const o={binding:C.binding(p),companyCreated:'2026-01-01 00:00:00.000001',customerCreated:'2026-01-02 12:00:01.000020',customerId:'CUST-1',customerName:'Workshop customer '+'a'.repeat(24)};
test('original site, subjects, original Company and source keys are not interchangeable',()=>{
 C.original(o,C.binding(p));for(const change of [{company:'Other Company'},{siteId:p.actors.operator.subject},{actors:{...p.actors,restricted:p.actors.operator}}])A.throws(()=>C.original(o,C.binding({...p,...change})));
 for(const change of [{customerId:'..'},{companyCreated:''},{customerName:'Same looking heading'}])A.throws(()=>C.original({...o,...change},o.binding));
});
test('edge-admitted restricted subject cannot alias ordinary users/operators or setup role',()=>{
 const a=p.actors.restricted,h={groups:['erp-web'],email:[a.email],user:[a.subject],'preferred-username':[a.login]};
 C.verifyGroups('restricted',a,202,h);C.verifyRoles('restricted',['All','P0v3 Desk Visitor']);
 for(const change of [{groups:['erp-web,users']},{user:[p.actors.operator.subject]},{email:[]}])A.throws(()=>C.verifyGroups('restricted',a,202,{...h,...change}));
 A.throws(()=>C.verifyRoles('restricted',['P0v3 Ledger Operator','P0v3 Desk Visitor']));A.throws(()=>C.verifyRoles('operator',['System Manager','P0v3 Ledger Operator']));
});
function logged(phase,role){const a=p.actors[role],g=C.appGate(phase,role,a),pw='1'.repeat(64);g.login(pw);
 A.equal(g.policy(new URL(C.ERP+'/api/method/login'),'POST','XHR',true,new URLSearchParams({usr:a.email,pwd:pw}).toString()),true);return g;}
const body=(name,action='Save')=>new URLSearchParams({action,doc:JSON.stringify({doctype:'Customer',__islocal:1,docstatus:0,name:'new-customer-1',owner:p.actors.operator.email,customer_name:name,customer_type:'Individual',customer_group:C.group,territory:C.territory})}).toString();
const save=(g,data)=>g.policy(new URL(C.ERP+'/api/method/'+C.saveMethod),'POST','XHR',true,data);
test('exact new Customer UI save is spendable only once after durable arm',()=>{
 const g=logged('install','operator');g.arm(o.customerName);A.equal(save(g,body(o.customerName)),true);g.bind(o.customerId);g.done();A.equal(save(g,body(o.customerName)),false);
 for(const b of [body(o.customerName+'x'),body(o.customerName,'Submit'),body(o.customerName)+'&action=Save']){const g=logged('install','operator');g.arm(o.customerName);A.equal(save(g,b),false);A.throws(()=>g.done());}
 A.equal(save(logged('install','operator'),body(o.customerName)),false);
});
test('reboot, restore and restricted principal permit no Save, setup, or repeated native login',()=>{
 for(const [phase,role] of [['reboot','operator'],['restore','operator'],['install','restricted']]){const g=logged(phase,role);g.bind(o.customerId);
 A.equal(g.policy(new URL(C.ERP+C.resource('Customer',o.customerId)),'GET','Fetch',true),true);g.done();
 A.throws(()=>g.arm(o.customerName));A.throws(()=>g.login('a'.repeat(64)));A.equal(save(g,body(o.customerName)),false);
 A.equal(g.policy(new URL(C.ERP+'/api/method/frappe.desk.page.setup_wizard.setup_wizard.setup_complete'),'POST','XHR',true,''),false);
 }
});
test('issuer cannot receive app password or unsolicited OTP/verification form through phase gate',()=>{
 const g=edgeGate(false,C.appGate('restore','operator',p.actors.operator)),post=url=>g.policy(new URL(url),'POST','Document',true,'');
 A.equal(post(C.AUTH+'/realms/p0v3/login-actions/authenticate'),false);A.equal(post(C.ERP+'/api/method/login'),false);
 A.throws(()=>g.redeem(C.AUTH+'/realms/p0v3/login-actions/action-token'));A.throws(()=>g.checked('operator',p.actors.operator,202,{}));
});
function readPage(fields, data){let here;const leaf={waitFor:async()=>{},evaluate:async()=>fields[leaf.field]};return {
 goto:async url=>{here=url;return{url:()=>url,status:()=>200,request:()=>({redirectedFrom:()=>null})};},url:()=>here,
 waitForFunction:async()=>{},locator:sel=>({locator:()=>{leaf.field=sel.match(/data-fieldname="(\w+)"/)[1];return leaf;}}),evaluate:async()=>({status:200,body:{data}})};}
test('visible company and typed Customer readback required in addition to exact resource',async()=>{
 const company={...C.company,doctype:'Company',creation:o.companyCreated};A.equal(await UI.companyRead(readPage(company,company)),o.companyCreated);
 await A.rejects(()=>UI.companyRead(readPage({...company,abbr:'ALT'},company)));
 const d={doctype:'Customer',creation:o.customerCreated,name:o.customerId,owner:p.actors.operator.email,customer_name:o.customerName,customer_type:'Individual',customer_group:C.group,territory:C.territory};
 const check=(fields,data)=>UI.customerRead(readPage(fields,data),p.actors.operator,o.customerId,o.customerName);
 A.equal(await check(d,d),o.customerCreated);await A.rejects(()=>check({...d,customer_name:''},d));await A.rejects(()=>check(d,{...d,owner:'Administrator'}));
});
test('Quick Entry → Full Form types the four Customer values; no Save on a missing intent ACK',async()=>{
 async function exercise(acknowledge){
   const events=[],fields={};let current;
   function button(label){return {click:async()=>events.push(label)};}
   function locator(sel){
     if(sel==='.modal:visible')return {locator:()=>({fill:async v=>{fields.customer_name=v;}}),getByRole:(_,o)=>button(o.name),waitFor:async()=>{}};
     if(sel.includes('.primary-action'))return {filter:()=>button('Save')};
     const field=sel.match(/data-fieldname="(\w+)"/)[1];return {locator:()=>({waitFor:async()=>{},selectOption:async v=>{fields[field]=v.label;},
       fill:async v=>{fields[field]=v;},press:async k=>A.equal(k,'Tab'),evaluate:async()=>fields[field]})};
   }
   const page={url:()=>current,goto:async url=>{current=url;return {url:()=>url,status:()=>200,request:()=>({redirectedFrom:()=>null})};},
     getByRole:(_,o)=>button(o.name),locator,waitForFunction:async()=>{},waitForResponse:async()=>({status:()=>200,request:()=>({redirectedFrom:()=>null}),
       json:async()=>({docs:[{doctype:'Customer',name:o.customerId,customer_name:o.customerName}]})})};
   const call=()=>UI.create(page,{arm:n=>{A.equal(n,o.customerName);events.push('arm');}},o.customerName,async n=>{
     A.equal(n,o.customerName);A.deepEqual(fields,{customer_name:n,customer_type:'Individual',customer_group:C.group,territory:C.territory});
     events.push('intent');if(!acknowledge)throw Error('offline: no ack');
   });
   if(!acknowledge)await A.rejects(call,/no ack/);else A.equal(await call(),o.customerId);
   A.deepEqual(events,['Add Customer','Edit Full Form','intent',...(acknowledge?['arm','Save']:[])]);
 }await exercise(false);await exercise(true);
});
test('visible signed-in native denial, not gateway 403, redirect, stale body or missing record',async()=>{
 const a=p.actors.restricted,url=C.route('Customer',o.customerId);
 async function attempt({display=true,identity=a.email,exc='PermissionError',status=403,at=url,text='Not Permitted'}={}){
 const page={url:()=>at,goto:async()=>({url:()=>at,status:()=>200,request:()=>({redirectedFrom:()=>null})}),getByText:()=>({first:()=>({waitFor:async()=>A.ok(display)})}),
 locator:()=>({innerText:async()=>text,evaluateAll:async()=>[]}),evaluate:async(_,path)=>path===C.who?{status:200,body:{message:identity}}:{status,body:{exc_type:exc}}};await UI.denial(page,a,o);}
 await attempt();for(const c of [{display:false},{identity:'Guest'},{exc:null},{status:404},{at:C.ERP+'/login'},{text:o.customerName}])await A.rejects(()=>attempt(c));
});
