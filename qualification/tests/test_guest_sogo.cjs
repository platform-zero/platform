'use strict';
// No Playwright launch. Exercise the actual per-hop policy and oracle contract.
const test=require('node:test'), assert=require('node:assert/strict');
const c=require('../runners/guest_sogo_contract.cjs'), {denial}=require('../runners/guest_sogo_phase.cjs');
const app=c.home('owner'), nonce='1234567890abcdef', day='20261122', site='a'.repeat(64);
const req=(g,p,m='GET',type='XHR',main=true)=>g.policy(new URL(p,c.origin),m,type,main);
function start(g,role='owner'){g.login();assert.equal(g.policy(new URL('/SOGo/connect',c.origin),'POST','XHR',true,JSON.stringify({userName:c.people[role]})),true);}
test('install owns one exact native method and content type per journaled action',()=>{
 const g=c.gate('owner','install',true);start(g);
 for(const [k,p] of [['event','Calendar/personal/import'],['contact','Contacts/personal/import'],['compose','Mail/0/compose'],
   ['attach','Mail/0/folderDrafts/newDraft1-1/save'],['save','Mail/0/folderDrafts/newDraft1-1/save']]) {
   g.arm(k);assert.equal(g.policy(new URL(app+p,c.origin),k==='compose'?'GET':'POST','XHR',true,'{"to":[],"cc":[],"bcc":[]}',k==='attach'?'multipart/form-data; boundary=x':'application/json'),true);if(k==='compose')g.spool('newDraft1-1');
 }
 g.done();assert.throws(()=>g.arm('compose'));assert.equal(req(g,app+'Mail/0/compose','POST'),false);assert.throws(()=>g.done());
});
test('outsider and recovered owner can read bound owner resources; neither can change them',()=>{
 for(const role of Object.keys(c.people))for(const phase of ['install','reboot','restore']) {
   const g=c.gate(role,phase);start(g,role);assert.throws(()=>g.arm('event'));
   const path=c.collection('event')+'item.ics';assert.equal(req(g,path),false);g.readDav('event',path);assert.equal(req(g,path),true);
   if(role==='owner') {g.selectDraft('27');assert.equal(req(g,c.mailView('28')),false);assert.equal(req(g,c.mailView('27')),true);}
   g.readMail('27');assert.equal(req(g,c.mailView('27')),true);assert.equal(req(g,c.mailView('28')),false);
   assert.equal(req(g,path,'PUT'),false);assert.equal(req(g,app+'Mail/0/folderDrafts/27/send','POST'),false);assert.throws(()=>g.done());
 }
 for(const args of [['owner','restore',true],['outsider','install',true]])assert.throws(()=>c.gate(...args));
});
test('no foreign login or preemptive Basic; bound DAV credentials do not reach mail, static or another host',()=>{
 const wrong=c.gate('outsider','restore');wrong.login();assert.equal(wrong.policy(new URL('/SOGo/connect',c.origin),'POST','XHR',true,'{"userName":"groupwriter"}'),false);
 const g=c.gate('outsider','restore');start(g,'outsider');const resource=c.collection('event')+'one.ics';
 const cred=(p,m='GET')=>g.davCredential(new URL(p,c.origin),m);assert(!cred(resource));g.readDav('event',resource);assert(cred(resource));
 assert(cred(c.collection('contact','outsider'),'PROPFIND'));
 for(const [p,m] of [[resource,'PUT'],[c.collection('event'),'PROPFIND'],[resource+'?other=1','GET'],[c.mailView('27'),'GET'],['https://elsewhere.invalid'+resource,'GET']])assert(!cred(p,m));
});
test('arming an import never permits ACLs, alternate destination, another folder, frame or method',()=>{
 for(const [path,method,main] of [[app+'Calendar/personal/saveAcls','POST',true],['https://elsewhere.invalid/'+app+'Calendar/personal/import','POST',true],
  [app+'Contacts/personal/import','POST',true],[app+'Calendar/personal/import','POST',false],[app+'Calendar/personal/import','PUT',true],
  [app+'Mail/0/folderDrafts/2/send','POST',true],[app+'Calendar/personal/import?override=x','POST',true]]){
  const g=c.gate('owner','install',true);start(g);g.arm('event');assert.equal(req(g,path,method,'XHR',main),false);assert.throws(()=>g.done());
 }
});
test('private object identity, exact original bytes, and direct signed-in response, not login or text alone',()=>{
 const v=c.originals(nonce,day);
 assert(!/ATTENDEE|ORGANIZER|VALARM/i.test(v.files.event.toString()));assert(!/EMAIL:/i.test(v.files.contact.toString()));
 const o={site,nonce,day,draft:'27',part:app+'Mail/0/folderDrafts/27/2/worksheet.txt',draftText:c.sha(v.subject+'\n'+v.body),attachment:c.sha(v.files.attach)};
 for(const [k,id] of [['event','FF-1-2-3'],['contact','contact-'+nonce+'.vcf']])o[k]={path:c.collection(k)+id+(k==='event'?'.ics':''),uid:id,etag:'"rev"',sha256:c.sha(v.files[k])};
 assert.equal(c.oracle(o,site,nonce,day),o);
 for(const change of [{draft:'27x'},{part:o.part.replace('/27/','/28/')},{draftText:c.sha('wrong body')},{attachment:c.sha('other bytes')},{site:'b'.repeat(64)},
  {contact:{...o.contact,path:o.contact.path.replace('groupwriter','groupvisitor')}},{event:{...o.event,uid:'other'}}])assert.throws(()=>c.oracle({...o,...change},site,nonce,day));
 assert.deepEqual(c.mailbox({threaded:1,uids:[['uid','level','first'],[27,-1,0]]}),['27']);
 assert.throws(()=>c.mailbox({threaded:0,uids:[[27]]}));
 denial(404,'Not found',nonce);for(const [s,t] of [[302,''],[401,'Please log in'],[200,'Access denied'],[403,'Forbidden '+nonce]])assert.throws(()=>denial(s,t,nonce));
});
