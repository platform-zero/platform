'use strict';
// Exercise sequencing and comparisons with observation stubs, not a simulated DoneTick server.
const test=require('node:test'), assert=require('node:assert/strict');
const {assignedPhase,recoveryRead,taskUI,writeFence}=require('./guest_donetick_tasks.cjs');
const app='https://donetick.p0.home.arpa', site='a'.repeat(64);
const people=Object.fromEntries(['owner','assignee','nonmember','visitor'].map((r,i)=>[r,{login:'test'+r,
  subject:'aaaa0000-0000-4000-8000-00000000000'+i}]));
function observations(phase,options={}){
  const calls=[], intents=[]; let pending;
  const mutations={requestMembership:['assignee','request-membership'],approve:['owner','approve-assignee'],
    createList:['owner','create-list'],createTask:['owner','create-task'],assign:['owner','assign-task'],complete:['assignee','complete-task']};
  return {calls,intents,input:{phase,people,site,original:null,
    intent:phase==='install'?async a=>{ assert.equal(pending,undefined); pending=a; intents.push(a); }:null,
    use:async(role,fn)=>fn(new Proxy({}, {get:(_,op)=>async(...args)=>{
      calls.push([role,op,...args]);
      if (op in mutations){ assert.equal(phase,'install'); assert.deepEqual(mutations[op],[role,pending]); pending=undefined;
        if(options.lost===op)throw Error('uncertain click');
        if(op==='approve'||op==='assign')assert.equal(args[0],people.assignee.login);
        if(op==='requestMembership')assert.equal(args[0],'scoped-code');
        return {createList:app+'/lists/11',createTask:app+'/chore/27'}[op]; }
      if(op==='circleCode'){assert.equal(role,'owner'); assert.equal(phase,'install'); return 'scoped-code';}
      if(op==='openListed'){assert.equal(args[0].list,app+'/lists/11'); assert.equal(args[0].task,app+'/chore/27');
        assert.equal(args[2],people.assignee.login); return;}
      assert.equal(op,'history'); assert.equal(args[0],app+'/chore/27'); assert.equal(args[2],people.assignee.login);
      return role==='assignee'?options.event??31:options.ownerEvent??31;
    }}))}};
}
async function install(){const x=observations('install');return {x,o:await assignedPhase(x.input)};}
test('owner approves, creates and assigns; only assignee completes; both see the same completion',async()=>{
 const {x,o}=await install();assert.equal(o.event,31);
 assert.deepEqual(x.intents,['request-membership','approve-assignee','create-list','create-task','assign-task','complete-task']);
 assert.deepEqual(x.calls.filter(c=>c[1]==='openListed').map(c=>[c[0],c.at(-1)]),
   [['assignee','Assigned to me'],['assignee','Completed'],['owner','Completed']]);
 assert.equal(x.calls.find(c=>c[1]==='complete')[2],x.calls.find(c=>c[1]==='history')[3]);
});
test('reboot and restore read only the original records, as both original people',async()=>{
 const {o}=await install();for(const phase of ['reboot','restore']){
   const x=observations(phase);assert.deepEqual(await assignedPhase({...x.input,original:o}),o);
   assert.deepEqual(x.calls.map(c=>c.slice(0,2)),[['assignee','openListed'],['assignee','history'],['owner','openListed'],['owner','history']]);
   assert.equal(recoveryRead(app+'/api/v1/chores/27/history','GET',o),true);
   for(const m of ['GET','POST','PUT','PATCH','DELETE'])assert.equal(recoveryRead(app+'/api/v1/chores/27/do',m,o),false);
   assert.equal(recoveryRead(app+'/api/v1/chores/28/history','GET',o),false);
   assert.equal(recoveryRead(app+'/api/v1/chores/27','POST',o),false);
   assert.equal(recoveryRead('https://donetick-native.p0.home.arpa/','GET',o),false);
 }
});
test('replaced site, assignee, event, unexpected restore journal or foreign task is refused',async()=>{
 const {o}=await install(), x=observations('restore');
 for(const changes of [{site:'0'.repeat(64)},{people:{...people,assignee:people.owner}},
   {people:{...people,assignee:{...people.assignee,login:'replacement'}}},{intent:()=>{}},
   {original:{...o,task:'https://example.invalid/chore/27'}}])
   await assert.rejects(()=>assignedPhase({...x.input,original:o,...changes}));
 assert.equal(x.calls.length,0);
 await assert.rejects(()=>assignedPhase({...observations('restore',{event:32}).input,original:o}));
 await assert.rejects(()=>assignedPhase(observations('install',{ownerEvent:32}).input));
});
test('Playwright leaf selects the assignee, enters the original note and requires a visible matching history author',async()=>{
 const trace=[], note='Checked supplies '+ '1'.repeat(24), author=people.assignee.login;
 let renderedAuthor=author, responseId='27', hits=1;
 const loc=(key='')=>({key,getByRole:(r,o={})=>loc(`${key}/${r}:${o.name??''}`),getByText:t=>loc(`${key}/text:${t}`),
   filter:({has})=>loc(`${key}[has ${has.key}]`),click:async()=>trace.push(['click',key]),
   fill:async v=>trace.push(['fill',key,v]),count:async()=>1,waitFor:async()=>{
     if(key.includes('/list:History/listitem:[has /text:'+note+']/group:Completed by/text:'))
       assert.ok(key.endsWith('text:'+renderedAuthor),'completion author not rendered');
     trace.push(['visible',key]);
   }});
 const frame={},p={...loc(),url:()=>app+'/chore/27',mainFrame:()=>frame,waitForResponse:async match=>{
   const r={url:()=>app+'/api/v1/chores/'+responseId+'/history',frame:()=>frame,request:()=>({method:()=>'GET',resourceType:()=>'fetch'}),
     status:()=>200,json:async()=>({res:Array.from({length:hits},()=>({id:31,notes:note}))})};
   assert.ok(match(r),'wrong history target'); return r; }};
 const ui=taskUI(p,author); await ui.assign(author); await ui.complete(note);
 assert.deepEqual(trace,[['click','/button:Edit task'],['click','/combobox:Assignee'],['click','/option:'+author],
   ['click','/button:Save'],['visible','/group:Assignee/text:'+author],['click','/button:Complete task'],
   ['fill','/textbox:Completion note',note],['click','/button:Confirm completion']]);
 const read=()=>ui.history(p.url(),note,author); assert.equal(await read(),31);
 renderedAuthor='someoneelse'; await assert.rejects(read,/author not rendered/);
 renderedAuthor=author; hits=2; await assert.rejects(read); hits=1; responseId='28'; await assert.rejects(read,/wrong history target/);
});
test('only one armed write for that actor, method and original task',()=>{
 const owner=writeFence('owner'), member=writeFence('assignee'), task=app+'/chore/27', done=app+'/api/v1/chores/27/do';
 assert.throws(()=>owner.arm('complete-task',task));assert.equal(member.consume(done,'POST'),false);
 member.arm('complete-task',task);assert.throws(()=>member.done());assert.throws(()=>member.arm('complete-task',task));
 for(const [url,m] of [[done,'PUT'],[done+'?again=1','POST'],[done.replace('/27/','/28/'),'POST']])
   assert.equal(member.consume(url,m),false);
 assert.equal(member.consume(done,'POST'),true);assert.equal(member.consume(done,'POST'),false);member.done();
});
test('lost completion acknowledgement stops with intent spent, no readback or retry',async()=>{
 const x=observations('install',{lost:'complete'});await assert.rejects(()=>assignedPhase(x.input),/uncertain click/);
 assert.equal(x.calls.at(-1)[1],'complete');assert.equal(x.intents.at(-1),'complete-task');
});
