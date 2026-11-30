#!/usr/bin/env node
'use strict';
// In-memory test vectors and disposable intent files. No consent for an actual site,
// browser service, account credential, session, installer or phase receipt.
const test=require('node:test'), assert=require('node:assert/strict'), crypto=require('node:crypto');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {ORIGIN,hash,fromPolicy,verifyDecisions,termsMessage,boardMessage,manualInstall,requireManual,slot,privateRecord}=require('../runners/guest_planka_custody.cjs');
const {guard,socketURL,clientFrame}=require('../runners/guest_planka_transport.cjs');
const {plankaPhase,checkBoard,oracleOf,payload,refusal}=require('../runners/guest_planka_phase.cjs');
const roles=['setup','editor','nonmember'];
function vector(){
  const keys=Object.fromEntries(roles.map(r=>[r,crypto.generateKeyPairSync('ed25519')]));
  const policy=Buffer.from(['P0-COMMISSION-PLANKA1','owner-login=specowner','owner-email=specowner@example.invalid','qbittorrent=accept-notice',
    'planka-editor=speceditor','planka-nonmember=specvisitor',...roles.map(r=>'planka-'+r+'-public-key='+keys[r].publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('hex')),'Offline unit vector, not a user agreement.',''].join('\n'));
  const binding={service:'planka--workflow--web--browser',policySha256:hash(policy),siteSha256:hash('offline unit vector'),caseId:crypto.randomUUID()};
  const b=fromPolicy(binding,policy),fixture={boardId:'2',projectId:'1',users:{setup:'11',editor:'12',nonmember:'13'}};
  const sign=(r,s)=>crypto.sign(null,Buffer.from(s),keys[r].privateKey).toString('hex');
  const decisions=Object.fromEntries(roles.map(r=>[r,sign(r,termsMessage(b,r,fixture.users[r]))]));
  return {policy,binding,b,fixture,decisions,boardSignature:sign('setup',boardMessage(b,fixture))};
}
const sandbox=t=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'planka-offline-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));return root;};
test('requires three individually signed manual receipts against the ORIGINAL policy keys, board, invocation and notice',()=>{
  const {b,policy,binding,fixture,decisions,boardSignature}=vector();assert.match(verifyDecisions(b,fixture,decisions,boardSignature),/^[0-9a-f]{64}$/);
  for(const bad of [{...decisions,setup:''},{...decisions,editor:decisions.nonmember},{editor:true,nonmember:true,setup:true}])assert.throws(()=>verifyDecisions(b,fixture,bad,boardSignature));
  for(const bad of [{...b,siteSha256:'a'.repeat(64)},{...b,noticeSha256:'b'.repeat(64)},{...b,caseId:crypto.randomUUID()},
    {...b,people:{...b.people,nonmember:b.people.editor}}])assert.throws(()=>verifyDecisions(bad,fixture,decisions,boardSignature));
  assert.throws(()=>verifyDecisions(b,{...fixture,boardId:'99'},decisions,boardSignature));
  assert.throws(()=>fromPolicy(binding,Buffer.concat([policy,Buffer.from('\n')])));
  const old=Buffer.from(policy.toString().replace('PLANKA1','V1'));assert.throws(()=>fromPolicy({...binding,policySha256:hash(old)},old));
});
test('fences manual steps before handoff; an interrupted ceremony is not resumable in ANY phase',async t=>{
  const v=vector(),root=sandbox(t),actions=[];
  const args={...v,root,phase:'install',perform:async action=>{assert.ok(fs.existsSync(path.join(root,'planka-install-'+action+'.intent')));actions.push(action);throw Error('lost acknowledgement');},finish:()=>assert.fail()};
  await assert.rejects(manualInstall(args),/lost acknowledgement/);await assert.rejects(manualInstall(args),/EEXIST/);
  for(const phase of ['reboot','restore'])await assert.rejects(manualInstall({...args,phase}),/fresh manual/);
  assert.deepEqual(actions,['setup-terms']);assert.throws(()=>requireManual(root,v.b,verifyDecisions(v.b,v.fixture,v.decisions,v.boardSignature)));
});
test('missing setup decision prevents even the first account handoff',async t=>{
  const v=vector(),root=sandbox(t),calls=[];
  await assert.rejects(manualInstall({...v,root,phase:'install',perform:a=>{calls.push(a);return {accepted:true};},finish:()=>assert.fail()}),/missing individual/);
  assert.deepEqual(calls,['setup-terms']);assert.ok(!fs.existsSync(path.join(root,'planka-install-create-editor.intent')));
});
test('recovery consumes only original ceremony and INSTALL pin, cannot arm a fixture intent',async t=>{
  const v=vector(),root=sandbox(t),calls=[];await manualInstall({...v,root,phase:'install',perform:a=>{calls.push(a);if(a.endsWith('-terms')){const r=a.split('-')[0];return {userId:v.fixture.users[r],signature:v.decisions[r]};}},finish:()=>v});
  assert.deepEqual(calls,['setup-terms','create-editor','create-nonmember','create-private-project','create-board','grant-board-editor','editor-terms','nonmember-terms']);
  const commitment=verifyDecisions(v.b,v.fixture,v.decisions,v.boardSignature);requireManual(root,v.b,commitment);
  // Not a suite result: malformed bytes must never get far enough to ask for a password.
  assert.throws(()=>privateRecord(root,'oracle','restore'),/ENOENT/);
  privateRecord(root,'oracle','install','offline-vector');
  assert.throws(()=>privateRecord(root,'oracle','install','replacement'),/EEXIST/);
  let touched=false;for(const phase of ['reboot','restore']){
    assert.throws(()=>privateRecord(root,'oracle',phase,'replacement'),/scope/);
    await assert.rejects(plankaPhase({...v,root,phase,originalPin:'1'.repeat(64),password:()=>{touched=true;}}),/original INSTALL/);
    for(const action of ['create-card','move','editor-terms'])assert.throws(()=>slot(root,phase,action,commitment),/phase action/);
  }assert.equal(touched,false);assert.equal(fs.readdirSync(root).some(s=>/restore|reboot/.test(s)),false);
});
test('native HTTP and Sails compete for the SAME one-use scoped write; guest cannot grant or accept',()=>{
  const f={boardId:'2',projectId:'1'},g=guard('install','editor',f),cp='/api/cards/5',http=(p,m,x)=>g.http(new URL(p,ORIGIN),m,'XHR',true,JSON.stringify(x));
  g.bindCard('5');g.bindTodo('3');const ok=payload({listId:'4'},{position:Number.isSafeInteger});g.arm('PATCH',cp,ok);
  for(const extra of [{listId:'7'},{listId:'4',role:'editor'}]){
    const wrong=guard('install','editor',f);wrong.bindCard('5');wrong.arm('PATCH',cp,ok);
    assert.equal(wrong.api(cp,'PATCH',extra),false);assert.equal(wrong.api(cp,'PATCH',{listId:'4'}),false);assert.throws(wrong.spent);
  }
  assert.equal(clientFrame('421["patch",{"url":"/api/cards/5","method":"patch","data":{"listId":"4","position":7}}]',g),true);g.spent();
  assert.equal(clientFrame('42["arbitrary",{}]',g),false);
  g.arm('POST',cp+'/comments',payload({text:'offline'}));assert.equal(http(cp+'/comments','POST',{text:'offline'}),true);g.spent();
  for(const p of ['/api/users','/api/access-tokens/accept-terms','/api/boards/2/board-memberships','/api/lists/999/cards'])assert.throws(()=>g.arm('POST',p,()=>true));
  assert.equal(http(cp,'PATCH',{listId:'4'}),false);assert.throws(g.spent);
  for(const [phase,role] of [['install','nonmember'],['install','anonymous'],['restore','editor'],['reboot','editor']])assert.throws(()=>guard(phase,role,f).arm('POST','/api/boards/2/lists',()=>true));
  assert.equal(socketURL('wss://planka.p0.home.arpa/socket.io/?EIO=4&transport=websocket'),true);
  for(const s of ['wss://planka.p0.home.arpa/other?EIO=4&transport=websocket','wss://other.invalid/socket.io/?EIO=4&transport=websocket'])assert.equal(socketURL(s),false);
});
test('boardUser editor is not a project manager; correct board, membership, move, authors and original IDs required',()=>{
  const {b,fixture:f}=vector(),name='test',project={item:{name:'Private test',id:'1',type:'private'},included:{projectManagers:[{projectId:'1',userId:'11'}]}};
  const board={item:{name:'Board test',id:'2',projectId:'1'},included:{lists:[{id:'3',boardId:'2',name:'Todo'},{id:'4',boardId:'2',name:'Done'}],boardMemberships:[{boardId:'2',userId:'12',role:'editor'}]}};
  checkBoard(project,board,f,b,name);board.included.boardMemberships.push({boardId:'2',userId:'13',role:'viewer'});assert.throws(()=>checkBoard(project,board,f,b,name));board.included.boardMemberships.pop();
  project.included.projectManagers.push({projectId:'1',userId:'12'});assert.throws(()=>checkBoard(project,board,f,b,name));
  const card={id:'5',boardId:'2',creatorUserId:'12',listId:'4',name,description:'Original private shift note'},comment={id:'6',cardId:'5',userId:'12',text:'Moved after shift review'};
  const oracle=oracleOf(board,card,[comment],f,'vector',name);assert.equal(oracle.commentId,'6');assert.equal(oracle.todoId,'3');
  for(const change of [{creatorUserId:'11'},{listId:'3'},{boardId:'1'}])assert.throws(()=>oracleOf(board,{...card,...change},[comment],f,'vector',name));
  assert.throws(()=>oracleOf(board,card,[{...comment,userId:'11'}],f,'vector',name));
  assert.notDeepEqual(oracleOf(board,card,[{...comment,id:'99'}],f,'vector',name),oracle);
});
test('login gate on a protected route cannot impersonate signed-in nonmembership',async()=>{
  const o={boardId:'2',cardId:'5',description:'unique private description',name:'private shift',comment:'unique private comment'},urls=[];
  const page={goto:async url=>urls.push(url),url:()=>ORIGIN+'/login',getByText:()=>({waitFor:async()=>{throw Error('not rendered');}}),
    locator:q=>q==='body'?{innerText:async()=>'Log in'}:{waitFor:async()=>{}}};
  await refusal(page,null,o);assert.deepEqual(urls,[ORIGIN+'/boards/2',ORIGIN+'/cards/5']);
  await assert.rejects(refusal(page,{display:'ordinary visitor'},o),/not rendered/);
  let current,status=404,body='ordinary visitor';const reads=[];
  const signedIn={goto:async u=>{current=u;},url:()=>current,getByText:x=>({waitFor:async()=>{
    assert.ok(x==='ordinary visitor' || x.test((current.includes('/boards/')?'Board':'Card')+' not found'));
  }}),locator:q=>q==='body'?{innerText:async()=>body}:{isVisible:async()=>false},
    evaluate:async(_fn,{path})=>{reads.push(path);return {status};}};
  await refusal(signedIn,{display:'ordinary visitor'},o);assert.deepEqual(reads,['/api/boards/2','/api/cards/5']);
  status=200;await assert.rejects(refusal(signedIn,{display:'ordinary visitor'},o),/wrong native read/);
  status=403;body=o.comment;await assert.rejects(refusal(signedIn,{display:'ordinary visitor'},o),/private content visible/);
});
