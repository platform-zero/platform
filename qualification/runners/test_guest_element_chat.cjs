'use strict';
const test=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'), os=require('node:os'), path=require('node:path');
const C=require('./guest_element_contract.cjs'), UI=require('./guest_element_ui.cjs');
const {installJournal,businessLane}=require('./guest_element_writes.cjs'), {phaseInput,policyFor,chatPhase,executionPin}=require('./guest_element_phase.cjs');
const site='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', actors=Object.fromEntries(C.roles.map(r=>[r,{mxid:`@${r}:${C.server}`,...C.registration,
  upstreamSub:'test-upstream-'+r,masSub:'test-mas-'+r}]));
const binding={case:'element--workflow--web--browser',manifestSha256:'1'.repeat(64),sourceClosureSha256:'2'.repeat(64),imageSha256:'3'.repeat(64),chromiumSha256:'4'.repeat(64)};
const execution=executionPin(binding), binds=C.identityPins(site,actors), room='!supply:matrix.p0.home.arpa', event='$original', curve='A'.repeat(43), session='C'.repeat(43), cipher='f'.repeat(64);
const post={id:event,room,sender:actors.creator.mxid,type:'m.room.message',wire:'m.room.encrypted',algorithm:C.algorithm,
 senderKey:curve,session,cipher,msgtype:'m.text',body:C.text,failed:false};
const make={name:C.title,preset:'private_chat',creation_content:{'m.federate':false},initial_state:[{state_key:'',type:'m.room.encryption',content:{algorithm:C.algorithm}}]};
const backup=['1','E'.repeat(43)], backupPin=C.pin(backup);
const backupBody=JSON.stringify({algorithm:'m.megolm_backup.v1.curve25519-aes-sha2',auth_data:{public_key:backup[1]}});
const rr='rooms/'+encodeURIComponent(room), url=tail=>new URL(C.matrix+'/_matrix/client/v3/'+tail);
const journal=t=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'element-chat-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const j=installJournal(root,'install');t.after(()=>j.close());return {root,j};};

test('four distinct UI writes require a durable role-specific intent and exact request',t=>{
 const {j,root}=journal(t);
 for(const [action,role,method,tail,body] of [
   ['create-room','creator','POST','createRoom',make],['invite-member','creator','POST',rr+'/invite',{user_id:actors.member.mxid}],
   ['join-room','member','POST','join/'+encodeURIComponent(room),{}],['send-original','creator','PUT',rr+'/send/m.room.encrypted/txn1',{algorithm:C.algorithm,ciphertext:'test'}]]){
   const lane=businessLane(role,j,actors);lane.arm(action,action==='create-room'?null:room);
   assert.ok(fs.statSync(path.join(root,'element-'+action+'.intent')).isFile());assert.ok(lane.allow(url(tail),method,JSON.stringify(body)));lane.consumed();
   assert.equal(lane.allow(url(tail),method,JSON.stringify(body)),false);assert.throws(()=>lane.consumed());
 }
 assert.throws(()=>installJournal(root,'install'));assert.throws(()=>installJournal(root,'restore'));
});

test('public/unencrypted creation, foreign member, reissue and uninvited join are refused',()=>{
 for(const body of [{...make,visibility:'public'},{...make,initial_state:[]},{...make,invite:[actors.nonmember.mxid]},
   {...make,initial_state:[...make.initial_state,{state_key:'',type:'m.room.join_rules',content:{join_rule:'public'}}]}]){
   const lane=businessLane('creator',{spend(){}},actors);lane.arm('create-room',null);assert.equal(lane.allow(url('createRoom'),'POST',JSON.stringify(body)),false);
   assert.equal(lane.allow(url('createRoom'),'POST',JSON.stringify(make)),false);
 }
 const lane=businessLane('creator',{spend(){}},actors);lane.arm('invite-member',room);
 assert.equal(lane.allow(url(rr+'/invite'),'POST',JSON.stringify({user_id:actors.nonmember.mxid})),false);
 assert.throws(()=>businessLane('nonmember',{spend(){}},actors).arm('join-room',room));
});

test('recovery cannot arm creation, send, join, crypto bootstrap, relink or reset on the homeserver',()=>{
 for(const phase of ['reboot','restore'])for(const [tail,method] of [['createRoom','POST'],[rr+'/invite','POST'],['join/'+encodeURIComponent(room),'POST'],
   [rr+'/send/m.room.encrypted/txn2','PUT'],['room_keys/version','POST'],['room_keys/version/1','DELETE'],['register','POST'],['keys/device_signing/upload','POST']]){
   const lane=businessLane('member',null,actors), b=policyFor(phase,actors.member.mxid,lane,()=>true);
   assert.throws(()=>b.gate.begin());assert.throws(()=>lane.arm('join-room',room));assert.equal(b.policy(url(tail),method,'XHR',true,'{}'),false);assert.throws(()=>b.finish());
 }
 const lane=businessLane('member',{},actors), b=policyFor('install',actors.member.mxid,lane,()=>true);b.gate.begin();
 assert.ok(b.policy(url('room_keys/version'),'POST','XHR',true,backupBody,C.chat+'/'));assert.equal(b.policy(url('room_keys/version'),'POST','XHR',true,'{}'),false);
});

test('uncertain Create receipt is terminal; wrong original key is not filled on recovery',async t=>{
 const {j,root}=journal(t);let clicks=0,fills=0;
 const loc={waitFor:async()=>{},count:async()=>0,getByText:()=>({waitFor:async()=>{throw Error('uncertain');}}),locator(){return this;},
   click:async()=>{assert.ok(fs.existsSync(path.join(root,'element-key-member.intent')));clicks++;},evaluate:async()=>{fills++;}};
 const page={url:()=>C.chat,waitForFunction:async()=>{},evaluate:async()=>clicks===0?true:backup,getByRole:()=>loc};
 const args=[page,'member',actors.member.mxid,binds.member];
 for(let i=0;i<2;i++)await assert.rejects(UI.keys(...args,j,null,{}, {begin(){}}));assert.equal(clicks,1);
 await assert.rejects(UI.keys(...args,null,{keyHash:'0'.repeat(64),backupPin},{openOriginal:async()=>'A'.repeat(48)},{}));assert.equal(fills,0);
});

test('setup requires observed one-use backup and role storage writes before closing custody window',()=>{
 const lane=businessLane('member',{},actors), b=policyFor('install',actors.member.mxid,lane,()=>true);
 b.gate.begin();assert.throws(()=>b.gate.end());
 const account='user/'+encodeURIComponent(actors.member.mxid)+'/account_data/';
 for(const [tail,method,body] of [['room_keys/version','POST',backupBody],[account+'m.secret_storage.key.test','PUT',JSON.stringify({algorithm:'m.secret_storage.v1.aes-hmac-sha2'})],
   [account+'m.secret_storage.default_key','PUT',JSON.stringify({key:'test'})]])assert.ok(b.policy(url(tail),method,'XHR',true,body,C.chat+'/'));
 b.gate.end();b.finish();assert.throws(()=>b.gate.begin());
});

test('the actual shared Fetch callback supplies no committed Element document and fails closed',async()=>{
 const {fresh}=require('./guest_multi_origin.cjs');
 const {guard}=require('./guest_element_login.cjs');
 const roster=Object.fromEntries(C.roles.map(r=>[r,{login:r}]));
 const g=guard('nonmember',roster,true), mas=C.registration.masIssuer.replace(/\/$/,'');
 const calls=[]; let paused;
 const cd={on(event,fn){assert.equal(event,'Fetch.requestPaused');paused=fn;},async send(operation,params){
   if(operation==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};
   if(operation!=='Fetch.enable')calls.push([operation,params.requestId]);
 }};
 const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},async cookies(){return [];},
   async routeWebSocket(){},async newPage(){return page;},on(){},async route(){},
   async newCDPSession(p){assert.equal(p,page);return cd;},pages:()=>[page],async close(){}};
 const page={on(){}};
 const check=(...args)=>{assert.equal(args.length,5);return g.policy(...args);};
 await fresh({async newContext(){return ctx;}},[mas,'https://auth.p0.home.arpa'],
   'https://auth.p0.home.arpa',check,async()=>paused({requestId:'model',frameId:'main',resourceType:'Document',
     request:{url:mas+'/account/',method:'GET',headers:{}}}));
 assert.deepEqual(calls,[['Fetch.failRequest','model']]);
});

test('a different committed document cannot spend even an armed room intent',()=>{
 for(const committed of ['about:blank','https://matrix-auth.p0.home.arpa/account/',undefined]){
  const lane=businessLane('creator',{spend(){}},actors);lane.arm('create-room',null);
  const b=policyFor('install',actors.creator.mxid,lane,()=>true);
  assert.equal(b.policy(url('createRoom'),'POST','XHR',true,JSON.stringify(make),committed),false);assert.throws(()=>b.finish());
 }
});

test('recovery uses only the bound key and stock recovery dialog; separate setup prompt refuses',async()=>{
 const key='B'.repeat(48), original={keyHash:C.keyPin(key),backupPin}, actions=[];let mixed=false, version='1', opens=0;
 const loc=label=>({waitFor:async()=>{},count:async()=>mixed?1:0,click:async()=>actions.push(label),
   getByRole:(r,o)=>loc(o.name),locator:s=>loc(s),evaluate:async(_,v)=>{assert.equal(v.mxid,actors.member.mxid);assert.equal(v.key,key);actions.push('field');}});
 const page={url:()=>C.chat,waitForFunction:async()=>{},evaluate:async()=>[version,backup[1]],getByRole:(r,o)=>loc(o?.name??r)};
 const custody={openOriginal:async(r,b)=>{assert.equal(r,'member');assert.equal(b,binds.member);opens++;return key;}};
 const run=()=>UI.keys(page,'member',actors.member.mxid,binds.member,null,original,custody,{});
 assert.equal(await run(),original.keyHash);assert.deepEqual(actions,['Use recovery key','field','Continue','Done']);actions.length=0;
 mixed=true;await assert.rejects(run());assert.deepEqual(actions,[]);
 mixed=false;version='2';await assert.rejects(run());assert.equal(opens,1);
});

test('original signed devices, active trusted backup and independently pinned account commitments',()=>{
 const info={current:'old',original:'old',curve,ed:'B'.repeat(43),master:'D'.repeat(43),backupKey:'E'.repeat(43),version:'1',active:'1',signed:true,verified:true,trusted:true,matches:true};
 const w=C.deviceWitness(info);assert.deepEqual(w,C.deviceWitness({...info,current:'fresh'},'old'));
 for(const [k,v] of [['active','2'],['verified',false],['matches',false],['trusted',false],['original','replacement']])assert.throws(()=>C.deviceWitness({...info,current:'fresh',[k]:v},'old'));
 for(const k of ['master','ed','backupKey','curve'])assert.notDeepEqual(w,C.deviceWitness({...info,current:'fresh',[k]:'Z'.repeat(43)},'old'));
 const accounts=Object.fromEntries(C.roles.map((r,i)=>{const p=String(i).repeat(43);return [r,{keyHash:C.hash('key'+r),
   ...C.deviceWitness({...info,curve:p,ed:p,master:p,backupKey:p})}];}));
 assert.throws(()=>C.independentAccounts({...accounts,nonmember:{...accounts.nonmember,masterPin:accounts.creator.masterPin}}));
 const original={execution,bindings:binds,accounts,post:C.eventWitness(post,room,actors.creator.mxid,curve),members:cipher};
 const input={phase:'restore',binding,site,actors,original,originalPin:C.pin(original)};assert.deepEqual(phaseInput(input),binds);
 assert.throws(()=>phaseInput({...input,binding:{...binding,case:'other'}}));assert.throws(()=>phaseInput({...input,binding:{...binding,imageSha256:'5'.repeat(64)}}));
 assert.throws(()=>phaseInput({...input,originalPin:'0'.repeat(64)}));assert.throws(()=>phaseInput({...input,journalRoot:'/unused'}));
 assert.throws(()=>phaseInput({...input,actors:{...actors,creator:actors.member,member:actors.creator}}));
 assert.throws(()=>C.identityPins(site,{...actors,nonmember:{...actors.nonmember,masSub:actors.creator.masSub}}));
});

test('stock create, invite, accept and composer actions only after their own durable intents',async t=>{
 const {j,root}=journal(t), creator=businessLane('creator',j,actors), member=businessLane('member',j,actors);
 let u=C.chat, action, observed=[];
 const expected={ 'create-room':['POST','createRoom',make], 'invite-member':['POST',rr+'/invite',{user_id:actors.member.mxid}],
   'join-room':['POST',rr+'/join',{}], 'send-original':['PUT',rr+'/send/m.room.encrypted/t1',{algorithm:C.algorithm,ciphertext:'test'}]};
 function effect(label){const key={'Create room':'create-room',Invite:'invite-member',Accept:'join-room',Enter:'send-original'}[label];if(!key)return;
   assert.equal(key,action);assert.ok(fs.existsSync(path.join(root,'element-'+key+'.intent')));
   const [m,p,b]=expected[key];assert.ok((key==='join-room'?member:creator).allow(url(p),m,JSON.stringify(b)));observed.push(key);
   u=C.chat+'/#/room/'+encodeURIComponent(room);
 }
 function loc(label){return {waitFor:async()=>{},first(){return this;},getByRole:(r,o)=>loc(o?.name??r),getByText:s=>loc(s),getByLabel:s=>loc(s),
   fill:async v=>assert.ok([C.title,C.text,actors.member.mxid].includes(v)),click:async()=>effect(label),press:async k=>effect(k)};}
 const page={...loc('page'),locator:loc,url:()=>u,waitForURL:async f=>assert.ok(f(new URL(u))),waitForResponse:async f=>{const [m,path]=expected[action];
   const ack={url:()=>url(path).href,request:()=>({method:()=>m}),status:()=>200,json:async()=>({room_id:room,event_id:event})};assert.ok(f(ack));return ack;},goto:async v=>{u=v;},waitForFunction:async()=>{}};
 action='create-room';assert.equal(await UI.create(page,creator),room);action='invite-member';await UI.invite(page,creator,room,actors.member.mxid);
 action='join-room';await UI.join(page,member,room,actors);action='send-original';assert.equal(await UI.send(page,creator,room),event);creator.consumed();
 assert.deepEqual(observed,Object.keys(expected));
});

test('even a permissive peer cannot submit a MAS link form or recovery first-use action',()=>{
 for(const target of ['https://matrix-auth.p0.home.arpa/upstream/link','https://auth.p0.home.arpa/realms/p0v3/login-actions/required-action']) {
   const b=policyFor('restore',actors.creator.mxid,businessLane('creator',null,actors),()=>true);
   assert.equal(b.policy(new URL(target),'POST','Document',true,'{}'),false);assert.throws(()=>b.finish());
 }
});

test('Megolm sender/session, exact joined set and original membership events (not display names)',()=>{
 for(const [k,v] of [['type','m.notice'],['wire','m.room.message'],['sender',actors.member.mxid],['senderKey','Z'.repeat(43)],['body','other'],['failed',true]])
   assert.throws(()=>C.eventWitness({...post,[k]:v},room,actors.creator.mxid,curve));
 const joined=[{who:actors.creator.mxid,event:'$createjoin'},{who:actors.member.mxid,event:'$invitejoin'}];
 const row={rules:'invite',history:'joined',algorithm:C.algorithm,joined,invited:[]};const pin=C.membership(row,actors);
 assert.throws(()=>C.membership({...row,joined:[...joined,{who:actors.nonmember.mxid,event:'$unexpected'}]},actors));
 assert.throws(()=>C.membership({...row,invited:[actors.nonmember.mxid]},actors));
 assert.notEqual(pin,C.membership({...row,joined:[joined[0],{...joined[1],event:'$rejoin'}]},actors));
});

test('decrypted duplicate text in another event tile cannot witness the original',async()=>{
 let tileId=event;
 const tile={and(){return this;},locator(css){assert.equal(css,'.mx_EventTile_body');return {waitFor:async()=>{},innerText:async()=>C.text};},getAttribute:async()=>tileId};
 const page={goto:async u=>assert.ok(u.startsWith(C.chat+'/#/room/')),locator:()=>tile,evaluate:async()=>post};
 const row=await UI.readTile(page,room,event,actors.creator.mxid,curve);assert.equal(row.event,event);
 tileId='$duplicate';await assert.rejects(UI.readTile(page,room,event,actors.creator.mxid,curve));
});

test('reboot and restore visit all original actors separately without any INSTALL actions',async t=>{
 const accounts=Object.fromEntries(C.roles.map((r,i)=>{const key=String(i+1).repeat(43);return [r,{device:'old-'+r,curve:key,
   keyHash:C.hash(r+'key'),devicePin:C.hash(r+'device'),masterPin:C.hash(r+'master'),accountPin:C.hash(r+'account'),backupPin:C.hash(r+'backup'),
   ...(r==='nonmember'?{}:{sessionBackup:C.hash(r+'session')})}];}));
 const original={execution,bindings:binds,accounts,members:cipher,post:C.eventWitness(post,room,actors.creator.mxid,curve)};
 // Retain a coherent synthetic original sender commitment. No oracle/receipt files.
 original.accounts.creator.curve=curve;
 const active=new Set(), order=[];const browser={contexts:()=>Array.from(active),newContext:async()=>{
   assert.equal(active.size,0);let p;const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},cookies:async()=>[],
     routeWebSocket:async()=>{},newPage:async()=>p={on(){}},on(){},route:async()=>{},pages:()=>[p],close:async()=>active.delete(ctx),
     newCDPSession:async()=>({send:async()=>({frameTree:{frame:{id:'test'}}}),on(){}})};active.add(ctx);return ctx;
 }};
 const link=async role=>({policy:()=>false,signIn:async p=>{p.role=role;order.push(role);return actors[role];}});
 for(const name of ['create','invite','join','send'])t.mock.method(UI,name,()=>assert.fail('business write on readback'));
 t.mock.method(UI,'keys',async(p,r,m,b,j,old)=>{assert.equal(p.role,r);assert.equal(j,null);assert.equal(b,binds[r]);return old.keyHash;});
 t.mock.method(UI,'device',async(p,m,old)=>({device:old.device,curve:old.curve,devicePin:old.devicePin,masterPin:old.masterPin,accountPin:old.accountPin,backupPin:old.backupPin}));
 t.mock.method(UI,'readTile',async(p,id,e,s,c)=>{assert.deepEqual([id,e,s,c],[room,event,actors.creator.mxid,curve]);return original.post;});
 t.mock.method(UI,'members',async()=>cipher);t.mock.method(UI,'roster',async()=>{});
 t.mock.method(UI,'backedSession',async p=>accounts[p.role].sessionBackup);t.mock.method(UI,'denied',async p=>assert.equal(p.role,'nonmember'));
 for(const phase of ['reboot','restore']){assert.deepEqual(await chatPhase({phase,binding,site,actors,original,originalPin:C.pin(original),browser,link,custody:{openOriginal(){assert.fail('UI double owns this read');}}}),original);
   assert.deepEqual(order.splice(0),['member','creator','nonmember']);assert.equal(active.size,0);}
});

test('rendered signed-in nonmember refusal; no redirect, generic error, invitation or disclosure',async()=>{
 async function run(message,body,membership,redirect){let u=C.chat;
   const scoped={getByText:re=>({waitFor:async()=>assert.match(message,re)}),count:async()=>0,innerText:async()=>body};
   const p={url:()=>u,goto:async v=>{u=redirect?'https://auth.p0.home.arpa/':v;},waitForFunction:async(_,mxid)=>assert.equal(mxid,actors.nonmember.mxid),
     locator:()=>scoped,getByRole:()=>scoped,evaluate:async()=>membership};await UI.denied(p,room,actors.nonmember.mxid);
 }
 const no='You are not invited to this room.';await run(no,no,null,false);
 for(const args of [[no,no,'join',false],[no,no,'invite',false],[no,C.text,null,false],['Something went wrong','',null,false],[no,no,null,true]])await assert.rejects(run(...args));
});
