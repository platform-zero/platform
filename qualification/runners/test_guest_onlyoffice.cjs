'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const O=require('./guest_onlyoffice_contract.cjs'),P=require('./guest_onlyoffice_phase.cjs'),U=require('./guest_onlyoffice_ui.cjs');
const C=require('./guest_seafile_contract.cjs');const {readFileWith}=require('./guest_onlyoffice_read.cjs');
const id=n=>'00000000-0000-4000-8000-'+n.toString().padStart(12,'0'),repo=id(4),site=id(5),fileUuid=id(6);
const actors=Object.fromEntries(['author','editor','outsider'].map((r,i)=>{const login=r==='author'?'labowner':'office'+r;
  return [r,{login,subject:id(i+1),email:login+(i?'@p0.home.arpa':'@p0.invalid')}];}));
const bind=O.binding(site,actors), url=O.FILES+'/seafhttp/files/'+id(7)+'/Review.docx';
function temp(fn){const r=fs.mkdtempSync(path.join(os.tmpdir(),'office-control-'));try {fn(r);} finally {fs.rmSync(r,{recursive:true});}}
test('only a dedicated editor, unique original humans and pinned recovery bytes',()=>{
  assert.throws(()=>O.binding(site,{...actors,editor:{...actors.editor,login:'filereader',email:'filereader@p0.home.arpa'}}));
  assert.throws(()=>O.binding(site,{...actors,outsider:{...actors.outsider,subject:actors.editor.subject}}));
  const o={binding:bind,repo,fileUuid,sha256:'b'.repeat(64),authorText:'Author review '+'a'.repeat(32),editorText:'Editor review '+'c'.repeat(32)};
  const b=Buffer.from(JSON.stringify(o)+'\n');assert.deepEqual(P.original(b,O.digest(b),bind),o);
  assert.throws(()=>P.original(b,O.digest(b),O.binding(id(99),actors)));assert.throws(()=>P.original(Buffer.concat([b,b]),O.digest(b),bind));
});
test('an ambiguous edit or revocation is spent on disk, no restart or recovery writer',()=>temp(root=>{
  const j=O.journal(root,'install',bind);assert.throws(()=>j.spend('author-edit'));
  for(const a of O.actions) {j.spend(a);assert.throws(()=>j.spend(a));assert.equal(fs.readFileSync(path.join(root,'office-'+a+'.intent'),'utf8'),bind+'\n'+a+'\n');}
  j.complete();j.close();assert.throws(()=>O.journal(root,'install',bind));assert.throws(()=>O.journal(root,'restore',bind));
}));
test('uncertain install fenced even with no final oracle',()=>temp(root=>{
  const j=O.journal(root,'install',bind);for(const a of O.actions.slice(0,3))j.spend(a);assert.throws(()=>j.complete());j.close();
  assert.throws(()=>O.journal(root,'install',bind));assert.equal(fs.existsSync(path.join(root,'office-grant-editor.intent')),false);
}));
test('authorize just the selected direct editor and one attributed socket',()=>{
  const g=O.editorBoundary(repo,'install','author','author-edit'),frame={},parentURL=O.item(repo),frameURL=O.OFFICE+'/10.0.0-169/web-apps/apps/documenteditor/main/index.html';
  assert.ok(g.bootstrap({main:true,frameURL:parentURL,url:O.OFFICE+'/web-apps/apps/api/documents/api.js',type:'Script',method:'GET'}));
  const q={frame,parentURL,frameURL,url:frameURL,type:'Document',method:'GET'};assert.equal(g.request(q),false);g.bind(frame,'doc-1');assert.ok(g.request(q));
  const asset={...q,url:O.OFFICE+'/sdkjs/word/sdk-all.js',type:'Script'};assert.ok(g.request(asset));
  for(const bad of [{frame:{}},{parentURL:O.item(id(22))},{frameURL:O.FILES+'/'},{method:'POST'},{url:O.FILES+'/sdkjs/a.js'},{url:O.OFFICE+'/internal/a.js'}])assert.equal(g.request({...asset,...bad}),false);
  const s={frame,parentURL,frameURL,url:'wss://office.p0.home.arpa/10.0.0-169/doc/doc-1/c/?EIO=4&transport=websocket',origin:O.OFFICE};
  assert.equal(g.socket(s),false);g.arm('author-edit');
  for(const phase of ['install','reboot','restore']) {
    const view=O.editorBoundary(repo,phase,'author','observe');view.bind(frame,'doc-1');
    assert.throws(()=>view.arm('author-edit'));assert.equal(view.socket(s),false);view.close();
  }
  assert.throws(()=>g.ready());for(const bad of [{frame:{}},{parentURL:O.FILES+'/'},{origin:O.FILES},{url:s.url.replace('doc-1','doc-2')},{url:s.url+'&other=x'}])assert.equal(g.socket({...s,...bad}),false);
  assert.ok(g.socket(s));g.ready();assert.equal(g.socket(s),false);g.close();assert.equal(g.request(asset),false);assert.throws(()=>g.ready());
});
function form(email,perm) {const b='--disposableFixture';return [['share_type','user'],['permission',perm],['username',email]].map(([k,v])=>b+'\r\nContent-Disposition: form-data; name="'+k+'"\r\n\r\n'+v+'\r\n').join('')+b+'--';}
test('only one journal-armed private root grant/revocation to original Office editor',()=>{
  const email=actors.editor.email, args={main:true,documentURL:C.MINE,url:C.grant(repo),method:'PUT',body:form(email,'rw')};
  const grant=()=>O.fileGate('install','author','grant-editor',repo,email);const unarmed=grant();assert.equal(unarmed.write(args),false);assert.throws(()=>unarmed.arm('grant-editor'));
  for(const bad of [{body:form('filereader@p0.home.arpa','rw')},{body:form(email,'r')},{main:false},{url:C.grant(id(40))}]) {
    const g=grant();g.arm('grant-editor');assert.equal(g.write({...args,...bad}),false);assert.equal(g.write(args),false);assert.throws(()=>g.done());
  }
  const g=grant();g.arm('grant-editor');assert.ok(g.write(args));g.done();assert.equal(g.write(args),false);assert.throws(()=>g.done());
  const d=O.fileGate('install','author','revoke-editor',repo,email);d.arm('revoke-editor');const u=C.grant(repo)+'&share_type=user&username='+encodeURIComponent(email);
  const other=O.fileGate('install','author','revoke-editor',repo,email);other.arm('revoke-editor');
  assert.equal(other.write({...args,method:'DELETE',body:null,url:u.replace('officeeditor','other')}),false);assert.throws(()=>other.done());
  assert.ok(d.write({...args,method:'DELETE',body:null,url:u}));d.done();
  for(const phase of ['reboot','restore'])assert.throws(()=>O.fileGate(phase,'author','grant-editor',repo,email).arm('grant-editor'));
});
test('signed upload URL cannot authorize a different file or a truncated body',()=>{
  const seed=P.codec('seed',Buffer.alloc(0)),path=C.FILES+'/seafhttp/upload-aj/'+id(3);
  const wire=Buffer.concat([Buffer.from('--boundary1\r\nContent-Disposition: form-data; name="file"; filename="Review.docx"\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n\r\n'),seed,Buffer.from('\r\n--boundary1--\r\n')]);
  function attempt(bytes){const g=O.fileGate('install','author','upload',repo,actors.editor.email);g.seed(seed);g.arm('upload');g.uploadTarget(path);
    return g.write({main:true,documentURL:C.FILES+'/library/'+repo+'/'+encodeURIComponent(O.LIB)+'/',method:'POST',url:path+'?ret-json=1',
      proof:{type:'multipart/form-data; boundary=boundary1',entries:bytes&&[{bytes:bytes.toString('base64')}]}});}
  assert.ok(attempt(wire));assert.equal(attempt(null),false);const changed=Buffer.from(wire);changed[wire.indexOf(seed)+3]^=1;
  assert.equal(attempt(changed),false);assert.equal(attempt(wire.subarray(0,-4)),false);
});
function transport(bytes,link=url,uuid=fileUuid) {
  const r=(path,bytes)=>({path,bytes,status:200,redirected:false});return {
    nativeGet:async path=>r(path,Buffer.from(JSON.stringify(path.includes('/detail/')?{name:O.FILE,size:bytes.length,file_uuid:uuid}:link))),
    transferGet:async path=>{assert.equal(path,new URL(url).pathname);return r(path,bytes);}};
}
test('independent Files master bytes; no foreign transfer, absent/mismatched UUID or metadata marker',async()=>{
  const seed=P.codec('seed',Buffer.alloc(0)),text='Original synthetic private Office document.';
  const read=readFileWith(transport(seed));assert.deepEqual(await P.saved(read,repo,fileUuid,[text],null,false),{fileUuid,sha256:O.digest(seed)});
  for(const args of [[seed,O.OFFICE+'/seafhttp/files/'+id(7)+'/Review.docx'],[seed,url+'?next=1'],[seed,url,null]])
    await assert.rejects(readFileWith(transport(...args))(repo,O.FILE));
  await assert.rejects(P.saved(read,repo,id(44),[text],null,false));await assert.rejects(P.saved(read,repo,fileUuid,['different paragraph'],null,false));
});
function editorModel(shared,docFrame,match=true) {
  const events=[];let current='',search='';const root={};const wait=async()=>{};
  const f={url:()=>docFrame,parentFrame:()=>root,locator:sel=>({waitFor:wait,click:async()=>{assert.equal(sel,'#id_viewer_overlay');events.push('focus');}}),
    getByText:name=>({waitFor:async()=>{if(name==='Home')return;assert.ok(name instanceof RegExp && name.test(search.startsWith('Not in')?'No results found':match?'1 of 1':'No results found'));}}),
    getByRole:(role,opt)=>{assert.equal(role,'textbox');assert.ok(opt.name.test('Search'));return {waitFor:wait,fill:async s=>{search=s;events.push('find');},press:wait};}};
  const lib=C.FILES+'/library/'+repo+'/'+encodeURIComponent(O.LIB)+'/',dir=C.FILES+'/api/v2.1/repos/'+repo+'/dir/?p=%2F';
  const reply=u=>({url:()=>u,status:()=>200,frame:()=>root,request:()=>({method:()=>'GET',redirectedFrom:()=>null,isNavigationRequest:()=>u===O.item(repo)}),
    json:async()=>({user_perm:'rw',dirent_list:[{name:O.FILE,type:'file'}]})});
  const p={url:()=>current,mainFrame:()=>root,frames:()=>[f],goto:async u=>{current=u;events.push(u);return reply(u);},
    getByRole:(role,{name})=>{assert.equal(role,'link');return {waitFor:wait,getAttribute:async()=>name===O.LIB?lib:O.item(repo),click:async()=>{current=name===O.LIB?lib:O.item(repo);if(name===O.FILE)events.push(current);}};},
    waitForResponse:async cb=>{const r=reply(current===lib?O.item(repo):dir);assert.ok(cb(r));return r;},waitForURL:async u=>assert.equal(u,current),
    frameLocator:()=>({locator:()=>({waitFor:wait})}),keyboard:{press:async key=>events.push(key),type:async t=>events.push(t)}};
  return {events,p,b:{ready:()=>events.push('attributed'),close:()=>events.push('closed')}};
}
test('Files link precedes canvas edit and save; wrong editor origin never receives keyboard input',async()=>{
  const marker='Editor review '+'f'.repeat(32);const model=editorModel(true,O.OFFICE+'/web-apps/apps/documenteditor/main/index.html');
  await U.edit(model.p,repo,true,marker,a=>model.events.push(a),model.b);
  assert.deepEqual(model.events,['editor-edit',C.SHARED,O.item(repo),'attributed','focus','Control+End','Enter',marker,'Control+s',C.MINE,'closed']);
  const bad=editorModel(false,O.FILES+'/web-apps/apps/documenteditor/main/index.html');
  await assert.rejects(U.edit(bad.p,repo,false,'Author review '+'c'.repeat(32),()=>{},bad.b));assert.ok(!bad.events.includes('focus'));
});
test('reopen searches in the UI; requires a positive result, not a search box echo',async()=>{
  const markers=['Author review '+'a'.repeat(32),'Editor review '+'b'.repeat(32)];
  for(const good of [true,false]) {const m=editorModel(false,O.OFFICE+'/web-apps/apps/documenteditor/main/index.html',good);
    const run=U.findSaved(m.p,repo,markers,m.b);if(good) await run;else await assert.rejects(run);
    assert.ok(!m.events.includes('Control+s') && !m.events.includes('Enter') && markers.every(v=>!m.events.includes(v)));
  }
});
test('editor uses actual keyboard only after irreversible spend',async()=>{
  const calls=[];await assert.rejects(U.edit({},repo,true,'Editor review '+'c'.repeat(32),a=>{calls.push(a);throw Error('disk full');},null),/disk full/);
  assert.deepEqual(calls,['editor-edit']);
});
