'use strict';
// In-memory phase-order control. Fake Files/UI return no evidence outside this
// process. Real phase, journal, native response checks, codec and oracle pin.
const test=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawnSync}=require('node:child_process');const O=require('./guest_onlyoffice_contract.cjs'),P=require('./guest_onlyoffice_phase.cjs');
const U=require('./guest_onlyoffice_ui.cjs'), C=require('./guest_seafile_contract.cjs');
const id=n=>'00000000-0000-4000-8000-'+n.toString().padStart(12,'0'), site=id(1),repo=id(2),fileUuid=id(3);
const roles=['author','editor','outsider'];const actors=Object.fromEntries(roles.map((role,i)=>{
  const login=i?'office'+role:'labowner';return [role,{login,email:login+(i?'@p0.home.arpa':'@p0.invalid'),subject:id(10+i)}];}));
// A bounded edited Word package, not merely a string return from the readback verifier.
function edited(bytes,marker) {
  assert.match(marker,/^(?:Author|Editor) review [a-f0-9]{32}$/);
  const r=spawnSync('/usr/bin/python3',['-IB','-c',`import sys,io,zipfile
z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read()));o=io.BytesIO()
with zipfile.ZipFile(o,'w') as w:
 for k in z.namelist():
  b=z.read(k);w.writestr(k,b.replace(b'<w:sectPr>',b'<w:p><w:r><w:t>'+sys.argv[1].encode()+b'</w:t></w:r></w:p><w:sectPr>') if k=='word/document.xml' else b)
sys.stdout.buffer.write(o.getvalue())`,marker],{input:bytes,timeout:5000});assert.equal(r.status,0);return r.stdout;
}
function modelPage(role,actor,ends,hidden,showError=true) {
  let url;const frame={};const context={pages:()=>[p],browser:()=>({contexts:()=>ends.closed?[]:[context]})};
  const resp=where=>({url:()=>where,status:()=>where===C.SESSION?202:200,frame:()=>frame,
    request:()=>({redirectedFrom:()=>null,method:()=>'GET',isNavigationRequest:()=>true}),fromServiceWorker:()=>false,headerValue:async()=>null,json:async()=>({name:actor.login,email:actor.email,is_staff:0}),
    headerValues:async name=>[({'x-auth-request-user':actor.subject,'x-auth-request-preferred-username':actor.login,
      'x-auth-request-email':actor.email,'x-auth-request-groups':role==='author'?'operators,users':'files-web'})[name]]});
  const loc={getByText:()=>loc,getByRole:()=>loc,click:async()=>{},waitFor:async()=>{},filter:opts=>{
    if(opts.hasText) assert.ok(showError && opts.hasText.test('Unable to view file'));return loc;},isVisible:async()=>false,count:async()=>0,innerText:async()=>'Unable to view file'};
  const p={context:()=>context,mainFrame:()=>frame,url:()=>url,goto:async u=>{url=u;return resp(u);},getByRole:()=>loc,locator:()=>loc,content:async()=>hidden??'<p>Unable to view file</p>',
    waitForResponse:async match=>{const r=resp(O.FILES+'/api2/account/info/');assert.ok(match(r));return r;}};return p;
}
test('one fixture, two separately attributed edits, revocation, both signed-in denials; recovery has no write authority',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'office-phase-'));t.after(()=>fs.rmSync(root,{recursive:true}));
  let bytes,current,grant=false,leak;const sessions=[],business=[];
  async function withActor(s,fn) {const ends={closed:false};current=s;sessions.push([s.role,s.action]);
    if(s.action==='denied')assert.equal(s.boundary,null);
    const p=modelPage(s.role,actors[s.role],ends,s.role==='outsider'?leak:null);
    p.evaluate=async(_,args)=>{
      const u=new URL(args.path,C.FILES);assert.equal(s.role,'author');assert.equal(s.action,'saved');
      assert.ok(require('./guest_onlyoffice_session.cjs').appHop(s,p.url(),u,'GET','Fetch',true));
      const transfer=args.path.startsWith('/seafhttp/');assert.equal(args.credentials,transfer?'omit':'same-origin');
      const r=await ownerTransport[transfer?'transferGet':'nativeGet'](args.path);return {...r,encoded:r.bytes.toString('base64')};
    };
    try {await fn(p);} finally {ends.closed=true;}}
  const token='a'.repeat(32),signed=O.FILES+'/seafhttp/files/'+token+'/'+O.FILE;
  const response=(path,bytes)=>({status:200,path,redirected:false,bytes});
  const ownerTransport={nativeGet:async p=>response(p,Buffer.from(JSON.stringify(p.includes('/detail/')?
    {name:O.FILE,file_uuid:fileUuid,size:bytes.length}:signed))),transferGet:async p=>response(p,bytes)};
  const written=(action,repoID,spend,url,method,body,beforeWrite,proof)=>{
    assert.equal(current.phase,'install');assert.equal(current.role,'author');assert.equal(current.repo,repoID);
    spend(action);assert.ok(fs.existsSync(path.join(root,'office-'+action+'.intent')));beforeWrite?.();
    const documentURL=action==='upload'?O.FILES+'/library/'+repo+'/'+encodeURIComponent(O.LIB)+'/':C.MINE;
    assert.ok(current.fileGate.write({main:true,documentURL,url,method,body,proof}));business.push(action);
  };
  t.mock.method(U,'create',async(p,a,s)=>{assert.equal(a,actors.author);written('create',undefined,s,O.FILES+'/api2/repos/?from=web','POST',JSON.stringify({name:O.LIB,passwd:''}));return repo;});
  t.mock.method(U,'upload',async(p,r,b,s,g)=>{const u=O.FILES+'/seafhttp/upload-aj/'+token;g.seed(b);
    const wire=Buffer.concat([Buffer.from('--abcdefgh\r\nContent-Disposition: form-data; name="file"; filename="Review.docx"\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n\r\n'),b,Buffer.from('\r\n--abcdefgh--')]);
    written('upload',repo,s,u+'?ret-json=1','POST',null,()=>g.uploadTarget(u),{type:'multipart/form-data; boundary=abcdefgh',entries:[{bytes:wire.toString('base64')}]});bytes=b;});
  t.mock.method(U,'edit',async(p,r,shared,marker,s,b)=>{assert.equal(current.phase,'install');assert.equal(shared,grant);assert.equal(current.role,shared?'editor':'author');
    const a=current.action;s(a);assert.ok(fs.existsSync(path.join(root,'office-'+a+'.intent')));bytes=edited(bytes,marker);business.push(a);});
  t.mock.method(U,'changeShare',async(p,r,a,to,s)=>{assert.notEqual(to,grant);assert.equal(a,actors.editor);assert.equal(r,repo);
    const sep='--abcdefgh', form=[['share_type','user'],['permission','rw'],['username',a.email]].map(([k,v])=>sep+'\r\nContent-Disposition: form-data; name="'+k+'"\r\n\r\n'+v+'\r\n').join('')+sep+'--';
    written(to?'grant-editor':'revoke-editor',repo,s,C.grant(repo)+(to?'':'&share_type=user&username='+encodeURIComponent(a.email)),to?'PUT':'DELETE',to?form:null);grant=to;});
  t.mock.method(U,'aclPanel',async()=>assert.equal(grant,false));t.mock.method(U,'findSaved',async()=>assert.equal(current.action,'observe'));
  t.mock.method(require('./guest_onlyoffice_session.cjs'),'actorSessions',()=>withActor);
  t.mock.method(require('./guest_onlyoffice_session.cjs'),'anonymous',async(_,r)=>{assert.equal(r,repo);sessions.push(['anonymous','empty-login']);});
  const policyBytes=Buffer.from('P0-COMMISSION-OFFICE-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\noffice=dedicated-document\nOffline notice\n');
  const common={site,actors,policyPin:O.digest(policyBytes),bundlePin:'f'.repeat(64)};
  const priorPolicy=Buffer.from('P0-COMMISSION-V4\n');await assert.rejects(P.runOffice({...common,phase:'install',policyBytes:priorPolicy,policyPin:O.digest(priorPolicy),sourceBytes:null,sourcePin:null,installRecords:root}));
  assert.deepEqual(fs.readdirSync(root),[]);assert.equal(sessions.length,0);
  const raw=await P.runOffice({...common,phase:'install',policyBytes,sourceBytes:null,sourcePin:null,installRecords:root});
  assert.deepEqual(business,O.actions);const pin=O.digest(raw);const noWrites={...common,sourcePin:pin,sourceBytes:raw};
  for(const phase of ['reboot','restore']) {sessions.length=0;assert.equal(await P.runOffice({...noWrites,phase}),pin);
    assert.deepEqual(sessions,[['author','saved'],['author','observe'],['editor','denied'],['outsider','denied'],['anonymous','empty-login'],['author','saved']]);assert.deepEqual(business,O.actions);}
  leak=JSON.parse(raw).editorText;await assert.rejects(P.runOffice({...noWrites,phase:'restore'}));leak=null;
  await assert.rejects(P.runOffice({...noWrites,phase:'restore',sourcePin:'0'.repeat(64)}));
  await assert.rejects(P.runOffice({...noWrites,phase:'restore',policyBytes}));
  await assert.rejects(P.runOffice({...noWrites,phase:'restore',installRecords:root}));assert.deepEqual(business,O.actions);
});
