'use strict';
// Pure synthetic controls. No browser, live accounts, paths to sites or network.
const test = require('node:test'), a = require('node:assert/strict'), fs = require('node:fs');
const os = require('node:os'), path = require('node:path');
const C = require('./guest_seafile_contract.cjs');
const {acl} = require('./guest_seafile_ui.cjs');
const {installJournal} = require('./guest_seafile_journal.cjs');
const {records} = require('./guest_seafile_driver.cjs');
const site='00000000-0000-4000-8000-000000000000', repo=site.slice(0,-1)+'f', reader='reader@p0.home.arpa';
const actors=Object.fromEntries(C.roles.map((role,i)=>[role,{login:role,email:role+(i?'@p0.home.arpa':'@p0.invalid'),subject:site.slice(0,-1)+(i+1)}]));
const binding=C.actorPin(site,actors), source={binding,repo,fileUuid:site,sha256:'b'.repeat(64)};
const authorize=(state,challenge='S256') => C.AUTH+'/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({
  client_id:'p0v3-edge',scope:'openid email groups profile',redirect_uri:C.CALLBACK,response_type:'code',state,
  code_challenge_method:challenge,code_challenge:'S'.repeat(43)});
const form=C.AUTH+'/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&session_code=one&execution=x&tab_id=y';
const callback=C.CALLBACK+'?state=state&code=ok';
function bound(role='owner',phase='install') {
  const g=C.actorGate(role,phase,C.LOGIN,reader);
  const p=(u,m='GET',type='Document',body)=>g.policy(new URL(u),m,type,true,body);
  a.ok(p(C.LOGIN)); a.ok(p(authorize('state')));
  for(let i=0;i<2;i++){g.edgeForm(form);a.ok(p(form,'POST'));}
  a.equal(p(C.CALLBACK+'?state=other&code=ok'),false); a.ok(p(callback)); a.ok(p(C.LOGIN));
  g.nativeForm(C.LOGIN); a.ok(p(C.LOGIN,'POST'));
  return {g,p,write:(u,m,b)=>p(u,m,'XHR',b)};
}
const boundary='----SyntheticBoundary';
const multipart=(pairs)=>pairs.map(([k,v])=>boundary+'\r\nContent-Disposition: form-data; name="'+k+'"\r\n\r\n'+v+'\r\n').join('')+boundary+'--\r\n';
const fields=[['share_type','user'],['permission','r'],['username',reader]];

test('original phase, site and distinct native/issuer identities are mandatory',()=>{
  const check=(p,o,j,x=actors,s=site)=>C.input({phase:p,actors:x,site:s,original:o,journal:j});
  a.equal(check('install',null,()=>{}),binding);
  for(const phase of ['reboot','restore']) {
    a.equal(check(phase,source,null),binding);
    for(const original of [null,{}, {...source,repo:'another'}, {...source,sha256:'text'}, {...source,extra:true}]) a.throws(()=>check(phase,original,null));
    a.throws(()=>check(phase,source,()=>{})); a.throws(()=>check(phase,source,null,actors,repo));
    a.throws(()=>check(phase,source,null,{...actors,reader:actors.outsider,outsider:actors.reader}));
  }
  a.throws(()=>check('install',source,()=>{})); a.throws(()=>check('install',null,null));
  for(const bad of [{owner:actors.owner},{...actors,reader:actors.outsider},{...actors,outsider:{...actors.outsider,subject:actors.reader.subject}}]) a.throws(()=>check('install',null,()=>{},bad));
});

test('only three ordered, single-use original owner UI writes are admitted',()=>{
  const {g,p,write}=bound();
  a.throws(()=>g.arm('share')); g.arm('create');
  a.ok(write(C.FILES+'/api2/repos/?from=web','POST',JSON.stringify({name:C.LIB,passwd:''})));
  a.throws(()=>g.arm('create')); g.bind(repo); g.arm('upload');
  const ticket=C.FILES+'/seafhttp/upload-aj/'+repo;
  a.throws(()=>g.uploadTarget(ticket.replace(C.FILES,C.EDGE))); a.ok(p(C.uploadLink(repo),'GET','XHR'));
  const target=g.uploadTarget(ticket);a.throws(()=>g.uploadTarget(ticket));a.ok(write(target,'POST'));
  g.arm('share');a.ok(write(C.grant(repo),'PUT',multipart(fields)));g.done();
  a.equal(write(C.grant(repo),'PUT',multipart(fields)),false);a.throws(()=>g.done());
});

test('readonly phases and other roles cannot arm a share or POST an upload',()=>{
  for(const role of C.roles) for(const phase of ['install','reboot','restore']) {
    if(role==='owner' && phase==='install') continue;
    const {g,p,write}=bound(role,phase);g.bind(repo);a.ok(p(C.item(repo)));g.done();
    a.throws(()=>g.arm('create'));a.throws(()=>g.arm('share'));
    a.equal(write(C.grant(repo),'PUT',multipart(fields)),false);
    a.equal(write(C.FILES+'/seafhttp/upload-aj/'+repo+'?ret-json=1','POST'),false);
    a.equal(p(C.uploadLink(repo),'GET','XHR'),false);a.equal(p(C.item(repo)+'?raw=1'),false);
    a.equal(p(C.FILES+'/accounts/logout/'),false);a.throws(()=>g.done());
  }
});

test('clean anonymous entry and S256, not a minted session or edge denial substituted for an outsider',()=>{
  const entry=C.item(repo),g=C.actorGate('anonymous','restore',entry,reader);
  const p=(u,m='GET')=>g.policy(new URL(u),m,'Document',true);
  a.equal(p(C.LOGIN),false);a.ok(p(entry));a.equal(p(authorize('state','plain')),false);
  a.ok(p(authorize('state','S256')));a.equal(p(callback),false);a.throws(()=>g.edgeForm(form));g.done();
  a.equal(p(form,'POST'),false);a.throws(()=>g.done());
  const wrong=C.actorGate('outsider','restore',C.LOGIN,reader);a.throws(()=>wrong.done());
});

test('never accept a broad grant or another recipient',()=>{
  a.ok(C.readerForm(multipart(fields),reader));
  for(const pairs of [[...fields,['username','other']],fields.slice(1),[fields[0],['permission','rw'],fields[2]],
    [['share_type','group'],...fields.slice(1)], [fields[0],fields[1],['username','another']]]) a.equal(C.readerForm(multipart(pairs),reader),false);
  const row={share_type:'user',is_admin:false,permission:'r',user_info:{name:reader,nickname:'Reader'}};
  a.ok(acl([row],actors.reader));
  for(const rows of [[],[row,row],[{...row,is_admin:true}],[{...row,permission:'rw'}],[{...row,share_type:'group'}],
    [{...row,user_info:{name:actors.outsider.email,nickname:'Reader'}}]]) a.equal(acl(rows,actors.reader),false);
});

test('source is a born-only private record; never adopt a substitution in recovery',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'sf-oracle-control-'));
  try {
    const s=records(root);
    try {s.absent();const pin=s.save(source);a.deepEqual(s.read(pin),source);a.throws(()=>s.absent());
      a.throws(()=>s.save(source));a.throws(()=>s.read('a'.repeat(64)));
      const f=path.join(root,'seafile-source.json');fs.chmodSync(f,0o644);a.throws(()=>s.read(pin));
      fs.chmodSync(f,0o600);fs.renameSync(f,f+'.prior');fs.symlinkSync(f+'.prior',f);a.throws(()=>s.read(pin));
    }finally{s.close();}
  }finally{fs.rmSync(root,{recursive:true});}
});

test('exclusive, ordered journal retains even a partial write and refuses replay',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'sf-control-'));
  try {
    a.throws(()=>installJournal(root,'restore'));
    const j=installJournal(root,'install');
    try {a.throws(()=>j.spend('share'));j.spend('create');a.throws(()=>j.spend('create'));}
    finally {j.close();}
    a.throws(()=>installJournal(root,'install'));a.throws(()=>j.spend('upload'));
    a.equal(fs.statSync(path.join(root,'seafile-create.intent')).mode & 0o777,0o600);
    a.deepEqual(fs.readdirSync(root),['seafile-create.intent']);
  } finally {fs.rmSync(root,{recursive:true});}
});
