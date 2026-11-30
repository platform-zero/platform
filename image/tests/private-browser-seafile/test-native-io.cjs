'use strict';
// Test-only UI/HTTP boundary for journey(). Never copied into the worker.
// No Playwright, listeners, browser, deployment or pre-built success packet.
const fs=require('node:fs'), assert=require('node:assert/strict');
const base='../../../qualification/runners/';
const multi=require(base+'guest_multi_origin.cjs'), C=require(base+'guest_seafile_contract.cjs');
const ui=require(base+'guest_seafile_ui.cjs');
const repo='00000000-0000-4000-8000-000000000011',fileUuid='00000000-0000-4000-8000-000000000012';
const claims=a=>({user:[a.subject],'preferred-username':[a.login],email:[a.email]});
const form=C.AUTH+'/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&execution=x&tab_id=y&session_code=z';
const headers=(a,r)=>({...claims(a),groups:[r==='owner'?'operators,users':'files-web']});
const anon={user:[],'preferred-username':[],email:[],groups:[]};
let packet,authenticated,guard;
const hop=(url,m='GET',type='Document',body)=>assert.ok(guard(new URL(url),m,type,true,body));
function authorize(entry){
  hop(entry);hop(C.AUTH+'/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:C.CALLBACK,
    scope:'email groups openid profile',response_type:'code',code_challenge_method:'S256',code_challenge:'x'.repeat(43),state:'synthetic'}));
}
multi.fresh=async(_b,_o,_issuer,policy,action)=>{
  guard=policy;authenticated=null;
  return action({content:async()=>'',locator:()=>({count:async()=>0})});
};
ui.login=async(_p,g,r,a,grant)=>{
  authorize(C.LOGIN);
  for(const k of ['enrolled-password','original-otp']){assert.ok(await grant(r,k));g.edgeForm(form);hop(form,'POST');}
  hop(C.CALLBACK+'?code=x&state=synthetic');hop(C.LOGIN);g.checkGateway();hop(C.SESSION);g.checked(a,202,headers(a,r));
  hop(C.LOGIN);assert.ok(await grant(r,'seafile-password'));g.nativeForm(C.LOGIN);hop(C.LOGIN,'POST');authenticated=r;
};
const write=(p,data)=>fs.writeFileSync(p,data,{flag:'wx',mode:0o600});
ui.create=async(_p,_a,spend)=>{await spend('create');hop(C.FILES+'/api2/repos/?from=web','POST','XHR',JSON.stringify({name:C.LIB,passwd:''}));write('repo',repo);return repo;};
ui.upload=async(_p,g,id,note,spend)=>{assert.equal(id,repo);await spend('upload');hop(g.uploadTarget(C.FILES+'/seafhttp/upload-aj/'+repo),'POST','XHR');write('note',note);};
ui.sharing=async(_p,id,reader,spend)=>{
  assert.equal(id,fs.readFileSync('repo','utf8'));
  if(spend){await spend('share');const b='----synthetic-boundary';const body=[['share_type','user'],['permission','r'],['username',reader.email]].map(([k,v])=>b+'\r\nContent-Disposition: form-data; name="'+k+'"\r\n\r\n'+v+'\r\n').join('')+b+'--';hop(C.grant(id),'PUT','XHR',body);write('acl',reader.email);}
  assert.equal(fs.readFileSync('acl','utf8'),reader.email);
};
ui.readFile=async(_p,id,a,reader)=>{
  assert.equal(id,repo);assert.equal(a.email,packet.actors[reader?'reader':'owner'].email);hop(C.item(id));
  return {fileUuid,text:fs.readFileSync('note','utf8')};
};
ui.outsider=async(_p,id,note)=>{assert.equal(authenticated,'outsider');hop(C.item(id));assert.equal(note,fs.readFileSync('note','utf8'));};
ui.loginScreen=async(_p,url)=>{assert.equal(url,C.item(repo));authorize(url);};
ui.gateway=async(_p,g,actor)=>{assert.equal(actor,null);g.checkGateway();hop(C.SESSION);g.checked(null,401,anon);};
const {journey}=require(base+'guest_seafile_driver.cjs');
const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const recv=async()=>JSON.parse((await lines.next()).value);
(async()=>{packet=await recv();await journey(packet,async()=>({contexts:()=>[],close:async()=>{}}),p=>process.stdout.write(JSON.stringify(p)+'\n'),recv);})()
.catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
