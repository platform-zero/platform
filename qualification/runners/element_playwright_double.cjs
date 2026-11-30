'use strict';
// Offline only. Implements the Playwright/CDP and rendered-product I/O used by the
// real driver. No network, password service, browser binary or imported witness.
const fs=require('node:fs'), crypto=require('node:crypto'), {strict:A}=require('node:assert');
const C=require('./guest_element_contract.cjs');
const file=process.env.ELEMENT_DOUBLE_MODEL, read=()=>JSON.parse(fs.readFileSync(file)),write=v=>fs.writeFileSync(file,JSON.stringify(v));
const mas=C.registration.masIssuer.slice(0,-1),iss=C.registration.issuer,cb=mas+'/upstream/callback/'+C.registration.providerId;
const code='offline_code', state='offline_state',nonce='offline_nonce', verifier='X'.repeat(48), challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
const query=(p,q)=>p+'?'+new URLSearchParams(q), client=C.registration.elementClient, homeserver=C.server;
const upstream=query(iss+'/protocol/openid-connect/auth',{client_id:'matrix-mas',response_type:'code',redirect_uri:cb,code_challenge_method:'S256',code_challenge:challenge,state});
const grant=query(mas+'/authorize',{response_type:'code',client_id:client,redirect_uri:C.chat+'/',state,nonce,code_challenge:challenge,code_challenge_method:'S256',scope:'openid urn:matrix:client:api:*'});
const keypair=crypto.generateKeyPairSync('rsa',{modulusLength:2048}), jwks={keys:[{...keypair.publicKey.export({format:'jwk'}),kid:'test'}]};
function jwt(sub){const b=v=>Buffer.from(JSON.stringify(v)).toString('base64url');const hp=b({kid:'test',alg:'RS256'})+'.'+b({iss:C.registration.masIssuer,aud:client,exp:Date.now()/1000+300,nonce,sub});return hp+'.'+crypto.sign('RSA-SHA256',Buffer.from(hp),keypair.privateKey).toString('base64url');}
class Page {
 constructor(ctx){this.ctx=ctx;this.h={};this.u='about:blank';this.waits=[];this.main={};}
 context(){return this.ctx;} on(){} mainFrame(){return this.main;} url(){return this.u;}
 wait(kind,f){return new Promise(resolve=>this.waits.push({kind,f,resolve}));}
 waitForRequest(f){return this.wait('request',f);} waitForResponse(f){return this.wait('response',f);}
 signal(kind,r){this.waits=this.waits.filter(w=>{if(w.kind===kind&&w.f(r)){w.resolve(r);return false;}return true;});}
 async hop(raw,method='GET',body,nav=true,reply={},previous){const url=raw.split('#')[0];this.allowed=null;
  await this.h['Fetch.requestPaused']({requestId:'req',request:{url,method,headers:{},postData:body},resourceType:nav?'Document':'XHR',frameId:'root'});
  if(!this.allowed)throw Error('double hop refused: '+method+' '+new URL(url).pathname);
  const r={url:()=>url,method:()=>method,frame:()=>this.main,isNavigationRequest:()=>nav,redirectedFrom:()=>previous};this.signal('request',r);
  if(method==='POST'&&nav&&this.formRoute){let ok=false;await this.formRoute({request:()=>r,fallback:()=>ok=true,abort:()=>ok=false});A.equal(ok,true);}
  this.signal('response',{url:r.url,request:()=>r,status:()=>200,json:async()=>reply});if(nav)this.commit(raw);return r;
 }
 commit(u){this.u=u;this.h['Page.frameNavigated']?.({frame:{id:'root',url:u}});}
 async goto(u){if(u===mas+'/account/'){this.enrolling=true;await this.hop(u);}
  else if(u.startsWith(iss+'/login-actions/action-token')){await this.hop(u);await this.finishAuth();}
  else {await this.hop(u);if(u.includes('#/room/')){const d=read();A.equal(decodeURIComponent(new URL(u).hash.split('/')[2]),d.room);
   if(d.rogueJoin && this.who.i===2)await this.matrix('join/'+encodeURIComponent(d.room),'POST',{});}}}
 async route(_,f){this.formRoute=f;}async unroute(){this.formRoute=null;}
 async waitForURL(f){A.ok(f(new URL(this.u)));}
 get who(){return read().people[this.login];} get mxid(){return '@'+this.login+':'+homeserver;}
 get k(){return String.fromCharCode(65+this.who.i).repeat(48);} get pub(){return String(this.who.i+1).repeat(43);}
 action(s){let type='authenticate',extra={};if(s.includes('settings-form')||s.includes('update-form')){type='required-action';extra.execution=s.includes('settings-form')?'CONFIGURE_TOTP':'UPDATE_PASSWORD';}
  return query(iss+'/login-actions/'+type,{client_id:'matrix-mas',...extra});}
 async finishAuth(){const callback=query(cb,{code,state});const prev={url:()=>iss+'/login-actions/authenticate',frame:()=>this.main,isNavigationRequest:()=>true,response:async()=>({status:()=>302,headerValue:async()=>callback})};
  await this.hop(callback,'GET',undefined,true,{},prev);
  if(this.enrolling){const d=read();A.ok(!d.people[this.login].linked);d.people[this.login].linked=true;write(d);await this.goto(mas+'/account/');return;}
  A.ok(this.who.linked);await this.hop(query(C.chat+'/',{code,state}));await this.hop(mas+'/oauth2/token','POST',new URLSearchParams({grant_type:'authorization_code',code,client_id:client,redirect_uri:C.chat+'/',code_verifier:verifier}).toString(),false,{id_token:jwt(this.who.mas)});
 }
 async submit(form){const v=this.inputs,p=this.action(form);await this.hop(p,'POST',new URLSearchParams(v).toString());if(v.username){this.login=v.username;A.ok(this.who);this.step=this.enrolling?'pwd':'otp';if(this.enrolling)this.commit(this.action('#kc-passwd-update-form'));}
  else if(v['password-new']){this.step='seed';this.commit(this.action('#kc-totp-settings-form'));}
  else if(v.totp){this.step='verify';this.commit(query(iss+'/login-actions/required-action',{client_id:'matrix-mas',execution:'VERIFY_EMAIL'}));}
  else if(v.otp){await this.finishAuth();}else throw Error('unexpected form');}
 async matrix(t,m,b,reply){return this.hop(C.matrix+'/_matrix/client/v3/'+t,m,JSON.stringify(b),false,reply);}
 async click(label,form){if(label==='input[type=submit], button[type=submit]')return this.submit(form);
  if(label==='Private Keycloak')return this.hop(upstream);
  if(label instanceof RegExp&&label.test('Continue'))return this.hop(grant);
  if(label==='a#mode-manual'){return this.hop(this.action('#kc-totp-settings-form')+'&mode=manual');}
  const d=read(),a=d.people[this.login],ad='user/'+encodeURIComponent(this.mxid)+'/account_data/';
  if(label==='Create recovery key'){A.ok(!a.hasKey);await this.matrix('room_keys/version','POST',{algorithm:'m.megolm_backup.v1.curve25519-aes-sha2',auth_data:{public_key:this.pub}});
   await this.matrix(ad+'m.secret_storage.key.model','PUT',{algorithm:'m.secret_storage.v1.aes-hmac-sha2'});await this.matrix(ad+'m.secret_storage.default_key','PUT',{key:'model'});a.hasKey=true;write(d);}
  if(label==='Create room'){A.ok(!d.room&&a.i===0);d.room='!chalk:'+homeserver;await this.matrix('createRoom','POST',{name:C.title,preset:'private_chat',creation_content:{'m.federate':false},initial_state:[{state_key:'',type:'m.room.encryption',content:{algorithm:C.algorithm}}]},{room_id:d.room});d.joined=[this.mxid];write(d);this.commit(C.chat+'/#/room/'+encodeURIComponent(d.room));}
  if(label==='Invite'){A.ok(a.i===0&&!d.invited);await this.matrix('rooms/'+encodeURIComponent(d.room)+'/invite','POST',{user_id:this.search});d.invited=this.search;write(d);}
  if(label==='Accept'){A.equal(d.invited,this.mxid);await this.matrix('join/'+encodeURIComponent(d.room),'POST',{});d.joined.push(this.mxid);delete d.invited;write(d);}
  if(label==='Enter'){A.ok(a.i===0&&!d.event&&d.joined.length===2);d.event='$original';d.body=this.text;d.sender=this.mxid;await this.matrix('rooms/'+encodeURIComponent(d.room)+'/send/m.room.encrypted/t1','PUT',{algorithm:C.algorithm,ciphertext:'opaque'},{event_id:d.event});write(d);}
 }
 loc(label,form){const p=this;let loc={first(){return this;},and(){return this;},filter(){return this;},locator:x=>p.loc(x,label),getByLabel:x=>p.loc(x),getByText:x=>p.loc(x),getByRole:(r,o)=>p.loc(o?.name??r),
  waitFor:async()=>{if(label instanceof RegExp && String(label).includes('not invited'))A.ok(!read().joined.includes(p.mxid));},count:async()=>label==='input[type=submit], button[type=submit]'?1:0,
  fill:async v=>{if(label==='textbox')p.search=v;else if(String(label).includes('contenteditable'))p.text=v;},click:async()=>p.click(label,form),press:async k=>p.click(k),
  getAttribute:async n=>{if(n==='id')return p.step==='pwd'?'kc-passwd-update-form':'kc-totp-settings-form';if(n==='href')return p.action('#kc-totp-settings-form')+'&mode=manual';if(n==='data-event-id')return read().event;throw Error();},
  innerText:async()=>{if(label instanceof RegExp)return p.k;if(label==='#kc-totp-secret-key')return 'ABCD'.repeat(4)+String.fromCharCode(65+p.who.i);if(label==='.mx_EventTile_body')return read().body;if(label==='body')return 'You are not invited to this room.';throw Error();},
  evaluate:async(fn,arg)=>{if(arg?.values){p.inputs=arg.values;return;}if(arg?.key){A.equal(arg.key,p.k);A.equal(arg.mxid,p.mxid);return;}if(label==='input[type=submit], button[type=submit]')return true;return {doc:p.u,url:p.action(label),method:'post',target:''};}};return loc;}
 locator(x){return this.loc(x);}getByText(x){return this.loc(x);}getByRole(r,o){return this.loc(o?.name??r);}
 async waitForFunction(_,arg){if(typeof arg==='string'&&arg.startsWith('@'))A.equal(arg,this.mxid);else if(arg?.recipient)A.equal(arg.recipient,read().invited);}
 async evaluate(fn,arg){const s=String(fn),d=read();if(typeof arg==='string'&&arg.endsWith('/keys.json')){await this.hop(arg,'GET',undefined,false);return jwks;}
  if(s.includes('getDefaultKeyId')){await this.matrix('keys/query','POST',{device_keys:{[this.mxid]:[]}});return !this.who.hasKey;}
  if(s.includes('getDeviceVerificationStatus'))return {current:arg.old?'fresh':'old'+this.who.i,original:'old'+this.who.i,signed:true,verified:true,ed:this.pub,curve:this.pub,master:this.pub,backupKey:this.pub,active:'1',version:'1',trusted:true,matches:true};
  if(s.includes('getKeyBackupInfo'))return ['1',this.pub];
  if(s.includes('history_visibility'))return {rules:'invite',algorithm:C.algorithm,history:'joined',joined:d.joined.map((who,i)=>({who,event:'$joined'+i})),invited:[]};
  if(s.includes('getWireContent')){A.ok(d.joined.includes(this.mxid));return {room:d.room,id:d.event,sender:d.sender,wire:'m.room.encrypted',algorithm:C.algorithm,senderKey:'1'.repeat(43),session:'S'.repeat(43),cipher:C.hash('opaque'),type:'m.room.message',msgtype:'m.text',body:d.body,failed:false};}
  if(s.includes('authedRequest')){A.ok(this.who.hasKey&&d.joined.includes(this.mxid)&&arg.post.event===d.event);return C.hash(this.mxid+d.event);}
  if(s.includes('getMyMembership'))return d.joined.includes(this.mxid)?'join':null;
  throw Error('unexpected observation');}
}
module.exports.chromium={launch:async()=>{const active=new Set();return {contexts:()=>[...active],close:async()=>A.equal(active.size,0),newContext:async()=>{let page;const ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},cookies:async()=>[],routeWebSocket:async()=>{},on(){},route:async()=>{},newPage:async()=>page=new Page(ctx),pages:()=>[page],close:async()=>active.delete(ctx),newCDPSession:async()=>({on:(k,v)=>page.h[k]=v,send:async(k)=>{if(k==='Page.getFrameTree')return {frameTree:{frame:{id:'root',url:'about:blank'}}};if(k==='Fetch.continueRequest'||k==='Fetch.failRequest')page.allowed=k==='Fetch.continueRequest';}})};active.add(ctx);return ctx;}};}};
