'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const C=require('./client.cjs'),K=require('./device-key.cjs');
async function prepare(){const b=await C.launch(C.chat),role='member-b',direct=process.argv.includes('--direct');try{
 const mark=require('../../full_stack/client-stage.cjs').clientMarker(process.env.PW_CASE_ROSTER==='call-phone'?'livekit':'element');
 const progress=stage=>{if(['issuer','mas','consent','home'].includes(stage))mark('enroll-'+stage);};
 const p=await C.login(b,role,{direct,progress});mark('enroll-subject');
 assert.equal(await p.evaluate(async()=>(await window.mxMatrixClientPeg.get().whoami()).user_id),C.mxid(role));
 mark('enroll-device-key');const key=await K.create(p);fs.writeFileSync(path.join(process.env.PW_SITE,'phone-device-key'),key,{mode:0o600,flag:'wx'});
 if(!direct){const state=JSON.parse(fs.readFileSync(C.statePath(role),'utf8'));
   fs.writeFileSync(path.join(process.env.PW_SITE,'phone-issuer'),JSON.stringify({user:C.users[role],password:state.password,secret:state.secret,last:state.lastCode}),{mode:0o600,flag:'wx'});}
}finally{await b.close();}}
async function retire(){
 const key=process.env.PW_CA_RETURN_PHONE;assert(['element.phone-reply','livekit.phone-call'].includes(key));
 const phase=require('../../full_stack/client-stage.cjs').clientMarker(key.split('.')[0]);phase('chat-account');
 const device=fs.readFileSync(path.join(process.env.PW_SITE,'phone-device-id'),'ascii');assert.match(device,/^[A-Za-z0-9_-]{6,100}$/);
 const mas=require('../../journey_core/routes.cjs').origin('matrix-auth'),browser=await C.launch(C.chat);
 try{
  const flow=require('./mas-receipt.cjs').witness();
  const p=await C.login(browser,'member-b',{accountOnly:true,observe:flow.observe});flow.check();
  phase('chat-sessions');await p.goto(mas+'/account/sessions');
  const exact=p.getByText(device,{exact:true});await exact.waitFor();assert.equal(await exact.count(),1);
  phase('chat-session-row');const link=p.getByRole('link').filter({has:exact});
  const target=new URL(await link.getAttribute('href'),p.url());assert.equal(target.origin,mas);
  const match=target.pathname.match(/^\/account\/sessions\/([^/]+)$/);assert(match);
  const remove={name:'Remove device',exact:true};await link.locator('..').getByRole('button',remove).click();
  const dialog=p.getByRole('dialog');await dialog.getByText('Are you sure you want to remove this device?',{exact:true}).waitFor();
  phase('chat-revoke');const requests=[];
  const mutation=r=>new URL(r.url()).origin===mas&&new URL(r.url()).pathname.endsWith('/graphql')&&r.method()==='POST'&&r.frame()===p.mainFrame()&&r.postData()?.includes('endOauth2Session');
  p.on('request',r=>{if(mutation(r))requests.push(r)});
  const [res]=await Promise.all([p.waitForResponse(r=>mutation(r.request())),dialog.getByRole('button',remove).click()]);
  assert.equal(res.status(),200);const req=res.request(),id=decodeURIComponent(match[1]);assert.equal(req.postDataJSON().variables.id,id);
  const body=await res.json();assert(!body.errors);assert.equal(body.data.endOauth2Session.oauth2Session.id,id);
  phase('chat-retired');await exact.waitFor({state:'detached'});assert.equal(requests.length,1);assert.equal(requests[0],req);
 }finally{await browser.close();}
}
(process.argv[2]==='retire'?retire():prepare()).catch(e=>{console.error('Element member device setup failed',e.name,e.stack?.match(/(?:device-key|phone-member|client)\.cjs:\d+/)?.[0]);process.exitCode=1;});
