'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const C=require('./client.cjs'),K=require('./device-key.cjs');
async function prepare(){const b=await C.launch(C.chat),role='member-b',direct=process.argv.includes('--direct');try{
 const p=await C.login(b,role,{direct});assert.equal(await p.evaluate(async()=>(await window.mxMatrixClientPeg.get().whoami()).user_id),C.mxid(role));
 const key=await K.create(p);fs.writeFileSync(path.join(process.env.PW_SITE,'phone-device-key'),key,{mode:0o600,flag:'wx'});
 if(!direct){const state=JSON.parse(fs.readFileSync(C.statePath(role),'utf8'));
   fs.writeFileSync(path.join(process.env.PW_SITE,'phone-issuer'),JSON.stringify({user:C.users[role],password:state.password,secret:state.secret,last:state.lastCode}),{mode:0o600,flag:'wx'});}
}finally{await b.close();}}
prepare().catch(e=>{console.error('Element member device setup failed',e.name,e.stack?.match(/(?:device-key|phone-member|client)\.cjs:\d+/)?.[0]);process.exitCode=1;});
