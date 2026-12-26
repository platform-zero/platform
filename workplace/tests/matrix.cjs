'use strict';
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const https=require('node:https');
const callback=require('./oauth-return.cjs');
const supervision=require('../../qualification/journey_core/progress.cjs');
const path=require('node:path');
const fs=require('node:fs');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {credential,issuerStep,origin,issuer}=require('../../qualification/journey_core/browser.cjs');
const {launch,chat,hs,login,create,invite,send,received,denied,fresh,mxid}=require('../../qualification/journeys/element/client.cjs');
const mas=origin('matrix-auth');
const random=()=>crypto.randomBytes(32).toString('base64url');
let stage='admission';
function mark(s){stage=s;console.log('Matrix native:',s);}
function request(target,data,form=false){
  const u=new URL(target);
  assert.equal(u.origin,mas);assert(!u.username&&!u.password&&!u.hash);
  const body=data?(form?new URLSearchParams(data).toString():JSON.stringify(data)):null;
  const headers={Host:u.host,Accept:'application/json'};
  if(body){headers['Content-Type']=form?'application/x-www-form-urlencoded':'application/json';headers['Content-Length']=Buffer.byteLength(body);}
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:'127.0.0.1',port:Number(process.env.PW_WEB_PORT),servername:u.hostname,
      ca:fs.readFileSync(path.join(process.env.PW_SITE,'edge-ca.pem')),path:u.pathname+u.search,
      headers,method:body?'POST':'GET',agent:false},res=>{
      let raw='';res.setEncoding('utf8');res.on('data',s=>{raw+=s;if(raw.length>262144)res.destroy();});
      res.on('error',reject);res.on('end',()=>{
        if(![200,201].includes(res.statusCode)){
          const hints=['invalid_client_metadata','client_uri','redirect_uri','invalid_scope','invalid_grant','invalid_request','unauthorized_client'];
          console.error('MAS status',res.statusCode,hints.filter(s=>raw.includes(s)));
          reject(Error('refused'));return;
        }
        try{resolve(raw?JSON.parse(raw):{});}catch{reject(Error('unexpected response'));}
      });
    });
    req.on('error',reject);if(!supervision.active)req.setTimeout(15000,()=>req.destroy());req.end(body);
  });
}
async function whoamiStatus(token){
  const status=await new Promise((resolve,reject)=>{
    const req=https.get({hostname:'127.0.0.1',port:Number(process.env.PW_WEB_PORT),servername:hs,
      ca:fs.readFileSync(path.join(process.env.PW_SITE,'edge-ca.pem')),path:'/_matrix/client/v3/account/whoami',
      headers:{Host:hs,Authorization:'Bearer '+token},agent:false},res=>{res.resume();resolve(res.statusCode);});
    req.on('error',reject);if(!supervision.active)req.setTimeout(10000,()=>req.destroy());
  });
  return status;
}
async function requireRevoked(token,expires){
  // The pinned Synapse caches valid MAS introspections for two minutes.
  // Poll only whoami; never repeat the revocation or count natural expiry.
  const start=performance.now();
  while(performance.now()-start<140000){
    const status=await whoamiStatus(token);
    const elapsed=Math.ceil((performance.now()-start)/1000);
    assert(performance.now()+10000<expires && elapsed<=140);
    if(status===401){console.log('Synapse revocation observed within seconds:',elapsed);return;}
    assert.equal(status,200);
    await new Promise(resolve=>setTimeout(resolve,5000));
  }
  throw Error('revocation not observed');
}
async function authorize(){
  mark('MAS discovery');
  const meta=await request(mas+'/.well-known/openid-configuration');
  assert.equal(meta.issuer,mas+'/');assert(meta.code_challenge_methods_supported.includes('S256'));
  const verifier=random(),state=random(),device=crypto.randomBytes(8).toString('hex').toUpperCase();
  const receiver=await callback(chat,meta.issuer,state);
  const {browser,redirect_uri}=receiver;
  try{
    const context=await browser.newContext({serviceWorkers:'block'});
    await context.route('**/*',r=>{
      const u=new URL(r.request().url());
      const allowed=[issuer,mas].includes(u.origin)||u.origin+u.pathname===redirect_uri;
      return allowed?r.continue():r.abort();
    });
    mark('register native PKCE application');
    const {client_id}=await request(meta.registration_endpoint,{application_type:'native',client_name:'Workplace diagnostic',client_uri:'https://workplace.p0.home.arpa/',
      redirect_uris:[redirect_uri],token_endpoint_auth_method:'none',grant_types:['authorization_code','refresh_token'],response_types:['code']});
    assert(client_id);
    const url=new URL(meta.authorization_endpoint);assert.equal(url.origin,mas);
    url.search=new URLSearchParams({client_id,redirect_uri,response_type:'code',state,code_challenge_method:'S256',
      code_challenge:crypto.createHash('sha256').update(verifier).digest('base64url'),
      scope:`urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:${device}`});
    mark('member PKCE login');
    const p=await context.newPage(),role='member-b',id=credential(role,'issuer'),enrolled={};
    await p.goto(url.href);const end=supervision.until(Date.now(),120000);const seen=new Set();let keycloak=false;
    while(!receiver.code&&Date.now()<end){
      const here=new URL(p.url());
      if(here.origin===issuer){
        keycloak=true;await issuerStep(p,role,id,enrolled,chat);
      }else if(here.origin===mas){
        for(const name of ['Allow','Skip','Continue']){
          const button=p.getByRole('button',{name,exact:true});
          if(await button.isVisible()){
            const tag=here.pathname+':'+name;
            if(!seen.has(tag)){seen.add(tag);await button.click();}
            break;
          }
        }
      }else if(here.origin!==new URL(redirect_uri).origin){
        console.error('unexpected navigation',here.protocol==='chrome-error:'?'browser network error':'foreign origin',keycloak);
        throw Error('wrong issuer');
      }else if(here.searchParams.has('error'))throw Error('authorization refused');
      await new Promise(r=>setTimeout(r,200));
    }
    const {code}=receiver;
    assert(keycloak&&code);
    mark('one code exchange');
    const result=await request(meta.token_endpoint,{client_id,redirect_uri,grant_type:'authorization_code',code,code_verifier:verifier},true);
    assert(result.access_token&&result.refresh_token);
    return {client_id,device,meta,token:result.access_token,refresh:result.refresh_token,key:random()};
  }finally{await receiver.close();}
}
async function native(g,action,fields={}){
  mark(action);
  if(process.env.P0_NATIVE_LANE_FD){
    const {peer={user:'@chatalice:matrix.p0.home.arpa'},...body}=fields;
    assert.equal(peer.user,'@chatalice:matrix.p0.home.arpa');
    const grant={username:'@chatbob:matrix.p0.home.arpa',device:g.device,token:g.token,key:g.key,peer};
    const answer=await require('./native.cjs')('matrix')(grant,action==='restore'?'read':action,body);
    assert(answer.result,'missing encrypted lane response');
    return action==='restore'?{restored:answer.result.text===body.expected}:answer.result;
  }
  const child=spawn(process.env.P0_NATIVE_PYTHON,['-IB',path.join(__dirname,'matrix.py'),'--client'],{stdio:['pipe','pipe','ignore','pipe'],timeout:supervision.limit(90000)});
  const chunks=[];child.stdout.on('data',x=>chunks.push(x));
  const closed=once(child,'close');
  // A reaction's key is public metadata, not the private device-store key.
  const {peer,...payload}=fields;
  child.stdio[3].end(JSON.stringify({device:g.device,token:g.token,key:g.key,peer}));
  child.stdin.end(JSON.stringify({action,fields:payload}));
  const [status]=await closed;const result=JSON.parse(Buffer.concat(chunks));
  if(status!==0){console.error('SDK stage',result.error,result.lines);throw Error('SDK failed');}
  return result;
}
async function checkEncryption(page,room,ids,identity){
  assert(identity.curve25519&&identity.ed25519);
  const states=await page.evaluate(async({room,ids,identity})=>{
    const client=window.mxMatrixClientPeg.get(),crypto=client.getCrypto();
    return Promise.all(ids.map(async id=>{
      const e=client.getRoom(room).findEventById(id);
      if(!e?.isEncrypted()||e.isDecryptionFailure()||e.getSenderKey()!==identity.curve25519||
         e.getClaimedEd25519Key()!==identity.ed25519)throw Error('sender key mismatch');
      const info=await crypto.getEncryptionInfoForEvent(e);
      if(!info)throw Error('missing encryption information');
      return [info.shieldColour,info.shieldReason];
    }));
  },{room,ids,identity});
  for(const [colour,reason] of states){
    console.log('Element event trust classification',Number(colour),reason===null?'none':Number(reason));
    assert.equal(colour,0,'Element displays an event shield');
    assert.equal(reason,null,'Element reports an event trust warning');
  }
}
async function inspectFile(page,room,id,filename,expected){
  await page.waitForFunction(({room,id})=>window.mxMatrixClientPeg.get().getRoom(room).findEventById(id)?.getContent()?.file,{room,id},{timeout:supervision.limit(45000)});
  const witness=await page.evaluate(async({room,id,hs})=>{
    const c=window.mxMatrixClientPeg.get(),event=c.getRoom(room).findEventById(id);
    const {file,body,msgtype,url}=event.getContent();
    if(!event.isEncrypted()||url||msgtype!=='m.file'||file.v!=='v2'||!file.url.startsWith('mxc://'+hs+'/'))throw Error('invalid encrypted file');
    const media=file.url.slice(('mxc://'+hs+'/').length);
    if(!/^[A-Za-z0-9_-]+$/.test(media))throw Error('bad media');
    const endpoint=`https://${hs}/_matrix/client/v1/media/download/${hs}/${media}`;
    const anonymous=await fetch(endpoint,{redirect:'error',credentials:'omit',cache:'no-store'});
    if(anonymous.status!==401||(await anonymous.json()).errcode!=='M_MISSING_TOKEN')throw Error('missing media denial');
    const response=await fetch(endpoint,{cache:'no-store',
      redirect:'error',credentials:'omit',headers:{Authorization:'Bearer '+c.getAccessToken()}});
    if(!response.ok)throw Error('download refused');
    const raw=await response.arrayBuffer();
    if(raw.byteLength!==256)throw Error('unexpected media');
    const sha=async data=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',data)))).replace(/=+$/,'');
    if(await sha(raw)!==file.hashes.sha256)throw Error('media integrity');
    const key=await crypto.subtle.importKey('jwk',file.key,{name:'AES-CTR'},false,['decrypt']);
    const counter=Uint8Array.from(atob(file.iv),ch=>ch.charCodeAt(0));
    const bytes=await crypto.subtle.decrypt({name:'AES-CTR',counter,length:64},key,raw);
    return {author:event.getSender(),filename:body,digest:await sha(bytes)};
  },{room,id,hs});
  assert.deepEqual(witness,{author:mxid('member-b'),filename,digest:crypto.createHash('sha256').update(expected).digest('base64').replace(/=+$/,'')});
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(hs,'matrix.p0.home.arpa');
  const b=await launch(chat);
  try{
    const grant=await authorize(),device=await native(grant,'init');assert(device.ready);
    assert.equal((await native(grant,'first-device')).signed,true);
    mark('human login and invitation');
    const alice=await login(b,'member-a',{observe:p=>p.setDefaultTimeout(supervision.limit(45000))});
    const peer=await alice.evaluate(async()=>{
      const c=window.mxMatrixClientPeg.get(),keys=await c.getCrypto().getOwnDeviceKeys();
      return {id:c.getDeviceId(),signing:keys.ed25519,curve:keys.curve25519,user:c.getUserId()};
    });
    assert.equal(peer.user,mxid('member-a'));assert(peer.id&&peer.curve&&peer.signing);
    const room=await create(alice,fresh('Workplace'));await invite(alice,room,'member-b');
    assert((await native(grant,'join',{room})).joined);
    const subscription=await native(grant,'subscribe',{room,peer});
    mark('encrypted question');
    const expected=fresh('Review requested'),text=fresh('Native reply');
    const event=await send(alice,room,expected);
    const batch=await native(grant,'poll',{room,peer,cursor:subscription.cursor});
    assert.deepEqual(batch.events,[{event,text:expected}]);assert.notDeepEqual(batch.cursor,subscription.cursor);
    const reply=await native(grant,'reply',{room,event,expected,text,peer});
    mark('independent decryption');await received(alice,text,reply.event);
    const author=await alice.evaluate(({room,id})=>{
      const e=window.mxMatrixClientPeg.get().getRoom(room).findEventById(id);
      return {user:e.getSender(),encrypted:e.isEncrypted(),parent:e.getContent()['m.relates_to']?.['m.in_reply_to']?.event_id};
    },{room,id:reply.event});
    assert.deepEqual(author,{user:mxid('member-b'),encrypted:true,parent:event});
    mark('visible reaction metadata');
    const reaction=await native(grant,'react',{room,event,expected,key:'👍',visibleMetadata:true,peer});
    await alice.waitForFunction(({room,id,event,user})=>{
      const e=window.mxMatrixClientPeg.get().getRoom(room).findEventById(id),r=e?.getContent()?.['m.relates_to'];
      return e?.getType()==='m.reaction'&&e.getSender()===user&&r?.event_id===event&&r.rel_type==='m.annotation'&&r.key==='👍';
    },{room,id:reaction.event,event,user:mxid('member-b')},{timeout:supervision.limit(45000)});
    mark('encrypted attachment');const bytes=crypto.randomBytes(256),filename='review-'+crypto.randomBytes(4).toString('hex')+'.bin';
    const attachment=await native(grant,'attach',{room,filename,base64:bytes.toString('base64'),peer});
    await inspectFile(alice,room,attachment.event,filename,bytes);
    mark('independent sender key and event trust');
    await checkEncryption(alice,room,[reply.event,attachment.event],device.identity);
    await require('../../qualification/journey_core/review.cjs')(alice,chat);
    mark('fresh access with retained device');
    const issued=performance.now();
    const next=await request(grant.meta.token_endpoint,{client_id:grant.client_id,grant_type:'refresh_token',refresh_token:grant.refresh},true);
    assert(next.access_token&&next.access_token!==grant.token);
    const fields={room,event,expected,peer};
    if(process.env.P0_MATRIX_RECOVERY==='1'){
      fields.cipher=await alice.evaluate(async({room,event,hs})=>{
        const client=window.mxMatrixClientPeg.get();
        const url=`https://${hs}/_matrix/client/v3/rooms/${encodeURIComponent(room)}/event/${encodeURIComponent(event)}`;
        const response=await fetch(url,{cache:'no-store',credentials:'omit',redirect:'error',
          headers:{Authorization:'Bearer '+client.getAccessToken()}});
        if(!response.ok)throw Error('missing encrypted event');
        const row=await response.json();
        if(row.event_id!==event||row.room_id!==room||row.type!=='m.room.encrypted')throw Error('wrong event');
        return {sender:row.sender,room_id:room,type:row.type,content:row.content};
      },{room,event,hs});
    }
    assert((await native({...grant,token:next.access_token},'restore',fields)).restored);
    mark('independent exclusion');
    const visitor=await login(b,'nonmember',{observe:p=>p.setDefaultTimeout(supervision.limit(45000))});assert.equal(await denied(visitor,room,[text,expected]),403);
    mark('revoke access');
    assert(Number.isSafeInteger(next.expires_in));
    const expires=issued+next.expires_in*1000;
    assert(performance.now()+150000<expires);
    assert.equal(await whoamiStatus(next.access_token),200);
    await request(grant.meta.revocation_endpoint,{client_id:grant.client_id,token:next.access_token,token_type_hint:'access_token'},true);
    await requireRevoked(next.access_token,expires);
    console.log(JSON.stringify({journey:'matrix.native-reply',decrypted:true,attributed:true,attachmentDigest:true,reaction:true,renewed:true,revoked:401,outsider:403}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Matrix diagnostic failed:',stage,e.name,String(e.stack).match(/(?:matrix|client|identity)\.cjs:\d+/g));process.exitCode=1;});
