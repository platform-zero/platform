'use strict';
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const fs=require('node:fs');
const https=require('node:https');
const path=require('node:path');
const {launch,origin,context,approve,enter,setup,observeItem,deny}=require('../../qualification/journeys/jellyfin/sso.cjs');
const {clip,sample,browserResume}=require('../../qualification/journeys/jellyfin/player.cjs');
const native=require('./native.cjs')('jellyfin');
const device=randomBytes(16).toString('hex');
let stage='admission';
function mark(s){stage=s;console.log('Media native:',s);}
function session(resource,data,token){
  const host=new URL(origin).hostname;
  const headers={Host:host,Accept:'application/json','Content-Type':'application/json',
    Authorization:`MediaBrowser Client="P0 Media", Device="Workplace", DeviceId="${device}", Version="1.0"`};
  if(token){assert(/^[A-Za-z0-9._~-]{16,512}$/.test(token));headers.Authorization+=`, Token="${token}"`;}
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:'127.0.0.1',port:Number(process.env.PW_WEB_PORT),servername:host,
      ca:fs.readFileSync(path.join(process.env.PW_SITE,'edge-ca.pem')),headers,method:data?'POST':'GET',path:resource,agent:false},res=>{
      let raw='';res.setEncoding('utf8');res.on('data',s=>{raw+=s;if(raw.length>131072)res.destroy(Error('oversize'));});
      res.on('error',reject);res.on('end',()=>{
        if(res.statusCode!==(token?204:200)){reject(Error('unexpected status'));return;}
        try{resolve(token?null:JSON.parse(raw));}catch{reject(Error('invalid response'));}
      });
    });req.on('error',reject);req.setTimeout(15000,()=>req.destroy(Error('timeout')));req.end(data?JSON.stringify(data):undefined);
  });
}
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');assert.equal(origin,'https://jellyfin.p0.home.arpa');
  const b=await launch(origin);
  try{
    mark('disposable library');const people=await setup(b);
    mark('initiate');const pending=await session('/QuickConnect/Initiate',{});
    assert.equal(pending.Authenticated,false);assert(pending.Secret);assert.match(pending.Code,/^\d{6}$/);
    mark('approve');const c=await context(b);await approve(c,pending.Code,'reader');await c.close();
    mark('authorized device');const accepted=await session('/QuickConnect/Connect?Secret='+encodeURIComponent(pending.Secret));
    assert.equal(accepted.Authenticated,true);
    mark('one exchange');const opened=await session('/Users/AuthenticateWithQuickConnect',{Secret:pending.Secret});
    assert.equal(opened.User.Id,people.reader);assert.equal(opened.User.Policy.IsAdministrator,false);
    const grant={device,token:opened.AccessToken};assert(grant.token);
    mark('native identity');const identity=await native(grant,'whoami');
    if(identity.error)console.error('Media identity status',identity.status??'no-status');
    assert.equal(identity.result.Id,people.reader);
    mark('find exact item');let list=[];
    for(let i=0;i<20;i++){
      list=(await native(grant,'videos','Field Clock')).result.Items.filter(x=>x.Name==='Field Clock'&&x.MediaType==='Video');
      if(list.length)break;await new Promise(r=>setTimeout(r,1500));
    }
    assert.equal(list.length,1);const id=list[0].Id;
    mark('decode and save progress');const decoded=(await native(grant,'play',id,'150','3')).result;
    assert(decoded.initial[0]>190&&decoded.initial[2]<50&&decoded.rgb[2]>190&&decoded.rgb[0]<55&&decoded.frames>=25);
    const stop=decoded.positionTicks/1e7;assert(Math.abs(stop-153)<1);
    mark('logout');await session('/Sessions/Logout',{},grant.token);assert.equal((await native(grant,'whoami')).status,401);
    mark('independent browser resume');const read=await enter(await context(b),'reader');assert.equal(read.id,people.reader);
    const exact=observeItem(read.p),video=await clip(read.p);browserResume(await sample(video),stop);assert.equal(exact(),id);
    await require('../../qualification/journey_core/review.cjs')(read.p,origin,()=>read.p.mouse.move(640,430));
    mark('outsider');assert.equal(await deny(b,people,id),404);
    console.log(JSON.stringify({journey:'jellyfin.native-play',decoded:decoded.frames,resumed:true,revoked:401,excluded:404}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Media native failed:',stage,e.name,String(e.stack).match(/(?:jellyfin|sso|player)\.cjs:\d+/g));process.exitCode=1;});
