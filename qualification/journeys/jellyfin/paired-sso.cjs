'use strict';
const a=require('node:assert/strict');
const {namedProcedure}=require('../../journey_core/progress.cjs');
const {createInterface}=require('node:readline');
const {launch,origin,context,approve,enter,setup,observeItem,deny,paired,catalog,reset,excluded}=require('./sso.cjs');
const {clip,sample,phoneResume}=require('./player.cjs');
async function run(){
  const b=await launch(origin);const input=createInterface({input:process.stdin});const lines=input[Symbol.asyncIterator]();let stage='setup';
  try{
    const steps=namedProcedure('jellyfin.phone-play');
    const people=await steps.once(1,()=>setup(b));const c=await context(b);
    console.log('READY library');stage='device confirmation';
    const challenge=/^pair ([0-9]{6})$/.exec((await lines.next()).value||'');a(challenge,'no phone challenge');
    const proof=await steps.once(2,()=>approve(c,challenge[1],'reader'));console.log('CONFIRMED device');
    stage='stock playback';const stop=await steps.once(3,async()=>{
      const mark=/^stopped:(\d{1,3})$/.exec((await lines.next()).value||'');a(mark,'no phone stop');
      const position=Number(mark[1]);a(position>=135&&position<200);await c.close();return position;
    });
    stage='resume identity';const fresh=await context(b);
    const {reader,saved}=await steps.once(4,async()=>{
      const reader=await enter(fresh,'reader');a.equal(reader.id,people.reader);
      const saved=paired?await catalog(reader.p):null;
      if(paired)a(Math.abs(saved.position/1e7-stop)<15);
      return {reader,saved};
    });
    const {item,first,next}=await steps.once(5,async()=>{
      stage='resume control';const itm=observeItem(reader.p);const v=await clip(reader.p);
      const first=await sample(v);await reader.p.waitForTimeout(1800);const next=await sample(v);
      phoneResume(first,next,stop,label=>{stage=label;});const item=itm();
      if(paired){a.equal(item.replaceAll('-',''),saved.asset.item);await reset(reader.p,v);}
      return {item,first,next};
    });
    await fresh.close();
    stage='visitor denial';const webVisitorStatus=await steps.once(6,async()=>{
      const status=await deny(b,people,item);
      if(paired)await excluded(b,()=>{});
      return status;
    });
    steps.finish();
    console.log(JSON.stringify({journey:'jellyfin-stock-phone-to-web',mode:'sso',item,stop,resume:first.t,rgb:next.rgb,webVisitorStatus,deviceS256:proof.s256}));
  }catch(e){console.error('Jellyfin paired SSO failed:',stage,e.name,(e.stack||'').match(/(?:sso|player|browser)\.cjs:\d+/)?.[0]||'');
    process.exitCode=({'resume identity':71,'resume control':72,'resume clock':73,'resume decode':74,'visitor denial':75})[stage]||1;}
  finally{input.close();process.stdin.destroy();await b.close();}
}
run().catch(e=>{console.error('Jellyfin paired SSO launch failed:',e.name);process.exitCode=1;});
