'use strict';
// Both calls have exactly two invited members. Bind the remote RTC membership
// before hang-up; a rendering gap, lost widget or silent analyser isn't a leave.
const assert=require('node:assert/strict');
const {setTimeout:pause}=require('node:timers/promises');
const {mxid}=require('../element/client.cjs');

async function until(ms,read){
  const end=require('../../journey_core/progress.cjs').until(performance.now(),ms);
  while(performance.now()<end){
    if(await read()&&performance.now()<end)return;
    await pause(400);
  }
  throw Error('missing remote call transition');
}

function advancing(last,sample){
  return sample.ice&&sample.videoTrack&&sample.videoTrack===last.videoTrack&&
    sample.audioTrack&&sample.audioTrack===last.audioTrack&&sample.frames>last.frames&&sample.video>last.video&&
    Number.isFinite(last.audioClock)&&Number.isFinite(sample.audioClock)&&sample.audioClock>last.audioClock;
}

function silence(initial){
  assert(initial.audioMuted===false&&initial.rms>.005);
  let last=initial,good=0;
  return sample=>{
    const valid=advancing(last,sample)&&sample.audioTrack===initial.audioTrack&&sample.videoTrack===initial.videoTrack&&
      sample.audio>0&&(sample.audio>last.audio||sample.audioMuted===true)&&Number.isFinite(sample.rms)&&
      sample.rms>=0&&sample.rms<.001;
    last=sample;
    good=valid?good+1:0;
    return good>=3;
  };
}

function memberList({room,local}){
  const client=window.mxMatrixClientPeg.get(),target=client.getRoom(room);
  if(client.getUserId()!==local||target?.roomId!==room||target.getMyMembership()!=='join')
    throw Error('unexpected observer or room');
  if(client.getSyncState()!=='SYNCING')return null;
  return client.matrixRTC.getRoomSession(target).memberships.map(m=>[m.sender,m.deviceId]);
}

// Keep actor/device IDs in the observer only. Reject substitution, including a
// second device from an otherwise expected user. No action is retried here.
async function departure(page,room,observer,measure){
  const local=mxid(observer),remote=mxid(observer==='member-a'?'member-b':'member-a');
  const devices=new Map();
  async function members(){
    const rows=await page.evaluate(memberList,{room,local});
    if(rows===null)return null;
    const seen=new Set();
    for(const [user,id] of rows){
      assert((user===local||user===remote)&&!seen.has(user)&&typeof id==='string'&&id);
      if(devices.has(user))assert.equal(devices.get(user),id);
      devices.set(user,id);seen.add(user);
    }
    return seen;
  }
  await until(12000,async()=> (await members())?.size===2);
  let previous,quiet=0;
  return async()=>{
    const present=await members();
    if(!present||present.has(remote)){previous=undefined;quiet=0;return false;}
    const {frames,video,audio,rgb,rms,detached}=await measure(page);
    // An empty sample is not a stopped stream. Accept destruction only of
    // the previously observed frame, never failure to look one up by URL.
    const observed=detached===true||[frames,video,audio].every(n=>Number.isSafeInteger(n)&&n>=0);
    const stopped=observed&&!rgb&&(rms==null||rms<.001)&&previous&&detached===previous.detached&&
      frames===previous.frames&&video===previous.video&&audio===previous.audio;
    previous=observed?{frames,video,audio,detached}:undefined;
    quiet=stopped?quiet+1:0;
    return quiet>=3;
  };
}
module.exports={advancing,silence,departure,until};
