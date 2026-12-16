'use strict';
const {createRequire}=require('node:module'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=createRequire(require.resolve('../seafile/package.json'))('playwright-core');
const {networkArgs,host,origin,chat}=require('../../journey_core/browser.cjs');
const rtc=origin('matrix-rtc'), admission=rtc+'/livekit/jwt/sfu/get';
const element=require('../element/client.cjs');
const {create,invite,accept,denied,fresh,mxid}=element;
const login=(b,role)=>element.login(b,role,{direct:process.env.PW_LIVEKIT_MODE==='direct'});
async function caller(browser,mark=()=>{}){
  const role='member-a';
  if(process.env.PW_CASE_ROSTER!=='call-web')return login(browser,role);
  // Only the dedicated first-use SSO fixture may commission this device.
  // Never dismiss a backup warning, change an existing key, or export a key.
  assert.equal(process.env.PW_LIVEKIT_MODE,'sso');
  assert.equal(process.env.PW_JOURNEY_SITE,'disposable');
  assert.equal(element.users[role],'callwebmembera');
  const fs=require('node:fs');
  assert(!fs.lstatSync(element.statePath(role),{throwIfNoEntry:false}),'existing caller enrollment');
  fs.writeFileSync(path.join(process.env.PW_SITE,'caller-commissioning'),'',{flag:'wx',mode:0o600});
  const page=await login(browser,role);
  mark('caller-identity');assert.equal(await require('../element/sso.cjs').who(page),mxid(role));
  mark('caller-device');await require('../element/device-key.cjs').create(page);
  return page;
}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function launch(actor){
  const network=networkArgs(['auth','keycloak-auth','matrix','matrix-auth','chat','matrix-rtc'].map(host));
  return chromium.launch({executablePath:'/usr/bin/chromium',chromiumSandbox:true,args:[...network,'--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--autoplay-policy=no-user-gesture-required','--use-file-for-fake-video-capture='+path.join(process.env.PW_SITE,actor+'.y4m'),'--use-file-for-fake-audio-capture='+path.join(process.env.PW_SITE,actor+'.wav')]});}
async function observe(p){await p.context().addInitScript(()=>{const peers=[];Object.defineProperty(window,'rtcEvidence',{value:peers});window.RTCPeerConnection=new Proxy(window.RTCPeerConnection,{construct(target,args,newTarget){const pc=Reflect.construct(target,args,newTarget);peers.push(pc);return pc;}})});}
const widget=p=>p.frames().find(f=>{const url=f.url();if(!url)return false;const u=new URL(url);return u.origin===chat&&u.pathname.startsWith('/widgets/element-call/')});
const btn=(f,n)=>f.getByRole('button',{name:n,exact:true});
// In this two-member room the desktop header offers both Legacy and Element
// Call. The menu trigger does not place a call. A plain Video call button can
// select Legacy while transport discovery is still pending; never click it.
const videoMenu='header.mx_RoomHeader button[aria-label="Video call"][aria-haspopup="menu"]';
async function chooseElementCall(p,trigger,mark){
  mark('caller-menu');
  await trigger.click();
  const choice=p.getByRole('menuitem',{name:'Element Call',exact:true})
    .and(p.locator('.mx_RoomHeader_videoCallOption'));
  await choice.waitFor({state:'visible'});
  // Radix portals the menu outside the header, hiding the trigger from the
  // accessibility tree. Require the exact open trigger's aria-controls link.
  const menu=await choice.evaluate(node=>node.closest('[role="menu"]')?.id);
  const open=p.locator(videoMenu+'[aria-expanded="true"]');
  assert(menu&&await open.getAttribute('aria-controls')===menu&&!widget(p),'unbound Element Call menu');
  mark('caller-choice');
  await choice.click();
}
async function join(p,onAdmission=()=>{},{callee=false,mark=()=>{}}={}){const end=Date.now()+50000;let opened=false,requested=false;
  const loads=new Set(),errors=new Set();
  const classify=(url)=>{const u=new URL(url);
    if(u.origin===chat&&u.pathname.startsWith('/widgets/element-call/'))
      return /\.m?js$/.test(u.pathname)?'widget-script':/\.css$/.test(u.pathname)?'widget-style':'widget-document';
    if(u.origin===rtc)return 'rtc';
    return null;
  };
  const response=r=>{const kind=classify(r.url());if(!kind)return;
    const type=(r.headers()['content-type']||'').split(';')[0];
    const known=['text/html','application/json','application/javascript','text/javascript','text/css','audio/ogg','application/wasm'];
    loads.add(`${kind}:${r.status()}:${known.includes(type)?type:'other'}`);};
  const failed=r=>{const kind=classify(r.url());if(kind)loads.add(`${kind}:failed`);};
  const error=e=>errors.add(['TypeError','ReferenceError','SyntaxError','AbortError','SecurityError'].includes(e.name)?e.name:'other');
  p.on('response',response);p.on('requestfailed',failed);p.on('pageerror',error);
  try {
  while(Date.now()<end){let w=widget(p);opened||=!!w;
    if(w && await btn(w,'Join call').isVisible()){
      onAdmission();
      const [r]=await Promise.all([p.waitForResponse(r=>r.request().method()==='POST'&&r.url()===admission),btn(w,'Join call').click()]);
      console.log('SFU admission',r.status());assert.equal(r.status(),200);return;
    }
    // Opening Element Call can leave the same button visible until its frame
    // attaches. Never click again or choose a second route during that gap.
    if(!opened&&!requested){
      const control=callee?btn(p,'Join video call'):p.locator(videoMenu+'[aria-expanded="false"]');
      if(await control.isVisible()){
        requested=true;
        if(callee){mark('callee-open');await control.click();}
        else await chooseElementCall(p,control,mark);
        mark(callee?'callee-widget':'caller-widget');
      }
    }
    await delay(300);
  }
  const buttons=['Join call','Join video call','Video call','Start call','Start a call','Start video call','Continue','Allow','Open call'];
  const names=[];
  for(const name of buttons)if(await btn(p,name).first().isVisible())names.push(name);
  const w=widget(p);
  const frames=p.frames().map(f=>{const u=new URL(f.url()||'about:blank');return u.origin===chat?'chat':u.origin==='null'?'opaque':'other';});
  const widgetButtons=[];
  if(w) for(const name of [...buttons,'Join','Join now','Enter call','Continue in browser','Set up devices','Use browser','Close'])
      if(await btn(w,name).first().isVisible())widgetButtons.push(name);
  const widgetText=w?await w.locator('body').innerText().catch(()=>''):'';
  const cues=['microphone','camera','Something went wrong','Unable to connect','Sign in','Setting up','Join call','Waiting','Secure context','permissions'];
  console.error('LiveKit entry controls',JSON.stringify({opened,widget:!!w,frameOrigins:frames,pageButtons:names,widgetButtons,widgetCues:cues.filter(c=>widgetText.toLowerCase().includes(c.toLowerCase())),loads:[...loads].slice(0,16),errors:[...errors]}));
  throw Error('no join control');
  } finally {p.off('response',response);p.off('requestfailed',failed);p.off('pageerror',error);}
}
async function measure(p){const f=widget(p);if(!f)return {};
  return f.evaluate(async()=>{const pcs=window.rtcEvidence||[];let audio=0,video=0,frames=0,rgb=null,hz=0,rms=0,ice=false;
    for(const pc of pcs){if(pc.connectionState!=='connected')continue;const stats=await pc.getStats(),audioTracks=new Set();for(const s of stats.values()){
      if(s.type==='transport'&&s.selectedCandidatePairId){const pair=stats.get(s.selectedCandidatePairId),r=pair&&stats.get(pair.remoteCandidateId);if(r?.protocol==='udp'&&r.address==='172.31.251.2'&&r.port===7882&&s.dtlsState==='connected')ice=true;}
      if(s.type==='inbound-rtp'){if(s.kind==='audio'){audio+=s.bytesReceived||0;if(s.bytesReceived>0)audioTracks.add(s.trackIdentifier);}else if(s.kind==='video'){video+=s.bytesReceived||0;frames+=s.framesDecoded||0;}}}
      for(const recv of pc.getReceivers()){const tr=recv.track;if(!tr||tr.readyState!=='live')continue;
        if(tr.kind==='audio' && audioTracks.has(tr.id)){
          if(window.rtcAudio?.id!==tr.id){if(window.rtcAudio)await window.rtcAudio.ac.close();const ac=new AudioContext(),src=ac.createMediaStreamSource(new MediaStream([tr])),an=ac.createAnalyser(),gain=ac.createGain();gain.gain.value=0;an.fftSize=4096;src.connect(an);an.connect(gain);gain.connect(ac.destination);window.rtcAudio={id:tr.id,ac,src,an,gain};await ac.resume();}
          const {ac,an}=window.rtcAudio,t=new Float32Array(an.fftSize),bins=new Float32Array(an.frequencyBinCount);an.getFloatTimeDomainData(t);an.getFloatFrequencyData(bins);rms=Math.sqrt(t.reduce((a,s)=>a+s*s,0)/t.length);let max=0;for(let i=1;i<bins.length;i++)if(bins[i]>bins[max])max=i;hz=max*ac.sampleRate/an.fftSize;
        }else if(tr.kind==='video'){
          for(const v of document.querySelectorAll('video'))if(v.srcObject?.getVideoTracks().some(t=>t.id===tr.id)&&v.videoWidth>0){const c=document.createElement('canvas');c.width=c.height=1;const x=c.getContext('2d');x.drawImage(v,0,0,1,1);rgb=Array.from(x.getImageData(0,0,1,1).data).slice(0,3);}
        }}
    }return {audio,video,frames,rgb,hz:Math.round(hz),rms:+rms.toFixed(4),ice};});}
async function media(p,actor){const end=Date.now()+45000;let last,samples=0,prev=0;
  while(Date.now()<end){last=await measure(p);const i=actor==='alice'?2:0;const ok=last.ice&&last.audio>0&&last.video>0&&last.frames>prev&&last.rgb?.[i]>180&&last.rgb[2-i]<70&&Math.abs(last.hz-(actor==='alice'?880:440))<35&&last.rms>.005;
    if(ok&&++samples>=2)return last;if(ok)prev=last.frames;await delay(400);}
  console.log('last remote readback',actor,JSON.stringify(last));throw Error('missing remote media');}
// The room UI correctly refuses the visitor before it ever opens a widget. Check the
// independent admission policy too, while the two invited users are actually in the call.
// Use the visitor's own SDK within its signed-in tab. No member session, OpenID assertion,
// device key or grant is transferred to the driver. Never consume an unexpected success.
async function callDenial(visitor,room){
  const result=await visitor.evaluate(async ([room,expected,app,url])=>{
    if(location.origin!==app)throw Error('unexpected Element origin');
    const client=window.mxMatrixClientPeg?.get();
    if(client?.getUserId()!==expected||!client.getDeviceId())throw Error('missing ordinary visitor session');
    const response=await fetch(url,{
      method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({room,device_id:client.getDeviceId(),openid_token:await client.getOpenIdToken()})});
    if(response.status!==403){await response.body?.cancel();return {status:response.status};}
    const {errcode}=await response.json();return {status:403,forbidden:errcode==='M_FORBIDDEN'};
  },[room,mxid('nonmember'),chat,admission]);
  console.log('Nonmember SFU admission',result.status);assert.deepEqual(result,{status:403,forbidden:true});return result.status;
}
async function main(){
  const mark=require('../../full_stack/client-stage.cjs').clientMarker('livekit');
  const browsers=[];try{
  mark('launch');const ba=await launch('alice');browsers.push(ba);const bb=await launch('bob');browsers.push(bb);
  mark('caller-signin');const a=await caller(ba,mark);
  mark('callee-signin');const b=await login(bb,'member-b');
  mark('visitor-signin');const v=await login(ba,'nonmember');
  mark('room-create');const roomName=fresh('Private call'),room=await create(a,roomName);
  mark('room-invite');await invite(a,room,'member-b');
  mark('room-accept');await accept(b,roomName,room);
  mark('room-denial');const denial=await denied(v,room,[]);
  mark('observe');await observe(a);await observe(b);
  mark('caller-lobby');await join(a,()=>mark('caller-admission'),{mark});
  mark('callee-lobby');await join(b,()=>mark('callee-admission'),{callee:true,mark});
  mark('bidirectional-media');const received=await Promise.all([media(a,'alice'),media(b,'bob')]);console.log('decoded at both peers',JSON.stringify(received));
  mark('checkpoint');await require('../../journey_core/review.cjs')(a,chat);
  mark('sfu-denial');const sfuDenial=await callDenial(v,room);
  mark('remote-mute');const fa=widget(a);await fa.getByRole('switch',{name:'Mute microphone',exact:true}).click();let muted=0;for(let i=0;i<25;i++){await delay(350);const r=await measure(b);if(r.ice&&r.frames>received[1].frames&&r.rms<.001){if(++muted>=3)break;}else muted=0;}assert(muted>=3);
  mark('remote-unmute');await fa.getByRole('switch',{name:'Unmute microphone',exact:true}).click();await media(b,'bob');
  mark('remote-leave');await fa.getByRole('button',{name:/end call|hang up|leave call/i}).first().click();let left=false;for(let i=0;i<45;i++){await delay(400);let f=widget(b);if(!f){left=true;break;}
    const absent=await f.evaluate(()=>!Array.from(document.querySelectorAll('video')).some(v=>(window.rtcEvidence||[]).some(pc=>pc.getReceivers().some(r=>r.track?.kind==='video'&&v.srcObject?.getVideoTracks().some(t=>t.id===r.track.id)))));if(absent){left=true;break;}}
  assert(left);console.log(JSON.stringify({journey:'livekit-web',received,roomDenial:denial,sfuDenial,remoteMute:true,remoteLeave:true}));
  mark('browser-close');
 }finally{for(const b of browsers.reverse())await b.close();}}
module.exports={launch,observe,join,measure,media,widget,caller};
if(require.main===module)main().catch(e=>{console.error('FAIL',e.name,e.stack?.match(/web\.cjs:\d+/)?.[0]);process.exitCode=1});
