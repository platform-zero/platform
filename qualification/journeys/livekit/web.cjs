'use strict';
const {createRequire}=require('node:module'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=createRequire(require.resolve('../seafile/package.json'))('playwright-core');
const {login:elementLogin,create,invite,accept,denied,fresh,mxid}=require('../element/client.cjs');
const login=(b,role)=>elementLogin(b,role,{direct:process.env.PW_LIVEKIT_MODE==='direct'});
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function launch(actor){const port=Number(process.env.PW_WEB_PORT);assert(port>0 && port<65536);
  const rules=['auth','keycloak-auth','matrix','matrix-auth','chat','matrix-rtc'].map(n=>`MAP ${n}.p0.home.arpa 127.0.0.1:${port}`).concat('MAP * ~NOTFOUND');
  return chromium.launch({executablePath:'/usr/bin/chromium',chromiumSandbox:true,args:['--no-proxy-server','--disable-quic','--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--autoplay-policy=no-user-gesture-required','--host-resolver-rules='+rules.join(','),'--use-file-for-fake-video-capture='+path.join(process.env.PW_SITE,actor+'.y4m'),'--use-file-for-fake-audio-capture='+path.join(process.env.PW_SITE,actor+'.wav')]});}
async function observe(p){await p.context().addInitScript(()=>{const peers=[];Object.defineProperty(window,'rtcEvidence',{value:peers});window.RTCPeerConnection=new Proxy(window.RTCPeerConnection,{construct(target,args,newTarget){const pc=Reflect.construct(target,args,newTarget);peers.push(pc);return pc;}})});}
const widget=p=>p.frames().find(f=>{const u=new URL(f.url());return u.origin==='https://chat.p0.home.arpa'&&u.pathname.startsWith('/widgets/element-call/')});
const btn=(f,n)=>f.getByRole('button',{name:n,exact:true});
async function join(p){const end=Date.now()+50000;let opened=false;
  const loads=new Set(),errors=new Set();
  const classify=(url)=>{const u=new URL(url);
    if(u.origin==='https://chat.p0.home.arpa'&&u.pathname.startsWith('/widgets/element-call/'))
      return /\.m?js$/.test(u.pathname)?'widget-script':/\.css$/.test(u.pathname)?'widget-style':'widget-document';
    if(u.origin==='https://matrix-rtc.p0.home.arpa')return 'rtc';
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
    if(w && await btn(w,'Join call').isVisible()){const [r]=await Promise.all([p.waitForResponse(r=>r.request().method()==='POST'&&r.url()==='https://matrix-rtc.p0.home.arpa/livekit/jwt/sfu/get'),btn(w,'Join call').click()]);console.log('SFU admission',r.status());assert.equal(r.status(),200);return;}
    if(!w){let direct=btn(p,'Join video call'); if(!await direct.isVisible())direct=p.getByRole('button',{name:/^(Join( call)?|Answer( call)?)$/i}).first();
      if(await direct.isVisible())await direct.click();else if(await p.getByText('Element Call',{exact:true}).last().isVisible())await p.getByText('Element Call',{exact:true}).last().click();else if(await btn(p,'Video call').isVisible())await btn(p,'Video call').click();}
    await delay(300);
  }
  const buttons=['Join call','Join video call','Video call','Start call','Start a call','Start video call','Continue','Allow','Open call'];
  const names=[];
  for(const name of buttons)if(await btn(p,name).first().isVisible())names.push(name);
  const w=widget(p);
  const frames=p.frames().map(f=>{const u=new URL(f.url());return u.origin==='https://chat.p0.home.arpa'?'chat':u.origin==='null'?'opaque':'other';});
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
  const result=await visitor.evaluate(async ([room,expected])=>{
    if(location.origin!=='https://chat.p0.home.arpa')throw Error('unexpected Element origin');
    const client=window.mxMatrixClientPeg?.get();
    if(client?.getUserId()!==expected||!client.getDeviceId())throw Error('missing ordinary visitor session');
    const response=await fetch('https://matrix-rtc.p0.home.arpa/livekit/jwt/sfu/get',{
      method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({room,device_id:client.getDeviceId(),openid_token:await client.getOpenIdToken()})});
    if(response.status!==403){await response.body?.cancel();return {status:response.status};}
    const {errcode}=await response.json();return {status:403,forbidden:errcode==='M_FORBIDDEN'};
  },[room,mxid('nonmember')]);
  console.log('Nonmember SFU admission',result.status);assert.deepEqual(result,{status:403,forbidden:true});return result.status;
}
async function main(){const browsers=[];try{const ba=await launch('alice');browsers.push(ba);const bb=await launch('bob');browsers.push(bb);
  const a=await login(ba,'member-a'),b=await login(bb,'member-b'),v=await login(ba,'nonmember');const roomName=fresh('Private call'),room=await create(a,roomName);await invite(a,room,'member-b');await accept(b,roomName,room);const denial=await denied(v,room,[]);
  await observe(a);await observe(b);await join(a);await join(b);const received=await Promise.all([media(a,'alice'),media(b,'bob')]);console.log('decoded at both peers',JSON.stringify(received));
  const sfuDenial=await callDenial(v,room);
  const fa=widget(a);await fa.getByRole('switch',{name:'Mute microphone',exact:true}).click();let muted=0;for(let i=0;i<25;i++){await delay(350);const r=await measure(b);if(r.ice&&r.frames>received[1].frames&&r.rms<.001){if(++muted>=3)break;}else muted=0;}assert(muted>=3);await fa.getByRole('switch',{name:'Unmute microphone',exact:true}).click();await media(b,'bob');
  await fa.getByRole('button',{name:/end call|hang up|leave call/i}).first().click();let left=false;for(let i=0;i<45;i++){await delay(400);let f=widget(b);if(!f){left=true;break;}
    const absent=await f.evaluate(()=>!Array.from(document.querySelectorAll('video')).some(v=>(window.rtcEvidence||[]).some(pc=>pc.getReceivers().some(r=>r.track?.kind==='video'&&v.srcObject?.getVideoTracks().some(t=>t.id===r.track.id)))));if(absent){left=true;break;}}
  assert(left);console.log(JSON.stringify({journey:'livekit-web',received,roomDenial:denial,sfuDenial,remoteMute:true,remoteLeave:true}));
 }finally{for(const b of browsers.reverse())await b.close();}}
module.exports={launch,observe,join,measure,media,widget};
if(require.main===module)main().catch(e=>{console.error('FAIL',e.name,e.stack?.match(/web\.cjs:\d+/)?.[0]);process.exitCode=1});
