import com.microsoft.playwright.*;
import com.google.gson.*;
import java.net.URI;
import java.nio.file.*;
import java.util.*;

/** Real SFU media with isolated browser contexts and synthetic tracks, never physical devices. */
public class LiveKitBrowserProbe {
    static String phase = "configuration";
    static void require(boolean v) { if (!v) throw new IllegalStateException("Private RTC assertion failed"); }
    static Page page(Browser browser, String sdk) {
        BrowserContext context = browser.newContext();
        context.route("**/*", route -> {
            URI u = URI.create(route.request().url());
            if ("https".equals(u.getScheme()) && "rtc".equals(u.getHost()) && u.getPort() == 8443) route.resume(); else route.abort();
        });
        Page p = context.newPage(); p.setDefaultTimeout(90000); p.navigate("https://rtc:8443/fixture");
        // Keep native peer connections, but prohibit SDK-provided public STUN/TURN servers.
        p.evaluate("() => { window.pcs=[]; const Native=window.RTCPeerConnection; window.RTCPeerConnection=class extends Native { constructor(c){super({...c,iceServers:[]});pcs.push(this)} }; }");
        p.addScriptTag(new Page.AddScriptTagOptions().setPath(Path.of(sdk)));
        return p;
    }
    static void join(Page p, String token, String key, String worker) {
        p.evaluate("async input => { window.keyProvider=new LivekitClient.ExternalE2EEKeyProvider({ratchetWindowSize:0,failureTolerance:1000}); await keyProvider.setKey(input.key); const worker=new Worker(URL.createObjectURL(new Blob([input.worker],{type:'text/javascript'}))); window.room=new LivekitClient.Room({adaptiveStream:false,dynacast:false,e2ee:{keyProvider,worker}}); await room.setE2EEEnabled(true); window.remote={}; room.on(LivekitClient.RoomEvent.TrackSubscribed,(track,pub,participant)=>{remote[track.kind]=track; if(track.kind==='video'){const v=track.attach();v.id='remote';v.autoplay=true;v.muted=true;document.body.append(v);v.play();} else {const el=track.attach();el.volume=0;el.autoplay=true;document.body.append(el);el.play();window.remoteAudio=new AudioContext();window.analyser=remoteAudio.createAnalyser();analyser.fftSize=2048;const source=remoteAudio.createMediaStreamSource(new MediaStream([track.mediaStreamTrack]));const mute=remoteAudio.createGain();mute.gain.value=0;source.connect(analyser);analyser.connect(mute);mute.connect(remoteAudio.destination);remoteAudio.resume();} }); await room.connect('wss://rtc:8443',input.token,{rtcConfig:{iceServers:[]},autoSubscribe:true}); }", Map.of("token",token,"key",key,"worker",worker));
    }
    static JsonObject stats(Page p) {
        return JsonParser.parseString(new Gson().toJson(p.evaluate("async () => { const out={sent:0,received:0,audioBytes:0,frames:0,audioEnergy:0,peers:[],dtls:[]}; for(const pc of pcs){ const s=await pc.getStats();s.forEach(r=>{if(r.type==='outbound-rtp')out.sent+=r.bytesSent||0;if(r.type==='inbound-rtp'){out.received+=r.bytesReceived||0;if(r.kind==='audio')out.audioBytes+=r.bytesReceived||0;out.frames+=r.framesDecoded||0;out.audioEnergy+=r.totalAudioEnergy||0;}if(r.type==='transport'){out.dtls.push(r.dtlsState);const pair=s.get(r.selectedCandidatePairId);if(pair){const c=s.get(pair.remoteCandidateId);out.peers.push(c.address||c.ip);}}}); }return out; }"))).getAsJsonObject();
    }
    public static void main(String[] args) {
        try {
            JsonObject input=JsonParser.parseString(new String(System.in.readNBytes(32769), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")))) {
                try(Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true).setArgs(List.of(
                        "--no-sandbox","--disable-dev-shm-usage","--no-proxy-server","--autoplay-policy=no-user-gesture-required",
                        "--ignore-certificate-errors-spki-list="+input.get("spki").getAsString(),
                        "--host-resolver-rules=MAP rtc "+input.get("address").getAsString()+", MAP * ~NOTFOUND")))) {
                    String sdk=input.get("sdk").getAsString();
                    phase="invalid-token-denial";
                    Page denied=page(browser,sdk);
                    Object rejected=denied.evaluate("async token => {const r=new LivekitClient.Room();try{await r.connect('wss://rtc:8443',token,{rtcConfig:{iceServers:[]}});await r.disconnect();return false;}catch(e){return true;}}",input.get("invalidToken").getAsString());
                    require(Boolean.TRUE.equals(rejected)); denied.context().close();
                    phase="join-two-isolated-participants";
                    Page sender=page(browser,sdk), receiver=page(browser,sdk);
                    String worker=Files.readString(Path.of(input.get("worker").getAsString()));
                    join(sender,input.get("senderToken").getAsString(),input.get("mediaKey").getAsString(),worker);
                    join(receiver,input.get("receiverToken").getAsString(),input.get("wrongMediaKey").getAsString(),worker);
                    sender.waitForFunction("() => room.remoteParticipants.size===1"); receiver.waitForFunction("() => room.remoteParticipants.size===1");
                    phase="publish-synthetic-audio-video";
                    sender.evaluate("async () => { const canvas=document.createElement('canvas');canvas.width=320;canvas.height=240;document.body.append(canvas);window.colour='red';const c=canvas.getContext('2d');window.paint=setInterval(()=>{c.fillStyle=colour;c.fillRect(0,0,320,240);},100);const video=canvas.captureStream(10).getVideoTracks()[0];window.audio=new AudioContext();const oscillator=audio.createOscillator();oscillator.frequency.value=440;const gain=audio.createGain();gain.gain.value=0.25;const destination=audio.createMediaStreamDestination();oscillator.connect(gain);gain.connect(destination);oscillator.start();await audio.resume();await room.localParticipant.publishTrack(video,{name:'synthetic-canvas',simulcast:false,videoCodec:'vp8'});await room.localParticipant.publishTrack(destination.stream.getAudioTracks()[0],{name:'synthetic-tone'}); }");
                    phase="wrong-e2ee-key-denial";
                    receiver.waitForFunction("() => !!remote.video && !!remote.audio");
                    receiver.waitForTimeout(5000);
                    JsonObject locked=stats(receiver);
                    require(locked.get("received").getAsLong()>0 && locked.get("audioBytes").getAsLong()>0 && locked.get("frames").getAsLong()==0);
                    require(Boolean.TRUE.equals(receiver.evaluate("() => {const a=new Float32Array(analyser.fftSize);analyser.getFloatTimeDomainData(a);return room.isE2EEEnabled && document.querySelector('#remote').videoWidth===0 && a.every(v=>Math.abs(v)<0.001)}")));
                    phase="correct-e2ee-key-media";
                    receiver.evaluate("async key => keyProvider.setKey(key)",input.get("mediaKey").getAsString());
                    receiver.waitForFunction("() => document.querySelector('#remote').videoWidth===320");
                    receiver.evaluate("() => {window.pixel=()=>{const c=document.createElement('canvas');c.width=320;c.height=240;const x=c.getContext('2d');x.drawImage(document.querySelector('#remote'),0,0);return Array.from(x.getImageData(160,120,1,1).data);};}");
                    receiver.waitForFunction("() => {const p=pixel();return p[0]>180 && p[1]<60 && p[2]<60}");
                    sender.evaluate("() => colour='blue'");
                    receiver.waitForFunction("() => {const p=pixel();return p[2]>180 && p[0]<60 && p[1]<60}");
                    receiver.screenshot(new Page.ScreenshotOptions().setPath(Path.of(input.get("directory").getAsString(),"received-video.png")));
                    receiver.waitForTimeout(2000);
                    Files.writeString(Path.of(input.get("directory").getAsString(),"audio-diagnostics.json"), new Gson().toJson(Map.of(
                        "sender",sender.evaluate("async () => ({state:audio.state,time:audio.currentTime,stats:await Promise.all(pcs.map(async p=>Array.from((await p.getStats()).values())))})"),
                        "receiver",receiver.evaluate("async () => ({state:remoteAudio.state,time:remoteAudio.currentTime,track:remote.audio.mediaStreamTrack.enabled,stats:await Promise.all(pcs.map(async p=>Array.from((await p.getStats()).values())))})"))));
                    receiver.waitForFunction("() => {if(!window.analyser)return false;const a=new Float32Array(analyser.fftSize);analyser.getFloatTimeDomainData(a);return a.some(v=>Math.abs(v)>0.01)}");
                    receiver.waitForTimeout(2000);
                    JsonObject sent=stats(sender), received=stats(receiver);
                    JsonObject decoded=JsonParser.parseString(new Gson().toJson(receiver.evaluate("() => {const a=new Float32Array(analyser.fftSize);analyser.getFloatTimeDomainData(a);const f=new Float32Array(analyser.frequencyBinCount);analyser.getFloatFrequencyData(f);let peak=1;for(let i=2;i<f.length;i++)if(f[i]>f[peak])peak=i;return {rms:Math.sqrt(a.reduce((s,v)=>s+v*v,0)/a.length),frequency:peak*remoteAudio.sampleRate/analyser.fftSize};}"))).getAsJsonObject();
                    received.add("decodedAudio", decoded);
                    Files.writeString(Path.of(input.get("directory").getAsString(),"media-stats.json"), new Gson().toJson(Map.of("sender",sent,"receiver",received)));
                    phase="media-statistics";
                    require(sent.get("sent").getAsLong()>0 && received.get("received").getAsLong()>0 && received.get("frames").getAsLong()>1 && received.get("audioBytes").getAsLong()>0 && decoded.get("rms").getAsDouble()>0.01 && decoded.get("frequency").getAsDouble()>400 && decoded.get("frequency").getAsDouble()<480);
                    phase="private-candidate-and-dtls";
                    for(JsonElement peer:received.getAsJsonArray("peers")) require(peer.getAsString().equals(input.get("sfuAddress").getAsString()));
                    require(!received.getAsJsonArray("peers").isEmpty());
                    require(received.getAsJsonArray("dtls").asList().stream().allMatch(v->v.getAsString().equals("connected")));
                    phase="reliable-data-channel";
                    receiver.evaluate("() => {window.message='';room.on(LivekitClient.RoomEvent.DataReceived,(bytes)=>message=new TextDecoder().decode(bytes));}");
                    sender.evaluate("async () => room.localParticipant.publishData(new TextEncoder().encode('private-synthetic-data'),{reliable:true})");
                    receiver.waitForFunction("() => message==='private-synthetic-data'");
                    phase="disconnect";
                    sender.evaluate("async () => {clearInterval(paint);await room.disconnect();await audio.close();}");
                    receiver.waitForFunction("() => room.remoteParticipants.size===0"); receiver.evaluate("async () => room.disconnect()");
                    JsonObject result=new JsonObject();result.addProperty("passed",true);result.addProperty("fullStackAcceptance",false);
                    result.addProperty("clientMediaE2eeVerified",true);result.addProperty("wrongMediaKeyDenied",true);
                    result.addProperty("syntheticVideoDecoded",true);result.addProperty("syntheticAudioReceived",true);result.addProperty("reliableDataDelivered",true);
                    result.addProperty("invalidTokenDenied",true);result.addProperty("privateSfuCandidateVerified",true);result.addProperty("dtlsConnected",true);
                    result.add("wrongKeyStats",locked);
                    result.add("senderStats",sent);result.add("receiverStats",received);System.out.println(result);
                }
            }
        } catch(Exception e) {System.err.println("Private RTC failed at "+phase+": "+e.getClass().getSimpleName());System.exit(1);}
    }
}
