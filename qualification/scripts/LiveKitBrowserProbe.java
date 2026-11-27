import com.microsoft.playwright.*;
import com.google.gson.*;
import java.net.URI;
import java.nio.file.*;
import java.util.*;

/** Real SFU media with isolated browser contexts and synthetic tracks, never physical devices. */
public class LiveKitBrowserProbe {
    static String phase = "configuration";
    // The old standalone rtc:8443 component fixture remains exact and relay-exempt;
    // selected r9 qualification MUST explicitly pass matrix-rtc.datamancy.net.
    static final String LEGACY_ORIGIN = "https://rtc:8443";
    static final String SELECTED_ORIGIN = "https://matrix-rtc.datamancy.net";
    static String origin = LEGACY_ORIGIN;
    static String relayHost = "rtc";
    static void require(boolean v) { if (!v) throw new IllegalStateException("Private RTC assertion failed"); }
    static Page page(Browser browser, String sdk) {
        BrowserContext context = browser.newContext();
        context.route("**/*", route -> {
            URI u = URI.create(route.request().url());
            if ("https".equals(u.getScheme()) && relayHost.equals(u.getHost()) &&
                    (origin.equals(LEGACY_ORIGIN) ? u.getPort() == 8443 : u.getPort() == -1))
                route.resume(); else route.abort();
        });
        Page p = context.newPage(); p.setDefaultTimeout(90000); p.navigate(origin + "/fixture");
        // Genuine provider-issued TURN credentials must reach native WebRTC. Reject a direct,
        // STUN-only or public-server shortcut; no invented username or relay server is injected.
        if(relayHost.equals("rtc"))
            p.evaluate("() => { window.pcs=[]; const Native=window.RTCPeerConnection; window.RTCPeerConnection=class extends Native { constructor(c){super({...c,iceServers:[]});pcs.push(this)} }; }");
        else
            p.evaluate("host => { window.pcs=[]; const Native=window.RTCPeerConnection; window.RTCPeerConnection=class extends Native { constructor(c){if(c?.iceTransportPolicy!=='relay'||!c.iceServers?.some(s=>[s.urls].flat().some(u=>typeof u==='string'&&(u==='turn:'+host+':3478?transport=udp'||u==='turns:'+host+':5349?transport=tcp')&&s.username&&s.credential)))throw Error('real scoped TURN credentials missing');super(c);pcs.push(this)} }; }",relayHost);
        p.addScriptTag(new Page.AddScriptTagOptions().setPath(Path.of(sdk)));
        return p;
    }
    static void join(Page p, String token, String key, String worker) {
        p.evaluate("async input => { window.keyProvider=new LivekitClient.ExternalE2EEKeyProvider({ratchetWindowSize:0,failureTolerance:1000}); await keyProvider.setKey(input.key); const worker=new Worker(URL.createObjectURL(new Blob([input.worker],{type:'text/javascript'}))); window.room=new LivekitClient.Room({adaptiveStream:false,dynacast:false,e2ee:{keyProvider,worker}}); await room.setE2EEEnabled(true); window.remote={}; room.on(LivekitClient.RoomEvent.TrackSubscribed,(track,pub,participant)=>{remote[track.kind]=track; if(track.kind==='video'){const v=track.attach();v.id='remote';v.autoplay=true;v.muted=true;document.body.append(v);v.play();} else {const el=track.attach();el.volume=0;el.autoplay=true;document.body.append(el);el.play();window.remoteAudio=new AudioContext();window.analyser=remoteAudio.createAnalyser();analyser.fftSize=2048;const source=remoteAudio.createMediaStreamSource(new MediaStream([track.mediaStreamTrack]));const mute=remoteAudio.createGain();mute.gain.value=0;source.connect(analyser);analyser.connect(mute);mute.connect(remoteAudio.destination);remoteAudio.resume();} }); await room.connect((input.origin==='https://rtc:8443'?input.origin:input.origin+'/livekit/sfu/').replace(/^https:/,'wss:'),input.token,{rtcConfig:input.origin==='https://rtc:8443'?{iceServers:[]}:{iceTransportPolicy:'relay'},autoSubscribe:true}); }", Map.of("token",token,"key",key,"worker",worker,"origin",origin));
    }
    static JsonObject stats(Page p) {
        return JsonParser.parseString(new Gson().toJson(p.evaluate("async () => { const out={sent:0,received:0,audioBytes:0,frames:0,audioEnergy:0,peers:[],dtls:[]}; for(const pc of pcs){ const s=await pc.getStats();s.forEach(r=>{if(r.type==='outbound-rtp')out.sent+=r.bytesSent||0;if(r.type==='inbound-rtp'){out.received+=r.bytesReceived||0;if(r.kind==='audio')out.audioBytes+=r.bytesReceived||0;out.frames+=r.framesDecoded||0;out.audioEnergy+=r.totalAudioEnergy||0;}if(r.type==='transport'){out.dtls.push(r.dtlsState);const pair=s.get(r.selectedCandidatePairId);if(pair){const remote=s.get(pair.remoteCandidateId),local=s.get(pair.localCandidateId);out.peers.push({remoteAddress:remote?.address||remote?.ip,remoteType:remote?.candidateType,localType:local?.candidateType,localProtocol:local?.protocol,localRelay:local?.relayProtocol});}}}); }return out; }"))).getAsJsonObject();
    }
    public static void main(String[] args) {
        try {
            JsonObject input=JsonParser.parseString(new String(System.in.readNBytes(32769), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
            if(input.has("origin")) {
                origin=input.get("origin").getAsString();
                require(origin.equals(SELECTED_ORIGIN) || origin.equals(LEGACY_ORIGIN));
                relayHost=URI.create(origin).getHost();
            }
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")))) {
                try(Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of(input.get("chromium").getAsString())).setHeadless(true).setArgs(List.of(
                        "--no-sandbox","--disable-dev-shm-usage","--no-proxy-server","--autoplay-policy=no-user-gesture-required",
                        "--ignore-certificate-errors-spki-list="+input.get("spki").getAsString(),
                        "--host-resolver-rules=MAP "+relayHost+" "+input.get("address").getAsString()+", MAP * ~NOTFOUND")))) {
                    String sdk=input.get("sdk").getAsString();
                    phase="invalid-token-denial";
                    Page denied=page(browser,sdk);
                    Object rejected=denied.evaluate("async input => {const r=new LivekitClient.Room();try{await r.connect((input.origin==='https://rtc:8443'?input.origin:input.origin+'/livekit/sfu/').replace(/^https:/,'wss:'),input.token,{rtcConfig:input.origin==='https://rtc:8443'?{iceServers:[]}:{iceTransportPolicy:'relay'}});await r.disconnect();return false;}catch(e){return /unauthoriz|invalid.token|jwt|403|401|permission|auth/i.test(String(e?.message??e))&&pcs.length===0;}}",Map.of("token",input.get("invalidToken").getAsString(),"origin",origin));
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
                    // No full getStats dumps: ICE URLs, unrelated IPs or auth-bearing SDP must
                    // never leak into evidence artifacts. Keep numeric/candidate proof only.
                    Files.writeString(Path.of(input.get("directory").getAsString(),"audio-diagnostics.json"),
                        new Gson().toJson(Map.of("sender",stats(sender),"receiver",stats(receiver))));
                    receiver.waitForFunction("() => {if(!window.analyser)return false;const a=new Float32Array(analyser.fftSize);analyser.getFloatTimeDomainData(a);return a.some(v=>Math.abs(v)>0.01)}");
                    receiver.waitForTimeout(2000);
                    JsonObject sent=stats(sender), received=stats(receiver);
                    JsonObject decoded=JsonParser.parseString(new Gson().toJson(receiver.evaluate("() => {const a=new Float32Array(analyser.fftSize);analyser.getFloatTimeDomainData(a);const f=new Float32Array(analyser.frequencyBinCount);analyser.getFloatFrequencyData(f);let peak=1;for(let i=2;i<f.length;i++)if(f[i]>f[peak])peak=i;return {rms:Math.sqrt(a.reduce((s,v)=>s+v*v,0)/a.length),frequency:peak*remoteAudio.sampleRate/analyser.fftSize};}"))).getAsJsonObject();
                    received.add("decodedAudio", decoded);
                    Files.writeString(Path.of(input.get("directory").getAsString(),"media-stats.json"), new Gson().toJson(Map.of("sender",sent,"receiver",received)));
                    phase="media-statistics";
                    require(sent.get("sent").getAsLong()>0 && received.get("received").getAsLong()>0 && received.get("frames").getAsLong()>1 && received.get("audioBytes").getAsLong()>0 && decoded.get("rms").getAsDouble()>0.01 && decoded.get("frequency").getAsDouble()>400 && decoded.get("frequency").getAsDouble()<480);
                    phase="private-candidate-and-dtls";
                    for(JsonElement peer:received.getAsJsonArray("peers")) {
                        JsonObject candidate=peer.getAsJsonObject();
                        require(candidate.get("remoteAddress").getAsString().equals(input.get("sfuAddress").getAsString()));
                        if(!relayHost.equals("rtc"))require(candidate.get("localType").getAsString().equals("relay")
                                && Set.of("udp","tcp").contains(candidate.get("localProtocol").getAsString()));
                    }
                    require(!received.getAsJsonArray("peers").isEmpty());
                    // The selected route cannot qualify with a direct or STUN-only path.
                    require(origin.equals(LEGACY_ORIGIN) || received.getAsJsonArray("peers").asList().stream()
                            .allMatch(v->v.getAsJsonObject().get("localType").getAsString().equals("relay")));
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
                    result.addProperty("invalidTokenDenied",true);result.addProperty("privateSfuCandidateVerified",true);result.addProperty("forcedTurnRelayObserved",!relayHost.equals("rtc"));result.addProperty("dtlsConnected",true);
                    result.add("wrongKeyStats",locked);
                    result.add("senderStats",sent);result.add("receiverStats",received);System.out.println(result);
                }
            }
        } catch(Exception e) {System.err.println("Private RTC failed at "+phase+": "+e.getClass().getSimpleName());System.exit(1);}
    }
}
