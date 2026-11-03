import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.math.BigInteger;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Native MAS -> Keycloak required actions -> delegated Synapse API, on three separate private origins. */
public class MatrixIdentityBrowserProbe {
    static final String AUTH="https://auth:8443", ELEMENT="https://element:8443", CLIENT="01J00000000000000000000000";
    static String phase="configuration";static Path directory,statePath;static JsonObject state;
    static void require(boolean value){if(!value)throw new IllegalStateException("Private Matrix identity assertion failed");}
    static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    static void save()throws Exception{
        Path next=statePath.resolveSibling("state.next");
        try(var channel=java.nio.channels.FileChannel.open(next,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE),PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer data=ByteBuffer.wrap(state.toString().getBytes(StandardCharsets.UTF_8));while(data.hasRemaining())channel.write(data);channel.force(true);
        }
        Files.move(next,statePath,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        try(var channel=java.nio.channels.FileChannel.open(directory,StandardOpenOption.READ)){channel.force(true);}
    }
    static String otp(String secret)throws Exception{
        Mac mac=Mac.getInstance("HmacSHA1");mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8),"HmacSHA1"));
        byte[] data=mac.doFinal(ByteBuffer.allocate(8).putLong(System.currentTimeMillis()/30000).array());return String.format("%06d",(ByteBuffer.wrap(data,data[data.length-1]&15,4).getInt()&0x7fffffff)%1000000);
    }
    static String freshOtp(JsonObject user)throws Exception{
        long counter=System.currentTimeMillis()/30000;
        if(user.has("lastTotpStep")&&counter<=user.get("lastTotpStep").getAsLong())Thread.sleep((user.get("lastTotpStep").getAsLong()+1)*30000-System.currentTimeMillis()+1000);
        user.addProperty("lastTotpStep",System.currentTimeMillis()/30000);save();return otp(user.get("totpSecret").getAsString());
    }
    static BrowserContext context(Browser browser){
        BrowserContext c=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false).setLocale("en-US"));
        c.route("**/*",r->{URI u=URI.create(r.request().url());if("https".equals(u.getScheme())&&Set.of("element","auth","identity").contains(u.getHost())&&u.getPort()==8443){
            if(u.getHost().equals("element")&&u.getPath().equals("/fixture-callback"))r.fulfill(new Route.FulfillOptions().setContentType("text/html").setBody("Private Matrix OAuth callback"));else r.resume();
        }else r.abort();});return c;
    }
    static JsonObject request(Page page,String url,String method,JsonObject body,String token,boolean form){
        JsonObject input=new JsonObject();input.addProperty("url",url);input.addProperty("method",method);input.addProperty("form",form);
        if(body!=null)input.add("body",body);if(token!=null)input.addProperty("token",token);
        Object result=page.evaluate("async q=>{const h={};if(q.token)h.Authorization='Bearer '+q.token;if(q.body)h['Content-Type']=q.form?'application/x-www-form-urlencoded':'application/json';const r=await fetch(q.url,{method:q.method,headers:h,body:q.body?(q.form?new URLSearchParams(q.body):JSON.stringify(q.body)):undefined});const t=await r.text();return {status:r.status,data:t?JSON.parse(t):null};}",new Gson().fromJson(input,Map.class));
        return JsonParser.parseString(new Gson().toJson(result)).getAsJsonObject();
    }
    static void submit(Page p){p.locator("input[type=submit],button[type=submit]").last().click();}
    static void upstream(Page p,String who,boolean passwordOnly)throws Exception{
        p.waitForFunction("()=>location.hostname==='identity'||Array.from(document.querySelectorAll('a,button')).some(e=>e.textContent.includes('Private Keycloak'))");
        if(!URI.create(p.url()).getHost().equals("identity"))p.getByText("Private Keycloak",new Page.GetByTextOptions().setExact(false)).first().click();
        phase=who+"-keycloak-login";JsonObject user=state.getAsJsonObject("users").getAsJsonObject(who);
        p.locator("#username").fill(who);p.locator("#password").fill(user.get(user.get("changed").getAsBoolean()?"password":"initialPassword").getAsString());p.locator("#kc-login").click();
        if(passwordOnly){p.locator("input[name=otp]").waitFor();return;}
        for(int step=0;step<8;step++){
            p.waitForFunction("()=>location.hostname!=='identity'||!!document.querySelector('input[name=password-new],input[name=totpSecret],input[name=otp]')");
            if(!URI.create(p.url()).getHost().equals("identity"))break;
            if(p.locator("input[name=password-new]").count()>0){
                phase=who+"-required-password-change";p.locator("input[name=password-new]").fill(user.get("password").getAsString());p.locator("input[name=password-confirm]").fill(user.get("password").getAsString());
                user.addProperty("changed",true);save();submit(p);
            }else if(p.locator("input[name=totpSecret]").count()>0){
                phase=who+"-required-totp";String secret=p.locator("input[name=totpSecret]").inputValue();user.addProperty("totpSecret",secret);save();p.locator("input[name=totp]").fill(freshOtp(user));
                if(p.locator("input[name=userLabel]").count()>0)p.locator("input[name=userLabel]").fill("Private Matrix fixture");submit(p);
            }else{
                phase=who+"-totp-challenge";p.locator("input[name=otp]").fill(freshOtp(user));submit(p);
            }
        }
        require(!URI.create(p.url()).getHost().equals("identity"));
        if(!who.equals("outsider")){require(user.get("changed").getAsBoolean()&&!user.get("totpSecret").getAsString().isEmpty());user.addProperty("enrolled",true);save();}
    }
    static JsonObject authorize(Page page,String who,String nonce)throws Exception{
        String verifier=UUID.randomUUID().toString().replace("-","")+UUID.randomUUID().toString().replace("-","");
        String challenge=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        String flow=UUID.randomUUID().toString(),oidcNonce=UUID.randomUUID().toString();
        String scope="openid urn:matrix:client:api:* urn:matrix:client:device:P0V3"+who.toUpperCase()+nonce;
        String url=AUTH+"/authorize?client_id="+CLIENT+"&redirect_uri="+enc(ELEMENT+"/fixture-callback")+"&response_type=code&scope="+enc(scope)+"&state="+enc(flow)+"&nonce="+enc(oidcNonce)+"&code_challenge_method=S256&code_challenge="+enc(challenge);
        boolean[] upstreamPkce={false};page.onRequest(r->{URI u=URI.create(r.url());if("identity".equals(u.getHost())&&u.getPath().endsWith("/protocol/openid-connect/auth"))upstreamPkce[0]=r.url().contains("code_challenge_method=S256")&&r.url().contains("client_id=mas");});
        try{
            phase=who+"-mas-authorization";page.navigate(url);upstream(page,who,false);require(upstreamPkce[0]);
            phase=who+"-mas-consent";
            for(int step=0;step<5;step++){
                if(URI.create(page.url()).getHost().equals("element"))break;
                Locator button=page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(java.util.regex.Pattern.compile("^(Continue|Authorize|Authorise|Allow|Continue to .*)$"))).first();
                button.click();page.waitForTimeout(500);
            }
            page.waitForURL(u->URI.create(u).getHost().equals("element")&&URI.create(u).getPath().equals("/fixture-callback"));
            Map<String,String> params=new HashMap<>();for(String part:URI.create(page.url()).getRawQuery().split("&")){String[] kv=part.split("=",2);params.put(kv[0],URLDecoder.decode(kv[1],StandardCharsets.UTF_8));}
            require(flow.equals(params.get("state"))&&params.containsKey("code"));
            JsonObject body=new JsonObject();body.addProperty("grant_type","authorization_code");body.addProperty("client_id",CLIENT);body.addProperty("redirect_uri",ELEMENT+"/fixture-callback");body.addProperty("code",params.get("code"));body.addProperty("code_verifier","x".repeat(64));
            phase=who+"-pkce-enforcement";JsonObject wrong=request(page,AUTH+"/oauth2/token","POST",body,null,true);require(wrong.get("status").getAsInt()==400);
            body.addProperty("code_verifier",verifier);JsonObject response=request(page,AUTH+"/oauth2/token","POST",body,null,true);require(response.get("status").getAsInt()==200);JsonObject tokens=response.getAsJsonObject("data");
            require(request(page,AUTH+"/oauth2/token","POST",body,null,true).get("status").getAsInt()==400);
            String[] jwt=tokens.get("id_token").getAsString().split("\\.");JsonObject claims=JsonParser.parseString(new String(Base64.getUrlDecoder().decode(jwt[1]),StandardCharsets.UTF_8)).getAsJsonObject();
            require(claims.get("iss").getAsString().equals(AUTH+"/")&&claims.get("nonce").getAsString().equals(oidcNonce)&&claims.get("exp").getAsLong()>System.currentTimeMillis()/1000);
            JsonElement aud=claims.get("aud");require(aud.isJsonArray()?aud.getAsJsonArray().asList().stream().anyMatch(a->a.getAsString().equals(CLIENT)):aud.getAsString().equals(CLIENT));
            JsonObject header=JsonParser.parseString(new String(Base64.getUrlDecoder().decode(jwt[0]),StandardCharsets.UTF_8)).getAsJsonObject();require(header.get("alg").getAsString().equals("RS256"));
            JsonArray keys=request(page,AUTH+"/oauth2/keys.json","GET",null,null,false).getAsJsonObject("data").getAsJsonArray("keys");JsonObject key=null;for(JsonElement k:keys)if(k.getAsJsonObject().get("kid").equals(header.get("kid")))key=k.getAsJsonObject();require(key!=null);
            var publicKey=KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(new BigInteger(1,Base64.getUrlDecoder().decode(key.get("n").getAsString())),new BigInteger(1,Base64.getUrlDecoder().decode(key.get("e").getAsString()))));
            Signature signature=Signature.getInstance("SHA256withRSA");signature.initVerify(publicKey);signature.update((jwt[0]+"."+jwt[1]).getBytes(StandardCharsets.US_ASCII));require(signature.verify(Base64.getUrlDecoder().decode(jwt[2])));
            tokens.addProperty("subject",claims.get("sub").getAsString());return tokens;
        }catch(Exception e){
            Files.writeString(directory.resolve("diagnostic-"+who+".json"),new Gson().toJson(page.locator("input,button,a,h1,h2,[role=alert]").evaluateAll("els=>els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,id:e.id,name:e.name,type:e.type,text:e.tagName==='INPUT'?null:e.innerText?.slice(0,180)}))")));
            throw e;
        }
    }
    static void denyOutsider(Browser browser)throws Exception{
        Page page=context(browser).newPage();page.setDefaultTimeout(90000);
        try{
            phase="unprovisioned-identity-denial";
            page.navigate(AUTH+"/authorize?client_id="+CLIENT+"&redirect_uri="+enc(ELEMENT+"/fixture-callback")+"&response_type=code&scope="+enc("openid urn:matrix:client:api:* urn:matrix:client:device:P0V3OUTSIDER01")+"&code_challenge_method=S256&code_challenge="+"A".repeat(43));
            upstream(page,"outsider",false);phase="unprovisioned-identity-policy";
            page.waitForFunction("()=>/not allowed|not permitted|not available|registration.*disabled/i.test(document.body.innerText)");
            require(URI.create(page.url()).getHost().equals("auth"));
        }catch(Exception e){Files.writeString(directory.resolve("outsider-policy-diagnostic.txt"),page.locator("body").innerText().replaceAll("[A-Za-z0-9_+/=-]{40,}","[redacted]"));throw e;}
        finally{page.context().close();}
    }
    static void element(Browser browser,String room,String message)throws Exception{
        Page page=context(browser).newPage();page.setDefaultTimeout(90000);
        List<String> errors=new ArrayList<>();page.onPageError(e->errors.add(e.replaceAll("[A-Za-z0-9_+/=-]{40,}","[redacted]")));
        try{
            phase="element-native-oidc-start";page.navigate(ELEMENT+"/#/login");
            page.waitForFunction("()=>location.hostname!=='element'||Array.from(document.querySelectorAll('button,[role=button],a')).some(e=>e.textContent.includes('Continue'))");
            if(URI.create(page.url()).getHost().equals("element"))page.getByText(java.util.regex.Pattern.compile("^Continue.*")).first().click();
            upstream(page,"owner",false);phase="element-mas-consent";
            for(int i=0;i<5;i++){
                if(URI.create(page.url()).getHost().equals("element"))break;
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(java.util.regex.Pattern.compile("^(Continue|Authorize|Authorise|Allow|Continue to .*)$"))).first().click();page.waitForTimeout(500);
            }
            phase="element-recovery-key";
            if(state.has("elementRecoveryKey")){
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Use recovery key").setExact(true)).first().click();
                page.locator(".mx_Dialog [title='Recovery key']").fill(state.get("elementRecoveryKey").getAsString());
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Continue").setExact(true)).click();
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Done").setExact(true)).click();
            }else{
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Create recovery key").setExact(true)).first().click();
                Locator display=page.locator(".mx_Dialog").getByText(java.util.regex.Pattern.compile("^[1-9A-HJ-NP-Za-km-z\\s]{48,80}$")).last();
                try{display.waitFor(new Locator.WaitForOptions().setTimeout(30000));}
                catch(TimeoutError e){page.locator(".mx_Dialog").getByRole(AriaRole.BUTTON,new Locator.GetByRoleOptions().setName("Create recovery key").setExact(true)).click();display.waitFor();}
                String key=display.innerText().trim();require(key.replaceAll("\\s","").matches("[1-9A-HJ-NP-Za-km-z]{40,60}"));state.addProperty("elementRecoveryKey",key);save();
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Continue").setExact(true)).click();
                page.locator(".mx_Dialog input:visible,.mx_Dialog textarea:visible").last().fill(key);
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Finish set up").setExact(true)).click();
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Close dialog").setExact(true)).click();
            }
            phase="element-authenticated-client";
            page.waitForFunction("()=>location.hostname==='element'&&window.mxMatrixClientPeg?.get()?.getUserId()==='@owner:matrix.private.invalid'");
            page.waitForFunction("room=>!!window.mxMatrixClientPeg?.get()?.getRoom(room)",room);
            Locator later=page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Not now").setExact(true));
            if(later.count()>0)later.first().click();
            phase="element-native-message-readback";
            page.getByText("Private MAS fixture "+state.get("nonce").getAsString(),new Page.GetByTextOptions().setExact(true)).first().click();
            page.getByText(message,new Page.GetByTextOptions().setExact(true)).first().waitFor();
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("element-message.png")));
        }catch(Exception e){
            Files.writeString(directory.resolve("element-errors.json"),new Gson().toJson(errors));
            URI current=URI.create(page.url());JsonObject location=new JsonObject();location.addProperty("host",current.getHost());location.addProperty("path",current.getPath());
            if(current.getRawQuery()!=null)for(String pair:current.getRawQuery().split("&")){String[] kv=pair.split("=",2);if(kv.length==2&&Set.of("client_id","redirect_uri","scope","prompt").contains(kv[0]))location.addProperty(kv[0],URLDecoder.decode(kv[1],StandardCharsets.UTF_8));}
            Files.writeString(directory.resolve("element-location.json"),location.toString());
            if(Set.of("auth","element").contains(current.getHost())&&!phase.equals("element-recovery-key"))Files.writeString(directory.resolve("element-error-text.txt"),page.locator("body").innerText().replaceAll("[A-Za-z0-9_+/=-]{40,}","[redacted]"));
            Files.writeString(directory.resolve("element-diagnostic.json"),new Gson().toJson(page.locator("input,button,[role=button],h1,h2,[role=alert]").evaluateAll("els=>els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,id:e.id,type:e.type,text:e.tagName==='INPUT'?null:e.innerText?.slice(0,160)}))")));
            throw e;
        }finally{page.context().close();}
    }
    // Qualified workflows use separate native OIDC sessions and never import crypto stores or reset identity.
    static Page qualifiedLogin(Browser browser,String who)throws Exception{
        Page page=context(browser).newPage();page.setDefaultTimeout(90000);
        page.navigate(ELEMENT+"/#/login");
        page.waitForFunction("()=>location.hostname!=='element'||Array.from(document.querySelectorAll('button,[role=button],a')).some(e=>e.textContent.includes('Continue'))");
        if(URI.create(page.url()).getHost().equals("element"))page.getByText(java.util.regex.Pattern.compile("^Continue.*")).first().click();
        upstream(page,who,false);
        for(int i=0;i<5&&!URI.create(page.url()).getHost().equals("element");i++){
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(java.util.regex.Pattern.compile("^(Continue|Authorize|Authorise|Allow|Continue to .*)$"))).first().click();page.waitForTimeout(500);
        }
        JsonObject user=state.getAsJsonObject("users").getAsJsonObject(who);
        String keyName=who.equals("owner")&&state.has("elementRecoveryKey")?"elementRecoveryKey":null;
        String key=user.has("recoveryKey")?user.get("recoveryKey").getAsString():keyName==null?null:state.get(keyName).getAsString();
        if(key!=null){
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Use recovery key").setExact(true)).first().click();
            page.locator(".mx_Dialog [title='Recovery key']").fill(key);
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Continue").setExact(true)).click();
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Done").setExact(true)).click();
        }else{
            require(!state.has("qualifiedRestore")); // Never initialize recovery on RESTORE.
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Create recovery key").setExact(true)).first().click();
            Locator display=page.locator(".mx_Dialog").getByText(java.util.regex.Pattern.compile("^[1-9A-HJ-NP-Za-km-z\\s]{48,80}$")).last();
            try{display.waitFor(new Locator.WaitForOptions().setTimeout(10000));}catch(TimeoutError e){page.locator(".mx_Dialog").getByRole(AriaRole.BUTTON,new Locator.GetByRoleOptions().setName("Create recovery key").setExact(true)).click();display.waitFor();}
            key=display.innerText().trim();require(key.replaceAll("\\s","").matches("[1-9A-HJ-NP-Za-km-z]{40,60}"));
            user.addProperty("recoveryKey",key);save();
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Continue").setExact(true)).click();
            page.locator(".mx_Dialog input:visible,.mx_Dialog textarea:visible").last().fill(key);
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Finish set up").setExact(true)).click();
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Close dialog").setExact(true)).click();
        }
        page.waitForFunction("who=>window.mxMatrixClientPeg?.get()?.getUserId()==='@'+who+':matrix.private.invalid'",who);
        Locator later=page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Not now").setExact(true));if(later.count()>0)later.first().click();
        return page;
    }
    static void resolved(Page page,String js,Object arg)throws Exception{
        long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(90);
        do{if(Boolean.TRUE.equals(page.evaluate(js,arg)))return;page.waitForTimeout(500);}while(System.nanoTime()<deadline);
        throw new IllegalStateException("Matrix asynchronous readiness failed");
    }
    static String sha(String value)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));}
    static JsonObject nativeEvent(Page page,String room,String event){
        Object value=page.evaluate("async q=>{const c=window.mxMatrixClientPeg.get();const r=await fetch('/_matrix/client/v3/rooms/'+encodeURIComponent(q.room)+'/event/'+encodeURIComponent(q.event),{headers:{Authorization:'Bearer '+c.getAccessToken()}});if(r.status!==200)throw Error('event readback');return await r.json()}",Map.of("room",room,"event",event));
        return JsonParser.parseString(new Gson().toJson(value)).getAsJsonObject();
    }
    static void qualified(JsonObject input)throws Exception{
        JsonObject source=input.has("sourceOracle")&&!input.get("sourceOracle").isJsonNull()?input.getAsJsonObject("sourceOracle"):null;
        if(source!=null){state.addProperty("qualifiedRestore",true);save();}
        try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
            Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of(input.get("chromium").getAsString())).setHeadless(true)
                .setArgs(List.of("--no-proxy-server","--host-resolver-rules="+input.get("hosts").getAsString(),"--ignore-certificate-errors-spki-list="+input.get("pins").getAsString())))){
            if(input.get("serviceId").getAsString().equals("matrix-authentication-service")){qualifiedMas(browser,input);return;}
            phase="qualified-oidc-login";Page sender=qualifiedLogin(browser,"owner"),receiver=qualifiedLogin(browser,"reader");
            JsonObject oracle;String room,message,event;
            if(source==null){
                phase="qualified-encrypted-room-create";
                room=(String)sender.evaluate("async()=>{const c=window.mxMatrixClientPeg.get();return (await c.createRoom({visibility:'private',preset:'private_chat',name:'Qualified encrypted fixture',creation_content:{'m.federate':false},invite:['@reader:matrix.private.invalid'],initial_state:[{type:'m.room.encryption',state_key:'',content:{algorithm:'m.megolm.v1.aes-sha2'}}]})).room_id}");
                receiver.evaluate("async room=>window.mxMatrixClientPeg.get().joinRoom(room)",room);
                String route=ELEMENT+"/#/room/"+enc(room);sender.navigate(route);receiver.navigate(route);
                resolved(sender,"async room=>!!window.mxMatrixClientPeg.get().getRoom(room)",room);
                message="Qualified encrypted message "+input.get("invocationId").getAsString();
                Locator composer=sender.locator("[contenteditable=true][role=textbox]").last();composer.fill(message);composer.press("Enter");
                receiver.getByText(message,new Page.GetByTextOptions().setExact(true)).first().waitFor();
                event=(String)receiver.evaluate("q=>window.mxMatrixClientPeg.get().getRoom(q.room).getLiveTimeline().getEvents().find(e=>e.getContent().body===q.message&&e.getWireType()==='m.room.encrypted').getId()",Map.of("room",room,"message",message));
                JsonObject wire=nativeEvent(receiver,room,event);require(wire.get("type").getAsString().equals("m.room.encrypted")&&!wire.getAsJsonObject("content").has("body"));
                oracle=new JsonObject();oracle.addProperty("room",room);oracle.addProperty("event",event);oracle.addProperty("message",message);
                oracle.addProperty("ciphertextSha256",sha(wire.getAsJsonObject("content").get("ciphertext").getAsString()));
                String media="Qualified attachment "+input.get("invocationId").getAsString();
                String uri=(String)sender.evaluate("async text=>{const c=window.mxMatrixClientPeg.get();const r=await fetch('/_matrix/media/v3/upload?filename=qualified.txt',{method:'POST',headers:{Authorization:'Bearer '+c.getAccessToken(),'Content-Type':'text/plain'},body:text});if(r.status!==200)throw Error('upload');return (await r.json()).content_uri}",media);
                oracle.addProperty("media",uri);oracle.addProperty("mediaSha256",sha(media));
                String session=wire.getAsJsonObject("content").get("session_id").getAsString();oracle.addProperty("session",session);
            }else{oracle=source.deepCopy();room=oracle.get("room").getAsString();message=oracle.get("message").getAsString();event=oracle.get("event").getAsString();}
            phase="qualified-encrypted-source-readback";
            JsonObject wire=nativeEvent(receiver,room,event);
            require(wire.get("type").getAsString().equals("m.room.encrypted")&&!wire.getAsJsonObject("content").has("body"));
            require(sha(wire.getAsJsonObject("content").get("ciphertext").getAsString()).equals(oracle.get("ciphertextSha256").getAsString()));
            phase="qualified-exact-session-backup";
            resolved(receiver,"async q=>{const h={Authorization:'Bearer '+window.mxMatrixClientPeg.get().getAccessToken()};const v=await fetch('/_matrix/client/v3/room_keys/version',{headers:h});if(!v.ok)return false;const version=(await v.json()).version;const k=await fetch('/_matrix/client/v3/room_keys/keys/'+encodeURIComponent(q.room)+'/'+encodeURIComponent(q.session)+'?version='+encodeURIComponent(version),{headers:h});return k.ok&&!!(await k.json()).session_data}",Map.of("room",room,"session",oracle.get("session").getAsString()));
            phase="qualified-authenticated-media";
            String media=(String)receiver.evaluate("async uri=>{const c=window.mxMatrixClientPeg.get();const bits=uri.slice(6).split('/');const r=await fetch('/_matrix/client/v1/media/download/'+bits.map(encodeURIComponent).join('/'),{headers:{Authorization:'Bearer '+c.getAccessToken()}});if(r.status!==200)throw Error('media');return await r.text()}",oracle.get("media").getAsString());
            require(sha(media).equals(oracle.get("mediaSha256").getAsString()));
            phase="qualified-browser-authorization-denial";
            Page denied=context(browser).newPage();denied.navigate(ELEMENT+"/#/login");
            require(Boolean.TRUE.equals(denied.evaluate("async q=>{const bits=q.media.slice(6).split('/');for(const path of ['/_matrix/client/v3/rooms/'+encodeURIComponent(q.room)+'/event/'+encodeURIComponent(q.event),'/_matrix/client/v1/media/download/'+bits.map(encodeURIComponent).join('/')]){const r=await fetch(path,{headers:{Authorization:'Bearer invalid-qualified-token'}});if(r.status!==401)return false;}return true}",Map.of("room",room,"event",event,"media",oracle.get("media").getAsString()))));
            denied.context().close();sender.context().close();receiver.context().close();
            phase="qualified-fresh-device-recovery";
            Page fresh=qualifiedLogin(browser,"reader");fresh.navigate(ELEMENT+"/#/room/"+enc(room));
            fresh.getByText(message,new Page.GetByTextOptions().setExact(true)).first().waitFor();
            fresh.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("qualified-recovered.png")));
            fresh.context().close();
            JsonObject out=new JsonObject();out.addProperty("invocationId",input.get("invocationId").getAsString());out.add("oracle",oracle);
            out.addProperty("browser-workflow",true);out.addProperty("browser-authorization-denial",true);
            out.addProperty("encrypted-room-history",true);out.addProperty("media-authorization",true);out.addProperty("recovered-device-keys",true);out.addProperty("authorization-denial",true);
            System.out.println(out);
        }
    }
    static void qualifiedMas(Browser browser,JsonObject input)throws Exception{
        String nonce=input.get("invocationId").getAsString().replace("-","");nonce=nonce.substring(nonce.length()-12);
        JsonObject subjects=new JsonObject(),tokens=new JsonObject();
        for(String who:List.of("owner","reader")){
            Page page=context(browser).newPage();page.setDefaultTimeout(90000);
            try{
                JsonObject token=authorize(page,who,nonce);tokens.add(who,token);
                JsonObject me=request(page,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,token.get("access_token").getAsString(),false);
                require(me.get("status").getAsInt()==200&&me.getAsJsonObject("data").get("user_id").getAsString().equals("@"+who+":matrix.private.invalid"));
                require(request(page,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,"invalid-qualified-token",false).get("status").getAsInt()==401);
                JsonObject identity=new JsonObject();identity.addProperty("masSubject",token.get("subject").getAsString());
                identity.addProperty("upstreamSubject",state.getAsJsonObject("users").getAsJsonObject(who).get("subject").getAsString());subjects.add(who,identity);
                JsonObject grant=new JsonObject();grant.addProperty("client_id",CLIENT);grant.addProperty("grant_type","password");grant.addProperty("username",who);
                grant.addProperty("password",state.getAsJsonObject("users").getAsJsonObject(who).get("password").getAsString());
                JsonObject denied=request(page,AUTH+"/oauth2/token","POST",grant,null,true);
                require(denied.get("status").getAsInt()==400&&!denied.getAsJsonObject("data").has("access_token"));
            }finally{page.context().close();}
        }
        state.add("tokens",tokens);save();
        Page partial=context(browser).newPage();partial.setDefaultTimeout(90000);
        try{partial.navigate(AUTH+"/login");upstream(partial,"owner",true);require(URI.create(partial.url()).getHost().equals("identity"));}
        finally{partial.context().close();}
        JsonObject oracle=new JsonObject();oracle.add("subjects",subjects);
        if(input.has("sourceOracle")&&!input.get("sourceOracle").isJsonNull())require(oracle.equals(input.getAsJsonObject("sourceOracle")));
        JsonObject out=new JsonObject();out.addProperty("invocationId",input.get("invocationId").getAsString());out.add("oracle",oracle);
        out.addProperty("oidc-delegation",true);out.addProperty("token-denial",true);out.addProperty("authorization-denial",true);
        out.addProperty("browser-workflow",true);out.addProperty("browser-authorization-denial",true);System.out.println(out);
    }
    public static void main(String[] args){
        try{
            JsonObject in=JsonParser.parseString(new String(System.in.readNBytes(65537),StandardCharsets.UTF_8)).getAsJsonObject();directory=Path.of(in.get("directory").getAsString());statePath=directory.resolve("state.json");state=JsonParser.parseString(Files.readString(statePath)).getAsJsonObject();
            if(in.has("qualified")&&in.get("qualified").getAsBoolean()){qualified(in);return;}
            String nonce=in.get("nonce").getAsString();boolean create=in.get("mode").getAsString().equals("create");
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
                Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true)
                    .setArgs(List.of("--no-proxy-server","--host-resolver-rules="+in.get("hosts").getAsString(),"--ignore-certificate-errors-spki-list="+in.get("pins").getAsString())))){
                Page owner=context(browser).newPage(),reader=context(browser).newPage();owner.setDefaultTimeout(90000);reader.setDefaultTimeout(90000);
                JsonObject ownerTokens=authorize(owner,"owner",nonce),readerTokens=authorize(reader,"reader",nonce);
                String a=ownerTokens.get("access_token").getAsString(),b=readerTokens.get("access_token").getAsString();
                phase="native-synapse-delegation";
                JsonObject me=request(owner,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,a,false);require(me.get("status").getAsInt()==200&&me.getAsJsonObject("data").get("user_id").getAsString().equals("@owner:matrix.private.invalid"));
                me=request(reader,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,b,false);require(me.get("status").getAsInt()==200&&me.getAsJsonObject("data").get("user_id").getAsString().equals("@reader:matrix.private.invalid"));
                String room,event;String message="Private delegated Matrix message "+nonce;
                if(create){
                    JsonObject body=new JsonObject();body.addProperty("name","Private MAS fixture "+nonce);body.addProperty("visibility","private");body.addProperty("preset","private_chat");body.addProperty("is_direct",true);body.add("creation_content",JsonParser.parseString("{\"m.federate\":false}"));body.add("invite",JsonParser.parseString("[\"@reader:matrix.private.invalid\"]"));
                    JsonObject result=request(owner,ELEMENT+"/_matrix/client/v3/createRoom","POST",body,a,false);require(result.get("status").getAsInt()==200);room=result.getAsJsonObject("data").get("room_id").getAsString();
                    require(request(reader,ELEMENT+"/_matrix/client/v3/join/"+enc(room),"POST",new JsonObject(),b,false).get("status").getAsInt()==200);
                    body=new JsonObject();body.addProperty("msgtype","m.text");body.addProperty("body",message);
                    result=request(owner,ELEMENT+"/_matrix/client/v3/rooms/"+enc(room)+"/send/m.room.message/"+nonce,"PUT",body,a,false);require(result.get("status").getAsInt()==200);event=result.getAsJsonObject("data").get("event_id").getAsString();
                    state.addProperty("roomId",room);state.addProperty("eventId",event);save();
                }else{room=state.get("roomId").getAsString();event=state.get("eventId").getAsString();}
                phase="native-message-readback";
                JsonObject result=request(reader,ELEMENT+"/_matrix/client/v3/rooms/"+enc(room)+"/event/"+enc(event),"GET",null,b,false);require(result.get("status").getAsInt()==200&&result.getAsJsonObject("data").getAsJsonObject("content").get("body").getAsString().equals(message));
                require(request(reader,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,"invalid-token",false).get("status").getAsInt()==401);
                phase="password-only-denial";Page partial=context(browser).newPage();partial.setDefaultTimeout(90000);partial.navigate(AUTH+"/login");upstream(partial,"owner",true);partial.context().close();
                phase="password-grant-denial";JsonObject grant=new JsonObject();grant.addProperty("client_id",CLIENT);grant.addProperty("grant_type","password");grant.addProperty("username","owner");grant.addProperty("password",state.getAsJsonObject("users").getAsJsonObject("owner").get("password").getAsString());
                JsonObject denied=request(owner,AUTH+"/oauth2/token","POST",grant,null,true);require(denied.get("status").getAsInt()==400&&!denied.getAsJsonObject("data").has("access_token"));
                denyOutsider(browser);
                element(browser,room,message);
                JsonObject tokens=new JsonObject();tokens.add("owner",ownerTokens);tokens.add("reader",readerTokens);state.add("tokens",tokens);save();
                JsonObject out=new JsonObject();out.addProperty("passed",true);out.addProperty("upstreamPkceAndRequiredActions",true);out.addProperty("masPkceAndReplayDenial",true);out.addProperty("idTokenSignatureIssuerAudienceNonceVerified",true);out.addProperty("nativeSynapseMessageReadback",true);out.addProperty("nativeElementOidcAndReadback",true);out.addProperty("nativeElementRecoveryKeyUsed",true);out.addProperty("encryptedMessageRecoveryTest",false);out.addProperty("passwordOnlyDenied",true);out.addProperty("passwordGrantDenied",true);out.addProperty("unprovisionedIdentityDenied",true);out.addProperty("invalidTokenDenied",true);out.addProperty("fullStackAcceptance",false);System.out.println(out);
            }
        }catch(Exception e){System.err.println("Private Matrix identity failed at "+phase+": "+e.getClass().getSimpleName());System.exit(1);}
    }
}
