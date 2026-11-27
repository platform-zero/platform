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
import java.security.cert.*;
import javax.net.ssl.*;
import java.io.ByteArrayInputStream;
import java.util.regex.Pattern;
import java.math.BigInteger;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Selected-r9 MAS -> original Keycloak -> Element/Synapse, five pinned Caddy origins. */
public class MatrixIdentityBrowserProbe {
    static final String AUTH="https://matrix-auth.datamancy.net", ELEMENT="https://chat.datamancy.net";
    static final String KC_HOST="auth.datamancy.net", SERVER="matrix.datamancy.net";
    static final String CLIENT="01J00000000000000000000001";
    static final List<String> HOST_ORDER=List.of(KC_HOST,"chat.datamancy.net","matrix-auth.datamancy.net",
        SERVER,"matrix-rtc.datamancy.net");
    static final Set<String> HOSTS=Set.copyOf(HOST_ORDER);
    static String authHost(){return URI.create(AUTH).getHost();}
    static String elementHost(){return URI.create(ELEMENT).getHost();}
    static String phase="configuration";static Path directory,statePath;static JsonObject state;
    static void require(boolean value){if(!value)throw new IllegalStateException("Private Matrix identity assertion failed");}
    static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    static void save()throws Exception{
        Path next=statePath.resolveSibling(statePath.getFileName().toString()+".next");
        try(var channel=java.nio.channels.FileChannel.open(next,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE),PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer data=ByteBuffer.wrap(state.toString().getBytes(StandardCharsets.UTF_8));while(data.hasRemaining())channel.write(data);channel.force(true);
        }
        Files.move(next,statePath,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        try(var channel=java.nio.channels.FileChannel.open(statePath.getParent(),StandardOpenOption.READ)){channel.force(true);}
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
    static BrowserContext context(Browser browser){return context(browser,false);}
    static BrowserContext context(Browser browser,boolean manualPkce){
        BrowserContext c=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false).setLocale("en-US"));
        c.route("**/*",r->{URI u=URI.create(r.request().url());
            if("https".equals(u.getScheme())&&HOSTS.contains(u.getHost())&&u.getPort()==-1){
                // ONLY the manual PKCE test consumes Element's real registered root redirect;
                // never intercept native Element OIDC callbacks or grant a second route.
                if(manualPkce&&u.getHost().equals(elementHost())&&u.getPath().equals("/")&&
                    u.getRawQuery()!=null&&u.getRawQuery().contains("code=")&&u.getRawQuery().contains("state="))
                    r.fulfill(new Route.FulfillOptions().setContentType("text/html").setBody("Original Matrix PKCE callback"));
                else r.resume();
            }else r.abort();});return c;
    }
    static byte[] pinnedFile(String path)throws Exception{
        Path file=Path.of(path);
        require(file.isAbsolute()&&file.equals(file.toRealPath(LinkOption.NOFOLLOW_LINKS))&&
            !Files.isSymbolicLink(file)&&Files.getPosixFilePermissions(file).equals(PosixFilePermissions.fromString("rw-------"))&&
            Files.size(file)>0&&Files.size(file)<=65536);
        return Files.readAllBytes(file);
    }
    static String hex(byte[] data)throws Exception{
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }
    /** Validate actual selected Caddy CID's SNI/PKIX leaf and issuer inside the QClient,
     * independently of Chromium's exact-SPKI-list exception. No global TLS bypass. */
    static void verifySelectedTls(JsonObject in)throws Exception{
        JsonObject hosts=in.getAsJsonObject("hostTls");
        require(hosts.keySet().equals(HOSTS));
        String address=in.get("caddyAddress").getAsString();
        InetAddress target=InetAddress.getByName(address);
        require(target instanceof Inet4Address&&target.getHostAddress().equals(address)&&
            target.isSiteLocalAddress()&&!target.isLoopbackAddress());
        List<String> pins=new ArrayList<>();
        for(String host:HOST_ORDER){
            JsonObject config=hosts.getAsJsonObject(host);
            byte[] caBytes=pinnedFile(config.get("caFile").getAsString());
            byte[] leafBytes=pinnedFile(config.get("leafFile").getAsString());
            CertificateFactory certificates=CertificateFactory.getInstance("X.509");
            X509Certificate ca=(X509Certificate)certificates.generateCertificate(new ByteArrayInputStream(caBytes));
            X509Certificate leaf=(X509Certificate)certificates.generateCertificate(new ByteArrayInputStream(leafBytes));
            String pin=Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(leaf.getPublicKey().getEncoded()));
            require(hex(caBytes).equals(config.get("caSha256").getAsString())&&
                hex(leaf.getEncoded()).equals(config.get("leafSha256").getAsString())&&
                pin.equals(config.get("spkiSha256Base64").getAsString()));
            KeyStore roots=KeyStore.getInstance(KeyStore.getDefaultType());roots.load(null,null);
            roots.setCertificateEntry("selected-"+host,ca);
            TrustManagerFactory managers=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            managers.init(roots);SSLContext tls=SSLContext.getInstance("TLS");tls.init(null,managers.getTrustManagers(),null);
            try(Socket tcp=new Socket()){
                tcp.connect(new InetSocketAddress(address,443),15000);
                // Logical peer host must be the ORIGINAL hostname, not the selected
                // Caddy IP. SNI alone does not change Java HTTPS endpoint verification.
                try(SSLSocket peer=(SSLSocket)tls.getSocketFactory().createSocket(tcp,host,443,true)){
                    peer.setSoTimeout(15000);
                    SSLParameters parameters=peer.getSSLParameters();parameters.setEndpointIdentificationAlgorithm("HTTPS");
                    parameters.setServerNames(List.of(new SNIHostName(host)));peer.setSSLParameters(parameters);
                    peer.startHandshake();
                    X509Certificate served=(X509Certificate)peer.getSession().getPeerCertificates()[0];
                    require(MessageDigest.isEqual(served.getEncoded(),leaf.getEncoded())&&
                        hex(served.getEncoded()).equals(config.get("leafSha256").getAsString()));
                }
            }
            pins.add(pin);
        }
        require(String.join(",",pins).equals(in.get("pins").getAsString()));
    }
    static JsonObject request(Page page,String url,String method,JsonObject body,String token,boolean form){
        JsonObject input=new JsonObject();input.addProperty("url",url);input.addProperty("method",method);input.addProperty("form",form);
        if(body!=null)input.add("body",body);if(token!=null)input.addProperty("token",token);
        Object result=page.evaluate("async q=>{const h={};if(q.token)h.Authorization='Bearer '+q.token;if(q.body)h['Content-Type']=q.form?'application/x-www-form-urlencoded':'application/json';const r=await fetch(q.url,{method:q.method,headers:h,body:q.body?(q.form?new URLSearchParams(q.body):JSON.stringify(q.body)):undefined});const t=await r.text();return {status:r.status,data:t?JSON.parse(t):null};}",new Gson().fromJson(input,Map.class));
        return JsonParser.parseString(new Gson().toJson(result)).getAsJsonObject();
    }
    static void submit(Page p){p.locator("input[type=submit],button[type=submit]").last().click();}
    static void upstream(Page p,String who,boolean passwordOnly)throws Exception{
        p.waitForFunction("host=>location.hostname===host||Array.from(document.querySelectorAll('a,button')).some(e=>e.textContent.includes('Original Keycloak')||e.textContent.includes('Private Keycloak'))",KC_HOST);
        if(!URI.create(p.url()).getHost().equals(KC_HOST))p.getByText(java.util.regex.Pattern.compile("(Original|Private) Keycloak")).first().click();
        phase=who+"-keycloak-login";JsonObject user=state.getAsJsonObject("users").getAsJsonObject(who);
        p.locator("#username").fill(who);p.locator("#password").fill(user.get(user.get("changed").getAsBoolean()?"password":"initialPassword").getAsString());p.locator("#kc-login").click();
        if(passwordOnly){p.locator("input[name=otp]").waitFor();return;}
        for(int step=0;step<8;step++){
            p.waitForFunction("host=>location.hostname!==host||!!document.querySelector('input[name=password-new],input[name=totpSecret],input[name=otp]')",KC_HOST);
            if(!URI.create(p.url()).getHost().equals(KC_HOST))break;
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
        require(!URI.create(p.url()).getHost().equals(KC_HOST));
        if(!who.equals("outsider")){require(user.get("changed").getAsBoolean()&&!user.get("totpSecret").getAsString().isEmpty());user.addProperty("enrolled",true);save();}
    }
    static JsonObject authorize(Page page,String who,String nonce)throws Exception{
        String verifier=UUID.randomUUID().toString().replace("-","")+UUID.randomUUID().toString().replace("-","");
        String challenge=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        String flow=UUID.randomUUID().toString(),oidcNonce=UUID.randomUUID().toString();
        String scope="openid urn:matrix:client:api:* urn:matrix:client:device:P0V3"+who.toUpperCase()+nonce;
        String url=AUTH+"/authorize?client_id="+CLIENT+"&redirect_uri="+enc(ELEMENT+"/")+"&response_type=code&scope="+enc(scope)+"&state="+enc(flow)+"&nonce="+enc(oidcNonce)+"&code_challenge_method=S256&code_challenge="+enc(challenge);
        boolean[] upstreamPkce={false};page.onRequest(r->{URI u=URI.create(r.url());if(KC_HOST.equals(u.getHost())&&u.getPath().endsWith("/protocol/openid-connect/auth"))upstreamPkce[0]=r.url().contains("code_challenge_method=S256")&&r.url().contains("client_id=matrix-mas");});
        try{
            phase=who+"-mas-authorization";page.navigate(url);upstream(page,who,false);require(upstreamPkce[0]);
            phase=who+"-mas-consent";
            for(int step=0;step<5;step++){
                if(URI.create(page.url()).getHost().equals(elementHost()))break;
                Locator button=page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(java.util.regex.Pattern.compile("^(Continue|Authorize|Authorise|Allow|Continue to .*)$"))).first();
                button.click();page.waitForTimeout(500);
            }
            page.waitForURL(u->URI.create(u).getHost().equals(elementHost())&&URI.create(u).getPath().equals("/")&&URI.create(u).getRawQuery()!=null&&URI.create(u).getRawQuery().contains("code="));
            Map<String,String> params=new HashMap<>();for(String part:URI.create(page.url()).getRawQuery().split("&")){String[] kv=part.split("=",2);params.put(kv[0],URLDecoder.decode(kv[1],StandardCharsets.UTF_8));}
            require(flow.equals(params.get("state"))&&params.containsKey("code"));
            JsonObject body=new JsonObject();body.addProperty("grant_type","authorization_code");body.addProperty("client_id",CLIENT);body.addProperty("redirect_uri",ELEMENT+"/");body.addProperty("code",params.get("code"));body.addProperty("code_verifier","x".repeat(64));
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
        Page page=context(browser,true).newPage();page.setDefaultTimeout(90000);
        try{
            phase="unprovisioned-identity-denial";
            page.navigate(AUTH+"/authorize?client_id="+CLIENT+"&redirect_uri="+enc(ELEMENT+"/")+"&response_type=code&scope="+enc("openid urn:matrix:client:api:* urn:matrix:client:device:P0V3OUTSIDER01")+"&code_challenge_method=S256&code_challenge="+"A".repeat(43));
            upstream(page,"outsider",false);phase="unprovisioned-identity-policy";
            page.waitForFunction("()=>/not allowed|not permitted|not available|registration.*disabled/i.test(document.body.innerText)");
            require(URI.create(page.url()).getHost().equals(authHost()));
        }catch(Exception e){Files.writeString(directory.resolve("outsider-policy-diagnostic.txt"),page.locator("body").innerText().replaceAll("[A-Za-z0-9_+/=-]{40,}","[redacted]"));throw e;}
        finally{page.context().close();}
    }
    // Qualified workflows use separate native OIDC sessions and never import crypto stores or reset identity.
    static Page qualifiedLogin(Browser browser,String who)throws Exception{
        Page page=context(browser).newPage();page.setDefaultTimeout(90000);
        page.navigate(ELEMENT+"/#/login");
        page.waitForFunction("host=>location.hostname!==host||Array.from(document.querySelectorAll('button,[role=button],a')).some(e=>e.textContent.includes('Continue'))",elementHost());
        if(URI.create(page.url()).getHost().equals(elementHost()))page.getByText(java.util.regex.Pattern.compile("^Continue.*")).first().click();
        upstream(page,who,false);
        for(int i=0;i<5&&!URI.create(page.url()).getHost().equals(elementHost());i++){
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
        page.waitForFunction("q=>window.mxMatrixClientPeg?.get()?.getUserId()==='@'+q.who+':'+q.server",Map.of("who",who,"server",SERVER));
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
    static void writePrivateNew(Path path,byte[] bytes)throws Exception{
        require(bytes.length>0&&bytes.length<=8192&&path.isAbsolute()&&
            path.getParent().equals(statePath.getParent())&&
            Files.getPosixFilePermissions(path.getParent()).equals(PosixFilePermissions.fromString("rwx------")));
        try(var channel=java.nio.channels.FileChannel.open(path,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer buffer=ByteBuffer.wrap(bytes);while(buffer.hasRemaining())channel.write(buffer);channel.force(true);
        }
        try(var channel=java.nio.channels.FileChannel.open(path.getParent(),StandardOpenOption.READ)){channel.force(true);}
    }
    /** INSTALL-only original OWNER session through the selected MAS PKCE client.
     * RESTORE independently authenticates the imported account in the ordinary
     * browser journey above; it does NOT require another owner-session enrollment.
     * Android target refresh of inherited source custody remains owner-held. */
    static JsonObject originalOwnerSession(Browser browser,JsonObject input)throws Exception{
        require(input.get("issueOwnerSession").getAsBoolean()&&input.get("serviceId").getAsString().equals("element")&&
            (!input.has("sourceOracle")||input.get("sourceOracle").isJsonNull()));
        String invocation=input.get("invocationId").getAsString();
        Path tokenFile=Path.of(input.get("ownerSessionFile").getAsString());
        Path refreshFile=tokenFile.resolveSibling(tokenFile.getFileName()+".refresh");
        require(tokenFile.getFileName().toString().equals(invocation+"-original-owner-session.token")&&
            tokenFile.getParent().equals(statePath.getParent())&&
            !Files.exists(tokenFile,LinkOption.NOFOLLOW_LINKS)&&!Files.exists(refreshFile,LinkOption.NOFOLLOW_LINKS));
        // Fence BEFORE first new MAS /authorize and retain the attempted effect on lost ACK.
        JsonObject intent=new JsonObject();intent.addProperty("invocationId",invocation);
        intent.addProperty("clientId",CLIENT);intent.addProperty("issuer",AUTH+"/");
        intent.addProperty("ownerUserId","@owner:"+SERVER);
        writePrivateNew(tokenFile.resolveSibling(tokenFile.getFileName()+".intent.json"),
            intent.toString().getBytes(StandardCharsets.UTF_8));
        Page page=context(browser,true).newPage();page.setDefaultTimeout(90000);
        try{
            phase="qualified-original-owner-session-pkce";
            String nonce=invocation.replace("-","");nonce=nonce.substring(nonce.length()-12);
            JsonObject tokens=authorize(page,"owner",nonce);
            String bearer=tokens.get("access_token").getAsString();
            String refresh=tokens.get("refresh_token").getAsString();
            require(bearer.matches("[A-Za-z0-9._~+/=-]{40,8192}")&&
                refresh.matches("[A-Za-z0-9._~+/=-]{40,8192}")&&!refresh.equals(bearer)&&
                tokens.get("token_type").getAsString().equalsIgnoreCase("Bearer"));
            String owner="@owner:"+SERVER;
            JsonObject me=request(page,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,bearer,false);
            JsonObject devices=request(page,ELEMENT+"/_matrix/client/v3/devices","GET",null,bearer,false);
            require(me.get("status").getAsInt()==200&&me.getAsJsonObject("data").get("user_id").getAsString().equals(owner)&&
                devices.get("status").getAsInt()==200&&devices.getAsJsonObject("data").getAsJsonArray("devices").size()>=1);
            String deviceId=me.getAsJsonObject("data").get("device_id").getAsString();
            require(deviceId.matches("[A-Za-z0-9_-]{8,80}")&&devices.getAsJsonObject("data").getAsJsonArray("devices")
                .asList().stream().anyMatch(d->d.getAsJsonObject().get("device_id").getAsString().equals(deviceId)));
            String upstream=state.getAsJsonObject("users").getAsJsonObject("owner").get("subject").getAsString();
            require(upstream.matches("[0-9a-f-]{36}")&&tokens.get("subject").getAsString().matches("[0-9a-f-]{36}"));
            byte[] raw=bearer.getBytes(StandardCharsets.US_ASCII);
            byte[] renewal=refresh.getBytes(StandardCharsets.US_ASCII);
            writePrivateNew(refreshFile,renewal);
            writePrivateNew(tokenFile,raw);
            JsonObject receipt=new JsonObject();receipt.addProperty("ownerSessionSha256",hex(raw));
            receipt.addProperty("ownerSessionRefreshSha256",hex(renewal));
            receipt.addProperty("ownerSessionUserId",owner);
            receipt.addProperty("ownerSessionMasSubject",tokens.get("subject").getAsString());
            receipt.addProperty("ownerSessionUpstreamSubject",upstream);
            receipt.addProperty("ownerSessionDeviceCount",devices.getAsJsonObject("data").getAsJsonArray("devices").size());
            receipt.addProperty("ownerSessionDeviceId",deviceId);
            receipt.addProperty("ownerSessionClientId",CLIENT);
            return receipt;
        }finally{page.context().close();}
    }
    /** Separate original READER MAS PKCE; no credential leaks into stdout or oracle.
     * The intent is durable BEFORE /authorize; an interrupted slot is not replayable.
     * This is fresh INSTALL custody, never a RESTORE login or direct LiveKit grant. */
    static JsonObject originalReaderSession(Browser browser,JsonObject input,JsonObject oracle)throws Exception{
        require(input.get("issueOwnerSession").getAsBoolean()&&input.get("serviceId").getAsString().equals("element")&&
            (!input.has("sourceOracle")||input.get("sourceOracle").isJsonNull()));
        String invocation=input.get("invocationId").getAsString();
        String room=oracle.get("room").getAsString();
        require(room.matches("![A-Za-z0-9_-]{8,80}:matrix\\.datamancy\\.net"));
        Path tokenFile=Path.of(input.get("ownerSessionFile").getAsString())
            .resolveSibling(invocation+"-original-reader-session.token");
        Path refreshFile=tokenFile.resolveSibling(tokenFile.getFileName()+".refresh");
        require(tokenFile.getParent().equals(statePath.getParent())&&
            !Files.exists(tokenFile,LinkOption.NOFOLLOW_LINKS)&&!Files.exists(refreshFile,LinkOption.NOFOLLOW_LINKS));
        JsonObject intent=new JsonObject();intent.addProperty("invocationId",invocation);
        intent.addProperty("clientId",CLIENT);intent.addProperty("issuer",AUTH+"/");
        intent.addProperty("readerUserId","@reader:"+SERVER);intent.addProperty("roomId",room);
        writePrivateNew(tokenFile.resolveSibling(tokenFile.getFileName()+".intent.json"),
            intent.toString().getBytes(StandardCharsets.UTF_8));
        Page page=context(browser,true).newPage();page.setDefaultTimeout(90000);
        try{
            phase="qualified-original-reader-session-pkce";
            String nonce=invocation.replace("-","");nonce=nonce.substring(nonce.length()-12);
            JsonObject tokens=authorize(page,"reader",nonce);
            String bearer=tokens.get("access_token").getAsString();
            String refresh=tokens.get("refresh_token").getAsString();
            require(bearer.matches("[A-Za-z0-9._~+/=-]{40,8192}")&&
                refresh.matches("[A-Za-z0-9._~+/=-]{40,8192}")&&!refresh.equals(bearer)&&
                tokens.get("token_type").getAsString().equalsIgnoreCase("Bearer"));
            String reader="@reader:"+SERVER;
            JsonObject me=request(page,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,bearer,false);
            JsonObject devices=request(page,ELEMENT+"/_matrix/client/v3/devices","GET",null,bearer,false);
            require(me.get("status").getAsInt()==200&&me.getAsJsonObject("data").get("user_id").getAsString().equals(reader)&&
                devices.get("status").getAsInt()==200&&devices.getAsJsonObject("data").getAsJsonArray("devices").size()>=1);
            String deviceId=me.getAsJsonObject("data").get("device_id").getAsString();
            require(deviceId.matches("[A-Za-z0-9_-]{8,80}")&&devices.getAsJsonObject("data").getAsJsonArray("devices")
                .asList().stream().anyMatch(d->d.getAsJsonObject().get("device_id").getAsString().equals(deviceId)));
            String upstream=state.getAsJsonObject("users").getAsJsonObject("reader").get("subject").getAsString();
            require(upstream.matches("[0-9a-f-]{36}")&&tokens.get("subject").getAsString().matches("[0-9a-f-]{36}"));
            byte[] raw=bearer.getBytes(StandardCharsets.US_ASCII);
            byte[] renewal=refresh.getBytes(StandardCharsets.US_ASCII);
            writePrivateNew(refreshFile,renewal);
            writePrivateNew(tokenFile,raw);
            JsonObject receipt=new JsonObject();receipt.addProperty("readerSessionSha256",hex(raw));
            receipt.addProperty("readerSessionRefreshSha256",hex(renewal));
            receipt.addProperty("readerSessionUserId",reader);
            receipt.addProperty("readerSessionMasSubject",tokens.get("subject").getAsString());
            receipt.addProperty("readerSessionUpstreamSubject",upstream);
            receipt.addProperty("readerSessionDeviceCount",devices.getAsJsonObject("data").getAsJsonArray("devices").size());
            receipt.addProperty("readerSessionDeviceId",deviceId);
            receipt.addProperty("readerSessionRoomId",room);
            receipt.addProperty("readerSessionClientId",CLIENT);
            return receipt;
        }finally{page.context().close();}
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
                room=(String)sender.evaluate("async server=>{const c=window.mxMatrixClientPeg.get();return (await c.createRoom({visibility:'private',preset:'private_chat',name:'Qualified encrypted fixture',creation_content:{'m.federate':false},invite:['@reader:'+server],initial_state:[{type:'m.room.encryption',state_key:'',content:{algorithm:'m.megolm.v1.aes-sha2'}}]})).room_id}",SERVER);
                receiver.evaluate("async room=>window.mxMatrixClientPeg.get().joinRoom(room)",room);
                String route=ELEMENT+"/#/room/"+enc(room);sender.navigate(route);receiver.navigate(route);
                resolved(sender,"async room=>!!window.mxMatrixClientPeg.get().getRoom(room)",room);
                message="Qualified encrypted message "+input.get("invocationId").getAsString();
                Locator composer=sender.locator("[contenteditable=true][role=textbox]").last();composer.fill(message);composer.press("Enter");
                receiver.getByText(message,new Page.GetByTextOptions().setExact(true)).first().waitFor();
                event=(String)receiver.evaluate("q=>window.mxMatrixClientPeg.get().getRoom(q.room).getLiveTimeline().getEvents().find(e=>e.getContent().body===q.message&&e.getWireType()==='m.room.encrypted').getId()",Map.of("room",room,"message",message));
                JsonObject wire=nativeEvent(receiver,room,event);require(wire.get("type").getAsString().equals("m.room.encrypted")&&!wire.getAsJsonObject("content").has("body")&&
                    wire.get("event_id").getAsString().equals(event)&&wire.get("room_id").getAsString().equals(room)&&wire.get("sender").getAsString().equals("@owner:"+SERVER));
                oracle=new JsonObject();oracle.addProperty("room",room);oracle.addProperty("event",event);oracle.addProperty("message",message);
                oracle.addProperty("sender",wire.get("sender").getAsString());
                oracle.addProperty("algorithm",wire.getAsJsonObject("content").get("algorithm").getAsString());
                oracle.addProperty("ciphertextSha256",sha(wire.getAsJsonObject("content").get("ciphertext").getAsString()));
                String media="Qualified attachment "+input.get("invocationId").getAsString();
                String uri=(String)sender.evaluate("async text=>{const c=window.mxMatrixClientPeg.get();const r=await fetch('/_matrix/media/v3/upload?filename=qualified.txt',{method:'POST',headers:{Authorization:'Bearer '+c.getAccessToken(),'Content-Type':'text/plain'},body:text});if(r.status!==200)throw Error('upload');return (await r.json()).content_uri}",media);
                oracle.addProperty("media",uri);oracle.addProperty("mediaSha256",sha(media));
                String session=wire.getAsJsonObject("content").get("session_id").getAsString();oracle.addProperty("session",session);
                // An ORIGINAL independent private room is owned by reader, never invited to
                // owner. Restore checks its exact original event and re-observes denial.
                phase="qualified-original-authorization-fixture";
                String deniedName="DeniedMatrix"+input.get("invocationId").getAsString().replace("-","").substring(0,12);
                String deniedRoom=(String)receiver.evaluate("async name=>{const c=window.mxMatrixClientPeg.get();return (await c.createRoom({visibility:'private',preset:'private_chat',name,creation_content:{'m.federate':false},initial_state:[{type:'m.room.encryption',state_key:'',content:{algorithm:'m.megolm.v1.aes-sha2'}}]})).room_id}",deniedName);
                receiver.navigate(ELEMENT+"/#/room/"+enc(deniedRoom));
                resolved(receiver,"room=>!!window.mxMatrixClientPeg.get().getRoom(room)",deniedRoom);
                String deniedMessage="Original private reader event "+input.get("invocationId").getAsString();
                Locator deniedComposer=receiver.locator("[contenteditable=true][role=textbox]").last();
                deniedComposer.fill(deniedMessage);deniedComposer.press("Enter");
                receiver.getByText(deniedMessage,new Page.GetByTextOptions().setExact(true)).first().waitFor();
                String deniedEvent=(String)receiver.evaluate("q=>window.mxMatrixClientPeg.get().getRoom(q.room).getLiveTimeline().getEvents().find(e=>e.getContent().body===q.message&&e.getWireType()==='m.room.encrypted').getId()",Map.of("room",deniedRoom,"message",deniedMessage));
                JsonObject denialWire=nativeEvent(receiver,deniedRoom,deniedEvent);
                require(denialWire.get("type").getAsString().equals("m.room.encrypted")&&
                    denialWire.get("event_id").getAsString().equals(deniedEvent)&&
                    denialWire.get("sender").getAsString().equals("@reader:"+SERVER));
                oracle.addProperty("forbiddenRoomId",deniedRoom);oracle.addProperty("forbiddenEventId",deniedEvent);
                oracle.addProperty("forbiddenRoomName",deniedName);
                oracle.addProperty("forbiddenCipherSha256",sha(denialWire.getAsJsonObject("content").get("ciphertext").getAsString()));
                receiver.navigate(ELEMENT+"/#/room/"+enc(room));
            }else{oracle=source.deepCopy();room=oracle.get("room").getAsString();message=oracle.get("message").getAsString();event=oracle.get("event").getAsString();}
            phase="qualified-encrypted-source-readback";
            JsonObject wire=nativeEvent(receiver,room,event);
            require(wire.get("type").getAsString().equals("m.room.encrypted")&&!wire.getAsJsonObject("content").has("body")&&
                wire.get("event_id").getAsString().equals(event)&&wire.get("room_id").getAsString().equals(room));
            require(
                wire.get("sender").getAsString().equals(oracle.get("sender").getAsString())&&
                wire.getAsJsonObject("content").get("algorithm").getAsString().equals(oracle.get("algorithm").getAsString())&&
                oracle.get("algorithm").getAsString().equals("m.megolm.v1.aes-sha2")&&
                wire.getAsJsonObject("content").get("session_id").getAsString().equals(oracle.get("session").getAsString()));
            require(sha(wire.getAsJsonObject("content").get("ciphertext").getAsString()).equals(oracle.get("ciphertextSha256").getAsString()));
            phase="qualified-exact-session-backup";
            resolved(receiver,"async q=>{const h={Authorization:'Bearer '+window.mxMatrixClientPeg.get().getAccessToken()};const v=await fetch('/_matrix/client/v3/room_keys/version',{headers:h});if(!v.ok)return false;const version=(await v.json()).version;const k=await fetch('/_matrix/client/v3/room_keys/keys/'+encodeURIComponent(q.room)+'/'+encodeURIComponent(q.session)+'?version='+encodeURIComponent(version),{headers:h});return k.ok&&!!(await k.json()).session_data}",Map.of("room",room,"session",oracle.get("session").getAsString()));
            phase="qualified-authenticated-media";
            String media=(String)receiver.evaluate("async uri=>{const c=window.mxMatrixClientPeg.get();const bits=uri.slice(6).split('/');const r=await fetch('/_matrix/client/v1/media/download/'+bits.map(encodeURIComponent).join('/'),{headers:{Authorization:'Bearer '+c.getAccessToken()}});if(r.status!==200)throw Error('media');return await r.text()}",oracle.get("media").getAsString());
            require(sha(media).equals(oracle.get("mediaSha256").getAsString()));
            phase="qualified-original-private-room-denial";
            String forbidden=oracle.get("forbiddenRoomId").getAsString(), forbiddenEvent=oracle.get("forbiddenEventId").getAsString();
            JsonObject forbiddenWire=nativeEvent(receiver,forbidden,forbiddenEvent);
            require(forbiddenWire.get("event_id").getAsString().equals(forbiddenEvent)&&
                forbiddenWire.get("sender").getAsString().equals("@reader:"+SERVER)&&
                sha(forbiddenWire.getAsJsonObject("content").get("ciphertext").getAsString()).equals(oracle.get("forbiddenCipherSha256").getAsString()));
            String ownerToken=(String)sender.evaluate("()=>window.mxMatrixClientPeg.get().getAccessToken()");
            JsonObject deniedOwner=request(sender,ELEMENT+"/_matrix/client/v3/rooms/"+enc(forbidden)+"/event/"+enc(forbiddenEvent),"GET",null,ownerToken,false);
            require(Set.of(403,404).contains(deniedOwner.get("status").getAsInt()));
            phase="qualified-browser-authorization-denial";
            Page denied=context(browser).newPage();denied.navigate(ELEMENT+"/#/login");
            require(Boolean.TRUE.equals(denied.evaluate("async q=>{const bits=q.media.slice(6).split('/');for(const path of ['/_matrix/client/v3/rooms/'+encodeURIComponent(q.room)+'/event/'+encodeURIComponent(q.event),'/_matrix/client/v1/media/download/'+bits.map(encodeURIComponent).join('/')]){const r=await fetch(path,{headers:{Authorization:'Bearer invalid-qualified-token'}});if(r.status!==401)return false;}return true}",Map.of("room",room,"event",event,"media",oracle.get("media").getAsString()))));
            denied.context().close();sender.context().close();receiver.context().close();
            phase="qualified-fresh-device-recovery";
            Page fresh=qualifiedLogin(browser,"reader");fresh.navigate(ELEMENT+"/#/room/"+enc(room));
            fresh.getByText(message,new Page.GetByTextOptions().setExact(true)).first().waitFor();
            fresh.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("qualified-recovered.png")));
            fresh.context().close();
            JsonObject ownerSession=input.get("issueOwnerSession").getAsBoolean()?
                originalOwnerSession(browser,input):null;
            JsonObject readerSession=ownerSession==null?null:originalReaderSession(browser,input,oracle);
            if(readerSession!=null)require(!readerSession.get("readerSessionDeviceId").equals(ownerSession.get("ownerSessionDeviceId"))&&
                !readerSession.get("readerSessionSha256").equals(ownerSession.get("ownerSessionSha256"))&&
                !readerSession.get("readerSessionRefreshSha256").equals(ownerSession.get("ownerSessionRefreshSha256")));
            JsonObject out=new JsonObject();out.addProperty("invocationId",input.get("invocationId").getAsString());out.add("oracle",oracle);
            if(ownerSession!=null)for(var entry:ownerSession.entrySet())out.add(entry.getKey(),entry.getValue());
            if(readerSession!=null)for(var entry:readerSession.entrySet())out.add(entry.getKey(),entry.getValue());
            out.addProperty("browser-workflow",true);out.addProperty("browser-authorization-denial",true);
            out.addProperty("encrypted-room-history",true);out.addProperty("media-authorization",true);out.addProperty("recovered-device-keys",true);out.addProperty("authorization-denial",true);
            System.out.println(out);
        }
    }
    static void qualifiedMas(Browser browser,JsonObject input)throws Exception{
        String nonce=input.get("invocationId").getAsString().replace("-","");nonce=nonce.substring(nonce.length()-12);
        JsonObject subjects=new JsonObject(),tokens=new JsonObject();
        for(String who:List.of("owner","reader")){
            Page page=context(browser,true).newPage();page.setDefaultTimeout(90000);
            try{
                JsonObject token=authorize(page,who,nonce);tokens.add(who,token);
                JsonObject me=request(page,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,token.get("access_token").getAsString(),false);
                require(me.get("status").getAsInt()==200&&me.getAsJsonObject("data").get("user_id").getAsString().equals("@"+who+":"+SERVER));
                require(request(page,ELEMENT+"/_matrix/client/v3/account/whoami","GET",null,"invalid-qualified-token",false).get("status").getAsInt()==401);
                JsonObject identity=new JsonObject();identity.addProperty("masSubject",token.get("subject").getAsString());
                identity.addProperty("upstreamSubject",state.getAsJsonObject("users").getAsJsonObject(who).get("subject").getAsString());subjects.add(who,identity);
                JsonObject grant=new JsonObject();grant.addProperty("client_id",CLIENT);grant.addProperty("grant_type","password");grant.addProperty("username",who);
                grant.addProperty("password",state.getAsJsonObject("users").getAsJsonObject(who).get("password").getAsString());
                JsonObject denied=request(page,AUTH+"/oauth2/token","POST",grant,null,true);
                require(denied.get("status").getAsInt()==400&&!denied.getAsJsonObject("data").has("access_token"));
            }finally{page.context().close();}
        }
        // Access/id tokens are ephemeral: never persist them in original custody.
        Page partial=context(browser).newPage();partial.setDefaultTimeout(90000);
        try{partial.navigate(AUTH+"/login");upstream(partial,"owner",true);require(URI.create(partial.url()).getHost().equals(KC_HOST));}
        finally{partial.context().close();}
        require(state.getAsJsonObject("users").has("outsider"));
        denyOutsider(browser); // Independent registered upstream identity cannot join MAS.
        JsonObject oracle=new JsonObject();oracle.add("subjects",subjects);
        if(input.has("sourceOracle")&&!input.get("sourceOracle").isJsonNull())require(oracle.equals(input.getAsJsonObject("sourceOracle")));
        JsonObject out=new JsonObject();out.addProperty("invocationId",input.get("invocationId").getAsString());out.add("oracle",oracle);
        out.addProperty("oidc-delegation",true);out.addProperty("token-denial",true);out.addProperty("authorization-denial",true);
        out.addProperty("unprovisioned-identity-denial",true);
        out.addProperty("browser-workflow",true);out.addProperty("browser-authorization-denial",true);System.out.println(out);
    }
    public static void main(String[] args){
        try{
            JsonObject in=JsonParser.parseString(new String(System.in.readNBytes(65537),StandardCharsets.UTF_8)).getAsJsonObject();
            require(in.get("canonical").getAsBoolean()&&in.get("qualified").getAsBoolean()&&
                Set.of("element","synapse","matrix-authentication-service").contains(in.get("serviceId").getAsString())&&
                Pattern.matches("case-[a-f0-9-]{36}",in.get("invocationId").getAsString()));
            directory=Path.of(in.get("directory").getAsString());
            statePath=Path.of(in.get("custodyStatePath").getAsString());
            require(directory.isAbsolute()&&statePath.isAbsolute()&&!statePath.startsWith(directory)&&
                directory.equals(directory.toRealPath(LinkOption.NOFOLLOW_LINKS))&&
                statePath.getParent().equals(statePath.getParent().toRealPath(LinkOption.NOFOLLOW_LINKS))&&
                Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------"))&&
                Files.getPosixFilePermissions(statePath.getParent()).equals(PosixFilePermissions.fromString("rwx------"))&&
                Files.getPosixFilePermissions(statePath).equals(PosixFilePermissions.fromString("rw-------"))&&
                !Files.isSymbolicLink(statePath));
            state=JsonParser.parseString(Files.readString(statePath)).getAsJsonObject();
            require(state.getAsJsonObject("users").has("owner")&&state.getAsJsonObject("users").has("reader"));
            verifySelectedTls(in);
            qualified(in);
            verifySelectedTls(in);
        }catch(Exception e){System.err.println("Selected Matrix identity failed at "+phase+": "+e.getClass().getSimpleName());System.exit(1);}
    }
}
