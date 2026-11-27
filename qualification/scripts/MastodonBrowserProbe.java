import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.io.ByteArrayInputStream;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;

/** Native login/OAuth PKCE, direct-message API/streaming and browser readback; never public RSS publishing. */
public class MastodonBrowserProbe {
    static String phase="configuration";
    static Path diagnostics;
    static String ORIGIN="https://social:8443";
    static void require(boolean v){if(!v)throw new IllegalStateException("Private social assertion failed");}
    static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    static BrowserContext context(Browser browser){
        BrowserContext c=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false));c.route("**/*",r->{URI u=URI.create(r.request().url());
            if("https".equals(u.getScheme()) && URI.create(ORIGIN).getHost().equals(u.getHost()) &&
                u.getPort()==URI.create(ORIGIN).getPort()){
                if(u.getPath().equals("/fixture-callback"))r.fulfill(new Route.FulfillOptions().setStatus(200).setContentType("text/html").setBody("Private OAuth callback"));else r.resume();
            }else r.abort();});return c;
    }
    static String login(Page page,JsonObject app,String user,String password,boolean canonical)throws Exception{
        try {
        String verifier=UUID.randomUUID().toString().replace("-","")+UUID.randomUUID().toString().replace("-","");
        String challenge=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        String state=UUID.randomUUID().toString();
        String authorize=ORIGIN+"/oauth/authorize?client_id="+enc(app.get("client_id").getAsString())+"&redirect_uri="+enc(ORIGIN+"/fixture-callback")+"&response_type=code&scope="+enc(app.get("fixture_scopes").getAsString())+"&state="+enc(state)+"&code_challenge_method=S256&code_challenge="+enc(challenge);
        page.navigate(authorize);phase=user+"-login-form";
        page.locator("#user_email").fill(user+"@localhost.invalid");page.locator("#user_password").fill(password);
        Response loginResponse=page.waitForResponse(r->r.url().equals(ORIGIN+"/auth/sign_in")&&r.request().method().equals("POST"),()->page.locator("button[type=submit],input[type=submit]").first().click());
        require(loginResponse.status()!=429 && loginResponse.status()>=200 && loginResponse.status()<400);
        // A rate limit or lost acknowledgement remains uncertain; never replay login.
        phase=user+"-consent";
        page.waitForFunction("()=>location.pathname==='/fixture-callback'||Array.from(document.querySelectorAll('button,input[type=submit]')).some(e=>/^Authori[sz]e$/.test((e.textContent||e.value||'').trim()))");
        if(!URI.create(page.url()).getPath().equals("/fixture-callback"))page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(java.util.regex.Pattern.compile("^Authori[sz]e$"))).click();
        phase=user+"-callback";
        page.waitForURL(url->URI.create(url).getPath().equals("/fixture-callback"));
        Map<String,String> params=new HashMap<>();for(String entry:URI.create(page.url()).getRawQuery().split("&")){String[] kv=entry.split("=",2);params.put(kv[0],URLDecoder.decode(kv[1],StandardCharsets.UTF_8));}
        require(state.equals(params.get("state")) && params.containsKey("code"));
        JsonObject body=new JsonObject();body.addProperty("client_id",app.get("client_id").getAsString());body.addProperty("client_secret",app.get("client_secret").getAsString());
        body.addProperty("grant_type","authorization_code");body.addProperty("code",params.get("code"));body.addProperty("code_verifier",verifier);body.addProperty("redirect_uri",ORIGIN+"/fixture-callback");
        phase=user+"-pkce-negative";
        if(canonical)body.addProperty("code","invalid-original-browser-code");
        // Legacy V1 preserves the historical wrong-verifier assertion for its real code.
        body.addProperty("code_verifier","x".repeat(64));
        JsonObject wrong=fetch(page,"/oauth/token","POST",body,null,null);require(wrong.get("status").getAsInt()==400 && wrong.getAsJsonObject("data").get("error").getAsString().equals("invalid_grant"));
        // Submit the REAL one-use authorization code ONCE, after unrelated denial.
        body.addProperty("code",params.get("code"));body.addProperty("code_verifier",verifier);
        JsonObject response=fetch(page,"/oauth/token","POST",body,null,null);
        require(response.get("status").getAsInt()==200);String token=response.getAsJsonObject("data").get("access_token").getAsString();
        if(!canonical){
            // Historical V1 probe checked reuse AFTER a definite successful grant.
            JsonObject replay=fetch(page,"/oauth/token","POST",body,null,null);
            require(replay.get("status").getAsInt()==400 && replay.getAsJsonObject("data").get("error").getAsString().equals("invalid_grant"));
        }
        return token;
        } catch(Exception e) {
            Files.writeString(diagnostics.resolve("login-diagnostic.txt"),"Path: "+URI.create(page.url()).getPath()+"\n"+page.locator("h1,h2,button,input[type=submit],.flash-message,.error").allTextContents());
            throw e;
        }
    }
    static JsonObject fetch(Page page,String path,String method,JsonObject body,String token,String idempotency){
        JsonObject request=new JsonObject();request.addProperty("path",path);request.addProperty("method",method);
        if(body!=null)request.add("body",body);if(token!=null)request.addProperty("token",token);if(idempotency!=null)request.addProperty("idempotency",idempotency);
        Object result=page.evaluate("async q=>{const headers={'Content-Type':'application/json'};if(q.token)headers.Authorization='Bearer '+q.token;if(q.idempotency)headers['Idempotency-Key']=q.idempotency;const r=await fetch(q.path,{method:q.method,headers,body:q.body?JSON.stringify(q.body):undefined});return {status:r.status,data:await r.json()};}",new Gson().fromJson(request,Map.class));
        return JsonParser.parseString(new Gson().toJson(result)).getAsJsonObject();
    }
    static void canonical(JsonObject in)throws Exception{
        ORIGIN="https://social.datamancy.net";
        Path dir=Path.of(in.get("directory").getAsString());diagnostics=dir;
        JsonObject original=in.getAsJsonObject("original");
        require(original.get("ownerId").getAsString().matches("[0-9]+") &&
            original.get("readerId").getAsString().matches("[0-9]+") &&
            original.get("statusId").getAsString().matches("[0-9]+") &&
            original.get("mediaSha256").getAsString().matches("[a-f0-9]{64}") &&
            original.get("statusText").getAsString().matches("Original private social [a-f0-9]{18}"));
        String address=in.get("address").getAsString();
        require(address.matches("(?:10|172|192)\\.[0-9.]{5,15}") &&
            in.get("spki").getAsString().matches("[a-zA-Z0-9+/]{43}=") &&
            in.get("browser").getAsString().startsWith("/"));
        X509Certificate ca=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(
            new ByteArrayInputStream(in.get("caPem").getAsString().getBytes(StandardCharsets.US_ASCII)));
        KeyStore trust=KeyStore.getInstance(KeyStore.getDefaultType());trust.load(null,null);trust.setCertificateEntry("original-social-ca",ca);
        TrustManagerFactory factory=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());factory.init(trust);
        SSLContext scopedTls=SSLContext.getInstance("TLS");scopedTls.init(null,factory.getTrustManagers(),null);
        try(var tcp=new java.net.Socket(address,443);var tls=(SSLSocket)scopedTls.getSocketFactory().createSocket(tcp,"social.datamancy.net",443,true)){
            SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);tls.startHandshake();
            X509Certificate leaf=(X509Certificate)tls.getSession().getPeerCertificates()[0];
            byte[] der=leaf.getEncoded();
            require(java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der)).equals(in.get("leafSha256").getAsString()));
            String pinned=Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(leaf.getPublicKey().getEncoded()));
            require(pinned.equals(in.get("spki").getAsString()));
        }
        try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
            Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions()
                .setExecutablePath(Path.of(in.get("browser").getAsString())).setHeadless(true)
                .setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--no-proxy-server",
                    "--ignore-certificate-errors-spki-list="+in.get("spki").getAsString(),
                    "--host-resolver-rules=MAP social.datamancy.net "+address+", MAP * ~NOTFOUND")))){
            Page owner=context(browser).newPage(),reader=context(browser).newPage();
            owner.setDefaultTimeout(90000);reader.setDefaultTimeout(90000);
            phase="original-owner-oauth";
            String ownerToken=login(owner,in.getAsJsonObject("ownerApp"),"owner",in.get("ownerPassword").getAsString(),true);
            phase="original-reader-oauth";
            String readerToken=login(reader,in.getAsJsonObject("readerApp"),"reader",in.get("readerPassword").getAsString(),true);
            JsonObject ownerAccount=fetch(owner,"/api/v1/accounts/verify_credentials","GET",null,ownerToken,null);
            JsonObject readerAccount=fetch(reader,"/api/v1/accounts/verify_credentials","GET",null,readerToken,null);
            require(ownerAccount.get("status").getAsInt()==200 && readerAccount.get("status").getAsInt()==200 &&
                ownerAccount.getAsJsonObject("data").get("id").getAsString().equals(original.get("ownerId").getAsString()) &&
                readerAccount.getAsJsonObject("data").get("id").getAsString().equals(original.get("readerId").getAsString()));
            phase="original-owner-private-status";
            String id=original.get("statusId").getAsString();
            JsonObject status=fetch(owner,"/api/v1/statuses/"+id,"GET",null,ownerToken,null);
            require(status.get("status").getAsInt()==200 &&
                status.getAsJsonObject("data").get("account").getAsJsonObject().get("id").getAsString().equals(original.get("ownerId").getAsString()) &&
                status.getAsJsonObject("data").get("content").getAsString().contains(original.get("statusText").getAsString()));
            owner.navigate(ORIGIN+"/@owner/"+id);
            owner.getByText(original.get("statusText").getAsString(),new Page.GetByTextOptions().setExact(false)).first().waitFor();
            owner.screenshot(new Page.ScreenshotOptions().setPath(dir.resolve("mastodon-original-owner.png")));
            phase="original-private-media";
            JsonArray files=status.getAsJsonObject("data").getAsJsonArray("media_attachments");require(files.size()==1);
            String url=files.get(0).getAsJsonObject().get("url").getAsString();
            require(url.startsWith(ORIGIN+"/system/"));
            String mediaHash=owner.evaluate("async u=>{const r=await fetch(u);if(!r.ok)throw Error('Original media refused');const data=await r.arrayBuffer();return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data))).map(x=>x.toString(16).padStart(2,'0')).join('')}",url).toString();
            require(mediaHash.equals(original.get("mediaSha256").getAsString()));
            phase="original-reader-denial";
            JsonObject denied=fetch(reader,"/api/v1/statuses/"+id,"GET",null,readerToken,null);
            require(denied.get("status").getAsInt()==403 || denied.get("status").getAsInt()==404);
            reader.navigate(ORIGIN+"/@owner/"+id);
            require(!reader.locator("body").innerText().contains(original.get("statusText").getAsString()));
            reader.screenshot(new Page.ScreenshotOptions().setPath(dir.resolve("mastodon-original-reader-denial.png")));
            JsonObject result=new JsonObject();result.addProperty("originalStatusId",id);
            result.addProperty("originalMediaSha256",mediaHash);result.addProperty("ownerId",original.get("ownerId").getAsString());
            result.addProperty("readerId",original.get("readerId").getAsString());
            result.addProperty("ownerUi",true);result.addProperty("readerDenied",true);
            System.out.println(result);
        }
    }
    public static void main(String[] args){
        try{
            JsonObject in=JsonParser.parseString(new String(System.in.readNBytes(65537),StandardCharsets.UTF_8)).getAsJsonObject();
            if(in.has("mode") && in.get("mode").getAsString().equals("canonical")){canonical(in);return;}
            Path dir=Path.of(in.get("directory").getAsString());diagnostics=dir;
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")))){
                try(Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true).setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--no-proxy-server",
                    "--ignore-certificate-errors-spki-list="+in.get("spki").getAsString(),"--host-resolver-rules=MAP social "+in.get("address").getAsString()+", MAP * ~NOTFOUND")))){
                    Page owner=context(browser).newPage(),reader=context(browser).newPage();owner.setDefaultTimeout(90000);reader.setDefaultTimeout(90000);
                    phase="owner-native-oauth";String ownerToken=login(owner,in.getAsJsonObject("ownerApp"),"owner",in.get("ownerPassword").getAsString(),false);
                    phase="reader-native-oauth";String readerToken=login(reader,in.getAsJsonObject("readerApp"),"reader",in.get("readerPassword").getAsString(),false);
                    require(fetch(owner,"/api/v1/accounts/verify_credentials","GET",null,ownerToken,null).getAsJsonObject("data").get("username").getAsString().equals("owner"));
                    require(fetch(reader,"/api/v1/accounts/verify_credentials","GET",null,readerToken,null).getAsJsonObject("data").get("username").getAsString().equals("reader"));
                    String id;
                    if(in.has("statusId")){id=in.get("statusId").getAsString();}
                    else{
                        phase="native-streaming";
                        reader.evaluate("token=>{window.events=[];window.stream=new WebSocket('wss://social:8443/api/v1/streaming?access_token='+encodeURIComponent(token)+'&stream=user');stream.onmessage=e=>events.push(JSON.parse(e.data));}",readerToken);
                        reader.waitForFunction("()=>stream.readyState===1");
                        phase="direct-post-and-scope-denial";
                        JsonObject post=new JsonObject();post.addProperty("status","@reader Private synthetic message "+in.get("nonce").getAsString());post.addProperty("visibility","direct");
                        require(fetch(reader,"/api/v1/statuses","POST",post,readerToken,null).get("status").getAsInt()==403);
                        if(in.has("withMedia")&&in.get("withMedia").getAsBoolean()){
                            phase="native-synthetic-media-upload";
                            Object uploaded=owner.evaluate("async token=>{const c=document.createElement('canvas');c.width=c.height=128;const x=c.getContext('2d');x.fillStyle='rgb(77,33,201)';x.fillRect(0,0,128,128);const blob=await new Promise(r=>c.toBlob(r,'image/png'));const f=new FormData();f.append('file',blob,'synthetic.png');f.append('description','Synthetic generated purple square');const r=await fetch('/api/v2/media',{method:'POST',headers:{Authorization:'Bearer '+token},body:f});return {status:r.status,data:await r.json()};}",ownerToken);
                            JsonObject upload=JsonParser.parseString(new Gson().toJson(uploaded)).getAsJsonObject();require(upload.get("status").getAsInt()==200||upload.get("status").getAsInt()==202);
                            String media=upload.getAsJsonObject("data").get("id").getAsString();boolean ready=false;
                            for(int attempt=0;attempt<90;attempt++){JsonObject result=fetch(owner,"/api/v1/media/"+media,"GET",null,ownerToken,null);if(result.get("status").getAsInt()==200&&!result.getAsJsonObject("data").get("url").isJsonNull()){ready=true;break;}Thread.sleep(1000);}
                            require(ready);JsonArray mediaIds=new JsonArray();mediaIds.add(media);post.add("media_ids",mediaIds);
                        }
                        JsonObject sent=fetch(owner,"/api/v1/statuses","POST",post,ownerToken,in.get("nonce").getAsString());
                        require(sent.get("status").getAsInt()==200);JsonObject data=sent.getAsJsonObject("data");id=data.get("id").getAsString();require(data.get("visibility").getAsString().equals("direct"));
                        require(fetch(owner,"/api/v1/statuses","POST",post,ownerToken,in.get("nonce").getAsString()).getAsJsonObject("data").get("id").getAsString().equals(id));
                        reader.waitForFunction("id=>events.some(e=>e.event==='notification' && JSON.parse(e.payload).status?.id===id)",id);
                        reader.evaluate("()=>stream.close()");
                    }
                    phase="authorized-readback";
                    JsonObject read=fetch(reader,"/api/v1/statuses/"+id,"GET",null,readerToken,null);require(read.get("status").getAsInt()==200);
                    require(read.getAsJsonObject("data").get("content").getAsString().contains(in.get("nonce").getAsString()));
                    JsonObject mediaProof=null;
                    if(in.has("withMedia")&&in.get("withMedia").getAsBoolean()){
                        phase="stored-media-readback";
                        JsonArray attachments=read.getAsJsonObject("data").getAsJsonArray("media_attachments");require(attachments.size()==1);
                        String url=attachments.get(0).getAsJsonObject().get("url").getAsString();require(url.startsWith(ORIGIN+"/system/"));
                        Object pixels=reader.evaluate("async url=>{const r=await fetch(url);if(!r.ok)throw Error('Media read failed');const bytes=await r.arrayBuffer();const image=await createImageBitmap(new Blob([bytes],{type:'image/png'}));const c=document.createElement('canvas');c.width=c.height=128;const x=c.getContext('2d');x.drawImage(image,0,0);return {sha256:Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))).map(b=>b.toString(16).padStart(2,'0')).join(''),width:image.width,height:image.height,pixel:Array.from(x.getImageData(64,64,1,1).data)};}",url);
                        mediaProof=JsonParser.parseString(new Gson().toJson(pixels)).getAsJsonObject();require(mediaProof.get("width").getAsInt()==128&&mediaProof.get("height").getAsInt()==128);
                        JsonArray pixel=mediaProof.getAsJsonArray("pixel");require(Math.abs(pixel.get(0).getAsInt()-77)<=2&&Math.abs(pixel.get(1).getAsInt()-33)<=2&&Math.abs(pixel.get(2).getAsInt()-201)<=2&&pixel.get(3).getAsInt()==255);
                    }
                    Page anonymous=context(browser).newPage();anonymous.navigate(ORIGIN+"/auth/sign_in");
                    int denied=fetch(anonymous,"/api/v1/statuses/"+id,"GET",null,null,null).get("status").getAsInt();require(denied==401||denied==404||denied==403);
                    phase="native-browser-message";
                    reader.navigate(ORIGIN+"/@owner/"+id);
                    reader.getByText("Private synthetic message "+in.get("nonce").getAsString(),new Page.GetByTextOptions().setExact(false)).first().waitFor();
                    reader.screenshot(new Page.ScreenshotOptions().setPath(dir.resolve(in.has("statusId")?"persisted-message.png":"message.png")));
                    JsonObject out=new JsonObject();out.addProperty("passed",true);out.addProperty("statusId",id);out.addProperty("nativeOAuthPkce",true);out.addProperty("wrongPkceVerifierDenied",true);out.addProperty("authorizationCodeReplayDenied",true);
                    out.addProperty("nativeBrowserReadback",true);out.addProperty("anonymousDirectMessageDenied",true);out.addProperty("fullStackAcceptance",false);
                    if(!in.has("statusId")){out.addProperty("readOnlyTokenWriteDenied",true);out.addProperty("idempotencyVerified",true);out.addProperty("nativeStreamingDelivered",true);}
                    if(mediaProof!=null){out.addProperty("nativeStoredMediaVerified",true);out.addProperty("mediaSha256",mediaProof.get("sha256").getAsString());}
                    System.out.println(out);
                }
            }
        }catch(Exception e){System.err.println("Private Mastodon failed at "+phase+": "+e.getClass().getSimpleName());System.exit(1);}
    }
}
