import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

/** Native login/OAuth PKCE, direct-message API/streaming and browser readback; never public RSS publishing. */
public class MastodonBrowserProbe {
    static String phase="configuration";
    static Path diagnostics;
    static final String ORIGIN="https://social:8443";
    static void require(boolean v){if(!v)throw new IllegalStateException("Private social assertion failed");}
    static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    static BrowserContext context(Browser browser){
        BrowserContext c=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false));c.route("**/*",r->{URI u=URI.create(r.request().url());
            if("https".equals(u.getScheme()) && "social".equals(u.getHost()) && u.getPort()==8443){
                if(u.getPath().equals("/fixture-callback"))r.fulfill(new Route.FulfillOptions().setStatus(200).setContentType("text/html").setBody("Private OAuth callback"));else r.resume();
            }else r.abort();});return c;
    }
    static String login(Page page,JsonObject app,String user,String password)throws Exception{
        try {
        String verifier=UUID.randomUUID().toString().replace("-","")+UUID.randomUUID().toString().replace("-","");
        String challenge=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        String state=UUID.randomUUID().toString();
        String authorize=ORIGIN+"/oauth/authorize?client_id="+enc(app.get("client_id").getAsString())+"&redirect_uri="+enc(ORIGIN+"/fixture-callback")+"&response_type=code&scope="+enc(app.get("fixture_scopes").getAsString())+"&state="+enc(state)+"&code_challenge_method=S256&code_challenge="+enc(challenge);
        for(int attempt=0;attempt<2;attempt++){
            page.navigate(authorize);phase=user+"-login-form";
            page.locator("#user_email").fill(user+"@localhost.invalid");page.locator("#user_password").fill(password);
            Response loginResponse=page.waitForResponse(r->r.url().equals(ORIGIN+"/auth/sign_in")&&r.request().method().equals("POST"),()->page.locator("button[type=submit],input[type=submit]").first().click());
            if(loginResponse.status()!=429)break;
            phase=user+"-native-login-rate-limit";
            require(attempt==0);
            long wait=java.time.Duration.between(java.time.Instant.now(),java.time.Instant.parse(loginResponse.headerValue("x-ratelimit-reset"))).toMillis()+1000;
            require(wait>0 && wait<=600000);
            Thread.sleep(wait); // Honor the upstream reset; never clear counters or retry status/media writes.
        }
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
        body.addProperty("code_verifier","x".repeat(64));
        JsonObject wrong=fetch(page,"/oauth/token","POST",body,null,null);require(wrong.get("status").getAsInt()==400 && wrong.getAsJsonObject("data").get("error").getAsString().equals("invalid_grant"));
        body.addProperty("code_verifier",verifier);
        JsonObject response=fetch(page,"/oauth/token","POST",body,null,null);
        require(response.get("status").getAsInt()==200);String token=response.getAsJsonObject("data").get("access_token").getAsString();
        JsonObject replay=fetch(page,"/oauth/token","POST",body,null,null);require(replay.get("status").getAsInt()==400 && replay.getAsJsonObject("data").get("error").getAsString().equals("invalid_grant"));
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
    public static void main(String[] args){
        try{
            JsonObject in=JsonParser.parseString(new String(System.in.readNBytes(65537),StandardCharsets.UTF_8)).getAsJsonObject();Path dir=Path.of(in.get("directory").getAsString());diagnostics=dir;
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")))){
                try(Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true).setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--no-proxy-server",
                    "--ignore-certificate-errors-spki-list="+in.get("spki").getAsString(),"--host-resolver-rules=MAP social "+in.get("address").getAsString()+", MAP * ~NOTFOUND")))){
                    Page owner=context(browser).newPage(),reader=context(browser).newPage();owner.setDefaultTimeout(90000);reader.setDefaultTimeout(90000);
                    phase="owner-native-oauth";String ownerToken=login(owner,in.getAsJsonObject("ownerApp"),"owner",in.get("ownerPassword").getAsString());
                    phase="reader-native-oauth";String readerToken=login(reader,in.getAsJsonObject("readerApp"),"reader",in.get("readerPassword").getAsString());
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
