import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Real browser login and vault UI. No injected human access token or fabricated identity service. */
class KeykeeperIdentityBrowserProbe {
    static final String ORIGIN="https://keeper:8443";
    static Path directory,statePath; static JsonObject state,cfg; static String phase="configuration";
    static void require(boolean b){if(!b)throw new IllegalStateException("Private Keykeeper browser assertion failed");}
    static void save()throws Exception{
        Path next=statePath.resolveSibling("state.next");
        try(var c=java.nio.channels.FileChannel.open(next,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE),PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer bytes=ByteBuffer.wrap(state.toString().getBytes(StandardCharsets.UTF_8));while(bytes.hasRemaining())c.write(bytes);c.force(true);
        }
        Files.move(next,statePath,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        try(var c=java.nio.channels.FileChannel.open(directory,StandardOpenOption.READ)){c.force(true);}
    }
    static String otp(JsonObject user)throws Exception{
        long step=System.currentTimeMillis()/30000;
        if(user.has("lastTotpStep")&&step<=user.get("lastTotpStep").getAsLong())Thread.sleep((user.get("lastTotpStep").getAsLong()+1)*30000-System.currentTimeMillis()+1000);
        step=System.currentTimeMillis()/30000;user.addProperty("lastTotpStep",step);save();
        Mac mac=Mac.getInstance("HmacSHA1");mac.init(new SecretKeySpec(user.get("totpSecret").getAsString().getBytes(StandardCharsets.UTF_8),"HmacSHA1"));
        byte[] data=mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());return String.format("%06d",(ByteBuffer.wrap(data,data[data.length-1]&15,4).getInt()&0x7fffffff)%1000000);
    }
    static BrowserContext context(Browser browser){
        BrowserContext c=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false).setLocale("en-US").setViewportSize(1200,1000));
        c.route("**/*",r->{URI u=URI.create(r.request().url());if("https".equals(u.getScheme())&&Set.of("identity","keeper").contains(u.getHost())&&u.getPort()==8443)r.resume();else r.abort();});return c;
    }
    static void submit(Page p){p.locator("input[type=submit],button[type=submit]").last().click();}
    static void login(Page p,String who,boolean passwordOnly)throws Exception{
        phase=who+"-login";JsonObject user=state.getAsJsonObject("users").getAsJsonObject(who);
        p.navigate(ORIGIN+"/");p.locator("#login").click();p.locator("#username").fill(who);
        URI auth=URI.create(p.url());require(auth.getHost().equals("identity")&&auth.getRawQuery().contains("code_challenge_method=S256")&&auth.getRawQuery().contains("client_id=keykeeper-human"));
        p.locator("#password").fill(user.get(user.get("changed").getAsBoolean()?"password":"initialPassword").getAsString());p.locator("#kc-login").click();
        if(passwordOnly){p.locator("input[name=otp]").waitFor();return;}
        for(int step=0;step<8;step++){
            p.waitForFunction("()=>location.hostname!=='identity'||!!document.querySelector('input[name=password-new],input[name=totpSecret],input[name=otp]')");
            if(!URI.create(p.url()).getHost().equals("identity"))break;
            if(p.locator("input[name=password-new]").count()>0){
                phase=who+"-password-change";p.locator("input[name=password-new]").fill(user.get("password").getAsString());p.locator("input[name=password-confirm]").fill(user.get("password").getAsString());user.addProperty("changed",true);save();submit(p);
            }else if(p.locator("input[name=totpSecret]").count()>0){
                phase=who+"-totp-enrollment";user.addProperty("totpSecret",p.locator("input[name=totpSecret]").inputValue());save();p.locator("input[name=totp]").fill(otp(user));
                if(p.locator("input[name=userLabel]").count()>0)p.locator("input[name=userLabel]").fill("Private Keykeeper fixture");submit(p);
            }else{phase=who+"-totp-login";p.locator("input[name=otp]").fill(otp(user));submit(p);}
        }
        require(URI.create(p.url()).getHost().equals("keeper"));
        p.waitForFunction("()=>document.getElementById('status')?.textContent==='Done'");
        require(user.get("changed").getAsBoolean()&&!user.get("totpSecret").getAsString().isEmpty());
        require(p.context().cookies(ORIGIN).stream().anyMatch(c->c.name.equals("__Host-kk_session")&&c.secure&&c.httpOnly&&c.path.equals("/")));
    }
    static JsonObject request(Page p,String path,String method,JsonObject body){
        JsonObject q=new JsonObject();q.addProperty("path",path);q.addProperty("method",method);if(body!=null)q.add("body",body);
        Object result=p.evaluate("async q=>{const r=await fetch(q.path,{method:q.method,headers:q.body?{'Content-Type':'application/json'}:{},body:q.body?JSON.stringify(q.body):undefined});const t=await r.text();return {status:r.status,data:t?JSON.parse(t):null};}",new Gson().fromJson(q,Map.class));
        return JsonParser.parseString(new Gson().toJson(result)).getAsJsonObject();
    }
    static Response click(Page p,String button,String path,String method)throws Exception{
        require(!state.has("pendingWrite"));state.addProperty("pendingWrite",button);save();
        Response response=p.waitForResponse(r->r.url().equals(ORIGIN+path)&&r.request().method().equals(method),()->p.locator(button).click());
        require(response.status()==200);return response;
    }
    static void completed()throws Exception{state.remove("pendingWrite");save();}
    static void reveal(Page p)throws Exception{
        p.locator("#items").selectOption(state.get("item").getAsString());
        Response response=p.waitForResponse(r->r.url().equals(ORIGIN+"/api/items/"+state.get("item").getAsString())&&r.request().method().equals("GET"),()->p.locator("#read").click());
        require(response.status()==200);
        p.waitForCondition(()->p.locator("#value").textContent().equals(state.get("value").getAsString()));
    }
    public static void main(String[] args)throws Exception{
        cfg=JsonParser.parseString(new String(System.in.readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();directory=Path.of(cfg.get("directory").getAsString());statePath=directory.resolve("state.json");state=JsonParser.parseString(Files.readString(statePath)).getAsJsonObject();require(!state.has("pendingWrite"));
        String mode=cfg.get("mode").getAsString();
        try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true).setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--no-proxy-server","--host-resolver-rules=MAP keeper "+cfg.get("keeperAddress").getAsString()+", MAP identity "+cfg.get("identityAddress").getAsString(),"--ignore-certificate-errors-spki-list="+cfg.get("pins").getAsString())))){
            try(BrowserContext c=context(browser)){
                Page p=c.newPage();p.setDefaultTimeout(90000);
                try{
                    login(p,"owner",false);
                    if(mode.equals("grant")){
                        if(!state.has("item")){
                            phase="native-create";p.locator("#newValue").fill(state.get("value").getAsString());
                            Response created=click(p,"#create","/api/items","POST");
                            String id=JsonParser.parseString(created.text()).getAsJsonObject().get("id").getAsString();UUID.fromString(id);state.addProperty("item",id);completed();
                        }
                        reveal(p);phase="native-edit";
                        state.addProperty("value",state.get("editedValue").getAsString());save();p.locator("#newValue").fill(state.get("value").getAsString());
                        click(p,"#edit","/api/items/"+state.get("item").getAsString(),"PUT");completed();reveal(p);
                        JsonObject denied=new JsonObject();denied.addProperty("value","must-not-write");require(request(p,"/api/items","POST",denied).get("status").getAsInt()==403);
                    }else reveal(p);
                    if(mode.equals("grant")||mode.equals("revoke")){
                        phase="native-"+mode;p.locator("#issuer").fill("https://identity:8443/realms/p0v3");p.locator("#subject").fill(state.get("agentSubject").getAsString());p.locator("#kind").selectOption("AGENT");
                        p.locator("#rightRead").setChecked(true);p.locator("#rightEdit").setChecked(false);p.locator("#rightShare").setChecked(false);
                        click(p,mode.equals("grant")?"#share":"#revoke","/api/items/"+state.get("item").getAsString()+"/"+(mode.equals("grant")?"share":"revoke"),"POST");completed();
                    }
                    p.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(mode+"-owner.png")));
                    if(mode.equals("grant")){
                        try(BrowserContext outside=context(browser)){
                            Page other=outside.newPage();other.setDefaultTimeout(90000);login(other,"outsider",false);
                            require(request(other,"/api/items/"+state.get("item").getAsString(),"GET",null).get("status").getAsInt()==403);
                            require(request(other,"/api/items","GET",null).getAsJsonArray("data").isEmpty());
                        }
                        try(BrowserContext challenge=context(browser)){
                            Page partial=challenge.newPage();partial.setDefaultTimeout(90000);login(partial,"owner",true);
                            require(challenge.cookies(ORIGIN).stream().noneMatch(cookie->cookie.name.equals("__Host-kk_session")));
                        }
                    }
                    phase="logout";Response logout=p.waitForResponse(r->r.url().equals(ORIGIN+"/auth/logout"),()->p.locator("#logout").click());require(logout.status()==200);
                    require(request(p,"/api/items","GET",null).get("status").getAsInt()==403);
                    System.out.println("{\"passed\":true,\"nativeBrowserLogin\":true,\"fullStackAcceptance\":false}");
                }catch(Exception e){p.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(mode+"-failure.png")));Files.writeString(directory.resolve(mode+"-phase.txt"),phase);throw e;}
            }
        }
    }
}
