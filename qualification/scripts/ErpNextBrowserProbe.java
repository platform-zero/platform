import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Synthetic native ERP setup/customer UI and calculated draft quotation, not production accounting acceptance. */
public class ErpNextBrowserProbe {
    static Path dir,statePath;static JsonObject state;static String phase="configuration";
    static void require(boolean value){if(!value)throw new IllegalStateException("Private ERP assertion failed");}
    static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    static void save()throws Exception{
        Path next=dir.resolve("state.next");try(var f=java.nio.channels.FileChannel.open(next,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE),PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer b=ByteBuffer.wrap(state.toString().getBytes(StandardCharsets.UTF_8));while(b.hasRemaining())f.write(b);f.force(true);
        }
        Files.move(next,statePath,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        try(var f=java.nio.channels.FileChannel.open(dir,StandardOpenOption.READ)){f.force(true);}
    }
    static JsonObject api(Page page,String path,String method,JsonObject data,boolean csrf){
        Map<String,Object> args=new HashMap<>();args.put("path",path);args.put("method",method);args.put("csrf",csrf);if(data!=null)args.put("data",new Gson().fromJson(data,Map.class));
        Object result=page.evaluate("async a=>{const headers={'Content-Type':'application/json'};if(a.csrf)headers['X-Frappe-CSRF-Token']=frappe.csrf_token;const r=await fetch(a.path,{method:a.method,headers,body:a.data?JSON.stringify(a.data):undefined});return {status:r.status,data:await r.json()};}",args);
        return JsonParser.parseString(new Gson().toJson(result)).getAsJsonObject();
    }
    static JsonObject create(Page p,String type,JsonObject data){JsonObject r=api(p,"/api/resource/"+enc(type),"POST",data,true);require(r.get("status").getAsInt()==200);return r.getAsJsonObject("data").getAsJsonObject("data");}
    static BrowserContext context(Browser browser){
        BrowserContext c=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false));
        c.route("**/*",r->{URI u=URI.create(r.request().url());if("https".equals(u.getScheme())&&"erp".equals(u.getHost())&&u.getPort()==8443)r.resume();else r.abort();});return c;
    }
    public static void main(String[] args){
        try{
            JsonObject input=JsonParser.parseString(new String(System.in.readNBytes(65537),StandardCharsets.UTF_8)).getAsJsonObject();dir=Path.of(input.get("directory").getAsString());statePath=dir.resolve("state.json");state=JsonParser.parseString(Files.readString(statePath)).getAsJsonObject();
            String ip=input.get("address").getAsString();require(ip.matches("[0-9.]+")&&InetAddress.getByName(ip).isSiteLocalAddress());String nonce=state.get("nonce").getAsString();require(nonce.matches("[a-f0-9]{12}"));
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
                Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true)
                    .setArgs(List.of("--no-proxy-server","--host-resolver-rules=MAP erp "+ip+", MAP * ~NOTFOUND","--ignore-certificate-errors-spki-list="+input.get("pin").getAsString())))){
                BrowserContext context=context(browser);
                boolean setupThisRun=!state.get("setupDone").getAsBoolean(),customerThisRun=!state.has("customer"),quotationThisRun=!state.has("quotation");
                Page page=context.newPage();page.setDefaultTimeout(120000);List<String> realtimeErrors=new ArrayList<>();page.onConsoleMessage(m->{if(m.text().startsWith("Error connecting to socket.io:"))realtimeErrors.add(m.text().replaceAll("[A-Za-z0-9_+/=-]{40,}","[redacted]"));});
                try{
                    phase="native-login";page.navigate("https://erp:8443/login");
                    page.locator("#login_email").fill(state.get("setupDone").getAsBoolean()?"erp-owner@localhost.invalid":"Administrator");
                    page.locator("#login_password").fill(state.get(state.get("setupDone").getAsBoolean()?"ownerPassword":"adminPassword").getAsString());page.locator(".btn-login").click();
                    page.waitForURL(u->URI.create(u).getPath().startsWith("/app"));page.waitForFunction("()=>!!window.frappe?.csrf_token");
                    if(!state.get("setupDone").getAsBoolean()){
                        phase="native-setup-api";JsonObject setup=new JsonObject();setup.addProperty("language","English");setup.addProperty("country","Australia");setup.addProperty("timezone","Australia/Sydney");setup.addProperty("currency","AUD");
                        setup.addProperty("full_name","Private ERP Owner");setup.addProperty("email","erp-owner@localhost.invalid");setup.addProperty("password",state.get("ownerPassword").getAsString());
                        setup.addProperty("company_name","Private ERP Company");setup.addProperty("company_abbr","P0F");setup.addProperty("chart_of_accounts","Standard");setup.addProperty("domain","Services");setup.addProperty("fy_start_date","2026-01-01");setup.addProperty("fy_end_date","2026-12-31");setup.addProperty("enable_telemetry",0);setup.addProperty("setup_demo",0);
                        JsonObject body=new JsonObject();body.add("args",setup);JsonObject result=api(page,"/api/method/frappe.desk.page.setup_wizard.setup_wizard.setup_complete","POST",body,true);
                        require(result.get("status").getAsInt()==200&&result.getAsJsonObject("data").getAsJsonObject("message").get("status").getAsString().equals("ok"));
                        state.addProperty("setupDone",true);save();page.navigate("https://erp:8443/app/customer");page.waitForFunction("()=>!!window.frappe?.csrf_token");
                    }
                    phase="owner-identity";JsonObject identity=api(page,"/api/method/frappe.auth.get_logged_user","GET",null,false);require(identity.get("status").getAsInt()==200&&identity.getAsJsonObject("data").get("message").getAsString().equals("erp-owner@localhost.invalid"));
                    if(!state.has("customer")){
                        phase="native-customer-form";page.navigate("https://erp:8443/app/customer");page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Add Customer").setExact(true)).click();
                        page.locator(".modal:visible input[data-fieldname=customer_name]").fill("Private customer "+nonce);
                        page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName("Edit Full Form").setExact(true)).click();
                        page.waitForFunction("()=>window.cur_frm?.doc?.doctype==='Customer'");
                        page.waitForFunction("()=>Array.from(document.querySelectorAll('.modal')).every(e=>!e.getClientRects().length)");
                        page.locator(".page-head .primary-action:visible").click();
                        page.waitForFunction("()=>!!window.cur_frm?.doc?.name&&!cur_frm.doc.__islocal&&cur_frm.doc.doctype==='Customer'");
                        state.addProperty("customer",(String)page.evaluate("cur_frm.doc.name"));save();
                    }
                    phase="service-item";
                    if(!state.has("item")){
                        JsonObject item=new JsonObject();item.addProperty("item_code","P0V3-"+nonce);item.addProperty("item_name","Synthetic service "+nonce);item.addProperty("item_group","Services");item.addProperty("stock_uom","Nos");item.addProperty("is_stock_item",0);
                        state.addProperty("item",create(page,"Item",item).get("name").getAsString());save();
                    }
                    phase="native-quotation";
                    if(!state.has("quotation")){
                        JsonObject quote=new JsonObject();quote.addProperty("quotation_to","Customer");quote.addProperty("party_name",state.get("customer").getAsString());quote.addProperty("company","Private ERP Company");quote.addProperty("currency","AUD");quote.addProperty("selling_price_list","Standard Selling");quote.addProperty("conversion_rate",1);quote.addProperty("plc_conversion_rate",1);
                        JsonObject line=new JsonObject();line.addProperty("item_code",state.get("item").getAsString());line.addProperty("qty",2);line.addProperty("rate",12.34);JsonArray lines=new JsonArray();lines.add(line);quote.add("items",lines);
                        JsonObject created=create(page,"Quotation",quote);require(created.get("grand_total").getAsDouble()==24.68&&created.get("docstatus").getAsInt()==0);state.addProperty("quotation",created.get("name").getAsString());save();
                    }
                    phase="native-quotation-readback";String quote=state.get("quotation").getAsString();JsonObject response=api(page,"/api/resource/Quotation/"+enc(quote),"GET",null,false);require(response.get("status").getAsInt()==200);JsonObject doc=response.getAsJsonObject("data").getAsJsonObject("data");require(doc.get("grand_total").getAsDouble()==24.68&&doc.get("docstatus").getAsInt()==0&&doc.get("party_name").getAsString().equals(state.get("customer").getAsString()));
                    page.navigate("https://erp:8443/app/quotation/"+enc(quote));page.waitForFunction("name=>window.cur_frm?.doc?.name===name&&cur_frm.doc.grand_total===24.68",quote);
                    page.locator(".frappe-control[data-fieldname=grand_total] .control-value:visible").waitFor();require(page.locator(".frappe-control[data-fieldname=grand_total] .control-value:visible").innerText().contains("24.68"));
                    phase="native-realtime-connection";page.waitForFunction("()=>!!window.frappe?.realtime?.socket?.connected");
                    page.evaluate("name=>{window.__erpUpdate=false;frappe.realtime.on('doc_update',d=>{if(d.doctype==='Quotation'&&d.name===name)window.__erpUpdate=true;});}",quote);
                    page.waitForTimeout(1000); // Allow the native form's permission-checked subscription to settle; delivery is separately required below.
                    JsonObject update=new JsonObject();update.addProperty("terms","<p>Private realtime fixture "+UUID.randomUUID()+"</p>");
                    require(api(page,"/api/resource/Quotation/"+enc(quote),"PUT",update,true).get("status").getAsInt()==200);
                    phase="native-realtime-delivery";page.waitForFunction("()=>window.__erpUpdate===true");
                    page.route("https://erp:8443/socket.io/**",r->{if(r.request().url().contains("p0v3_origin_probe=1")){Map<String,String> headers=new HashMap<>(r.request().headers());headers.put("origin","https://foreign.invalid");r.resume(new Route.ResumeOptions().setHeaders(headers));}else r.resume();});
                    phase="foreign-realtime-origin-denial";
                    Object deniedOrigin=page.evaluate("async()=>{const q='EIO=4&transport=polling&p0v3_origin_probe=1';const h=await fetch('/socket.io/?'+q);if(h.status!==200)return false;const t=await h.text();if(t[0]!=='0')return false;const sid=JSON.parse(t.slice(1)).sid;const u='/socket.io/?'+q+'&sid='+encodeURIComponent(sid);const opts=b=>({method:'POST',headers:{'Content-Type':'text/plain;charset=UTF-8'},body:b});if((await fetch(u,opts('40/erp.private.invalid,'))).status!==200)return false;const r=await fetch(u);const b=await r.text();await fetch(u,opts('1'));return r.status===200&&b.includes('44/erp.private.invalid,')&&b.includes('Invalid origin');}");require(Boolean.TRUE.equals(deniedOrigin));
                    page.screenshot(new Page.ScreenshotOptions().setPath(dir.resolve(input.get("label").getAsString()+"-quotation.png")));
                    phase="csrf-denial";JsonObject invalid=new JsonObject();invalid.addProperty("customer_name","Must not create "+nonce);require(api(page,"/api/resource/Customer","POST",invalid,false).get("status").getAsInt()==400);
                    BrowserContext anonymous=context(browser);Page guest=anonymous.newPage();guest.setDefaultTimeout(120000);guest.navigate("https://erp:8443/login");require(api(guest,"/api/resource/Quotation/"+enc(quote),"GET",null,false).get("status").getAsInt()==403);
                    phase="website-user-denial";
                    if(!state.has("outsiderPassword")){state.addProperty("outsiderPassword",UUID.randomUUID().toString()+UUID.randomUUID());save();}
                    String outsider="erp-guest-"+nonce+"@localhost.invalid";
                    if(!state.has("outsiderCreated")){
                        JsonObject user=new JsonObject();user.addProperty("email",outsider);user.addProperty("first_name","Private website fixture");user.addProperty("user_type","Website User");user.addProperty("enabled",1);user.addProperty("send_welcome_email",0);user.addProperty("new_password",state.get("outsiderPassword").getAsString());user.add("roles",new JsonArray());
                        create(page,"User",user);state.addProperty("outsiderCreated",true);save();
                    }
                    guest.locator("#login_email").fill(outsider);guest.locator("#login_password").fill(state.get("outsiderPassword").getAsString());guest.locator(".btn-login").click();
                    guest.waitForURL(u->!URI.create(u).getPath().equals("/login"));
                    JsonObject who=api(guest,"/api/method/frappe.auth.get_logged_user","GET",null,false);require(who.get("status").getAsInt()==200&&who.getAsJsonObject("data").get("message").getAsString().equals(outsider));
                    require(api(guest,"/api/resource/Quotation/"+enc(quote),"GET",null,false).get("status").getAsInt()==403);anonymous.close();
                    JsonObject actions=new JsonObject();actions.addProperty("setupPerformedThisRun",setupThisRun);actions.addProperty("customerCreatedThisRun",customerThisRun);actions.addProperty("quotationCreatedThisRun",quotationThisRun);Files.writeString(dir.resolve(input.get("label").getAsString()+"-actions.json"),actions.toString());
                    System.out.println("{\"passed\":true,\"nativeLogin\":true,\"nativeCustomerForm\":true,\"nativeDraftQuotation\":true,\"computedTotalVerified\":true,\"browserReadback\":true,\"nativeRealtimeConnected\":true,\"nativeRealtimeDelivery\":true,\"foreignRealtimeOriginDenied\":true,\"csrfDenied\":true,\"anonymousReadDenied\":true,\"websiteUserReadDenied\":true,\"fullStackAcceptance\":false}");
                }catch(Exception e){Files.writeString(dir.resolve("realtime-errors.json"),new Gson().toJson(realtimeErrors));Files.writeString(dir.resolve("realtime-state.json"),new Gson().toJson(page.evaluate("()=>({exists:!!window.frappe?.realtime?.socket,connected:frappe?.realtime?.socket?.connected,lazy:frappe?.realtime?.lazy_connect,disabled:frappe?.boot?.disable_async,namespace:frappe?.realtime?.socket?.nsp})")));Files.writeString(dir.resolve("diagnostic.json"),new Gson().toJson(page.locator("input,select,button,h1,h2,[role=alert]").evaluateAll("els=>els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,id:e.id,name:e.name,field:e.dataset.fieldname,type:e.type,text:e.tagName==='INPUT'?null:e.innerText?.slice(0,160)}))")));throw e;}
            }
        }catch(Exception e){System.err.println("Private ERP failed at "+phase+": "+e.getClass().getSimpleName());String detail=String.valueOf(e.getMessage());if(state!=null)for(String key:List.of("adminPassword","ownerPassword","outsiderPassword"))if(state.has(key))detail=detail.replace(state.get(key).getAsString(),"[redacted]");detail=detail.replaceAll("[A-Za-z0-9_+/=-]{40,}","[redacted]");System.err.println(detail.substring(0,Math.min(1800,detail.length())));System.exit(1);}
    }
}
