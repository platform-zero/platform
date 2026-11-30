import com.google.gson.*;
import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.*;
import javax.net.ssl.*;
import java.io.ByteArrayInputStream;
import java.net.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.concurrent.atomic.AtomicBoolean;

/** Read existing native calendar/contact fixture through a fresh human browser session. */
public class SogoBrowserProbe {
    static String phase = "configuration";
    static void require(boolean ok) { if (!ok) throw new IllegalStateException("Native SOGo verification failed"); }
    // Companion resource check, not a substitute for the rendered owner workflow or denial.
    static JsonObject mailboxRead(Page page,String url) {
        Object value=page.evaluate("""
            async url=>{
                const token=document.cookie.split('; ').find(x=>x.startsWith('XSRF-TOKEN='));
                if(!token) throw new Error('Missing SOGo request token');
                const r=await fetch(url,{credentials:'same-origin',redirect:'error',headers:{
                    'X-XSRF-TOKEN':decodeURIComponent(token.slice(11)),'X-Requested-With':'XMLHttpRequest'}});
                return {status:r.status,body:await r.text()};
            }
            """,url);
        return new Gson().toJsonTree(value).getAsJsonObject();
    }
    // A presentation toggle must not create a draft. Admit exactly one compose request,
    // only while the journaled INSTALL action is armed. Neither actor may submit mail.
    static void wire(BrowserContext context,String origin,AtomicBoolean compose,AtomicBoolean refused) {
        context.route("**/*",route->{
            URI uri=URI.create(route.request().url());
            if(!uri.toString().startsWith(origin+"/")) { route.abort();return; }
            String path=uri.getPath().replaceAll("/+$", "");
            if(path.endsWith("/send") || (path.endsWith("/compose") &&
                !(route.request().url().equals(origin+"/SOGo/so/alice/Mail/0/compose") &&
                  route.request().method().equals("POST") && compose.compareAndSet(true,false)))) {
                refused.set(true);route.abort();return;
            }
            route.resume();
        });
    }
    static void canonical(JsonObject q) throws Exception {
        String host="groupware.datamancy.net", origin="https://"+host;
        String nonce=q.get("nonce").getAsString(), day=q.get("day").getAsString();
        String phase=q.get("phase").getAsString();
        require(nonce.matches("[0-9a-f]{12}") && day.matches("[0-9]{8}") && Set.of("INSTALL","RESTORE").contains(phase));
        Path directory=Path.of(q.get("directory").getAsString());
        String address=q.get("address").getAsString();require(address.matches("[0-9.]{7,15}"));
        X509Certificate ca=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(
            new ByteArrayInputStream(q.get("caPem").getAsString().getBytes(StandardCharsets.US_ASCII)));
        KeyStore trust=KeyStore.getInstance(KeyStore.getDefaultType());trust.load(null,null);
        trust.setCertificateEntry("scoped-groupware",ca);
        TrustManagerFactory factory=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());factory.init(trust);
        SSLContext tls=SSLContext.getInstance("TLS");tls.init(null,factory.getTrustManagers(),null);
        try(var tcp=new Socket(address,443);var ssl=(SSLSocket)tls.getSocketFactory().createSocket(tcp,host,443,true)){
            SSLParameters params=ssl.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");ssl.setSSLParameters(params);ssl.startHandshake();
            X509Certificate leaf=(X509Certificate)ssl.getSession().getPeerCertificates()[0];
            require(java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())).equals(q.get("leafSha256").getAsString()));
            require(Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(leaf.getPublicKey().getEncoded())).equals(q.get("spki").getAsString()));
        }
        Path attachment=Path.of(q.get("originalAttachmentFile").getAsString());
        byte[] attachmentBytes=Files.readAllBytes(attachment);
        String attachmentHash=java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(attachmentBytes));
        require(attachmentBytes.length>0 && attachmentBytes.length<=1048576 &&
            attachmentHash.equals(q.get("originalAttachmentSha256").getAsString()));
        try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
            Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions()
                .setExecutablePath(Path.of(q.get("browser").getAsString())).setHeadless(true)
                .setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--no-proxy-server",
                    "--ignore-certificate-errors-spki-list="+q.get("spki").getAsString(),
                    "--host-resolver-rules=MAP groupware.datamancy.net "+address+", MAP * ~NOTFOUND")))){
            BrowserContext context=browser.newContext(new Browser.NewContextOptions().setServiceWorkers(ServiceWorkerPolicy.BLOCK).setAcceptDownloads(true).setLocale("en-US"));
            AtomicBoolean composePermit=new AtomicBoolean(), refused=new AtomicBoolean();
            wire(context,origin,composePermit,refused);
            Page page=context.newPage();page.setDefaultTimeout(90000);
            page.navigate(origin+"/");
            require(page.url().equals(origin+"/SOGo/"));
            page.locator("input[type=text]").fill("alice");page.locator("input[type=password]").fill(q.get("password").getAsString());
            page.locator("button[type=submit]").first().click();
            page.waitForURL(Pattern.compile("https://groupware\\.datamancy\\.net/SOGo/so/alice/.*"));
            page.navigate(origin+"/SOGo/so/alice/Calendar/view#!/calendar/week/"+day);
            page.getByText("Original event "+nonce,new Page.GetByTextOptions().setExact(false)).first().waitFor();
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-calendar.png")));
            // Validate the exact private resource as owner before accepting any foreign 404.
            String eventUrl=origin+"/SOGo/dav/alice/Calendar/personal/"+nonce+".ics";
            Object ownerEvent=page.evaluate("async url=>{const r=await fetch(url,{credentials:'same-origin',redirect:'error'});return {status:r.status,body:await r.text()}}", eventUrl);
            JsonObject eventRead=new Gson().toJsonTree(ownerEvent).getAsJsonObject();
            require(eventRead.get("status").getAsInt()==200 && eventRead.get("body").getAsString().contains("SUMMARY:Original event "+nonce));
            page.navigate(origin+"/SOGo/so/alice/Contacts/view");
            page.getByText("Original contact "+nonce,new Page.GetByTextOptions().setExact(false)).first().waitFor();
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-contact.png")));
            page.navigate(origin+"/SOGo/so/alice/Mail/view#!/Mail/0/Drafts");
            String subject="Original SOGo draft "+nonce;
            if(phase.equals("INSTALL")){
                require(q.get("intentSha256").getAsString().matches("[a-f0-9]{64}"));
                // Exactly ONE compose interaction after the durable Python intent.
                // Keep the network permit closed until the actual compose control is ready.
                String prefix=origin+"/SOGo/so/alice/Mail/0/";
                Locator newMessage=page.locator("button[ng-click='mailbox.newMessage($event)']");
                if(!newMessage.isVisible()) {
                    // Only expand the speed dial; never click the compose action to expose itself.
                    page.locator("button[aria-label='Write a new message']:not([ng-click])").click();
                }
                newMessage.waitFor();require(!refused.get());
                composePermit.set(true);
                Response compose=page.waitForResponse(r->r.url().equals(prefix+"compose") && r.request().method().equals("POST"),
                    newMessage::click);
                require(!composePermit.get() && !refused.get() && compose.status()==201 && compose.text().length()<8192);
                JsonObject body=JsonParser.parseString(compose.text()).getAsJsonObject();
                require(body.get("accountId").getAsString().equals("0") && body.get("mailboxPath").getAsString().equals("Drafts"));
                // The compose/spool id is not evidence of the saved mailbox message id.
                require(body.get("draftId").getAsString().matches("[A-Za-z0-9_-]{1,128}"));
                Locator subjectInput=page.locator("input[placeholder*='Subject'],input[aria-label*='Subject']");
                require(subjectInput.count()==1);subjectInput.fill(subject);subjectInput.press("End");
                Locator editor=page.locator("[contenteditable=true]");require(editor.count()==1);
                editor.click();page.keyboard().type("Original private keyboard draft "+nonce);
                require(editor.innerText().contains("Original private keyboard draft "+nonce));
                Locator upload=page.locator("input[type=file]");require(upload.count()==1);
                upload.setInputFiles(attachment);
                page.getByText(attachment.getFileName().toString(),new Page.GetByTextOptions().setExact(false)).first().waitFor();
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(Pattern.compile("^(Save|Save draft)$"))).click();
                page.navigate(origin+"/SOGo/so/alice/Mail/view#!/Mail/0/Drafts");
            }
            page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(subject).setExact(true)).click();
            page.getByText("Original private keyboard draft "+nonce,new Page.GetByTextOptions().setExact(true)).waitFor();
            page.getByText(attachment.getFileName().toString(),new Page.GetByTextOptions().setExact(false)).first().waitFor();
            String href=page.url();
            String folder=origin+"/SOGo/so/alice/Mail/view#!/Mail/0/Drafts/";
            require(href.startsWith(folder));
            String draftId=href.substring(folder.length());
            require(draftId.matches("[1-9][0-9]{0,9}") &&
                (phase.equals("INSTALL") || draftId.equals(q.get("originalDraftId").getAsString())));
            String messageUrl=origin+"/SOGo/so/alice/Mail/0/folderDrafts/"+draftId+"/view";
            JsonObject ownerMail=mailboxRead(page,messageUrl);
            require(ownerMail.get("status").getAsInt()==200 && ownerMail.get("body").getAsString().contains(subject));
            Download file=page.waitForDownload(()->page.getByText(attachment.getFileName().toString(),
                new Page.GetByTextOptions().setExact(false)).first().click());
            Path downloaded=directory.resolve("sogo-original-attachment.bin");file.saveAs(downloaded);
            byte[] received=Files.readAllBytes(downloaded);
            require(received.length==attachmentBytes.length &&
                java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(received)).equals(attachmentHash));
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-draft.png")));
            require(context.cookies().stream().anyMatch(c->c.name.equals("0xHIGHFLYxSOGo") && c.secure && c.httpOnly && c.domain.equals(host)));
            BrowserContext foreign=browser.newContext(new Browser.NewContextOptions().setServiceWorkers(ServiceWorkerPolicy.BLOCK).setLocale("en-US"));
            wire(foreign,origin,new AtomicBoolean(),refused);
            Page outsider=foreign.newPage();outsider.setDefaultTimeout(60000);
            outsider.navigate(origin+"/SOGo/");
            outsider.locator("input[type=text]").fill("outsider");
            outsider.locator("input[type=password]").fill(q.get("outsiderPassword").getAsString());
            outsider.locator("button[type=submit]").first().click();
            outsider.waitForURL(Pattern.compile("https://groupware\\.datamancy\\.net/SOGo/so/outsider/.*"));
            require(foreign.cookies().stream().anyMatch(c->c.name.equals("0xHIGHFLYxSOGo") && c.secure && c.httpOnly && c.domain.equals(host)));
            JsonObject foreignMail=mailboxRead(outsider,messageUrl);
            require(Set.of(403,404).contains(foreignMail.get("status").getAsInt()) && !foreignMail.get("body").getAsString().contains(nonce));
            Response denied=outsider.navigate(eventUrl);
            require(denied!=null && denied.url().equals(eventUrl) && denied.request().redirectedFrom()==null &&
                outsider.url().equals(eventUrl) && Set.of(403,404).contains(denied.status()) && !denied.text().contains(nonce));
            String refusal=outsider.locator("body").innerText();
            require(Pattern.compile("(?i)\\b(forbidden|not found|access denied|403|404)\\b").matcher(refusal).find() &&
                !refusal.contains(nonce) && outsider.locator("input[type=password]").count()==0);
            outsider.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-outsider-denial.png")));
            foreign.close();require(!refused.get());
            JsonObject result=new JsonObject();result.addProperty("nonce",nonce);result.addProperty("phase",phase);
            result.addProperty("calendarVisible",true);result.addProperty("contactVisible",true);
            result.addProperty("keyboardCompose",phase.equals("INSTALL"));result.addProperty("draftReadback",true);
            result.addProperty("draftReadbackUrl",href);
            result.addProperty("foreignDavDenied",true);result.addProperty("foreignMailboxDenied",true);
            result.addProperty("draftId",draftId);
            result.addProperty("draftIdSha256",java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(draftId.getBytes(StandardCharsets.UTF_8))));
            result.addProperty("originalAttachmentSha256",attachmentHash);
            System.out.println(result);
            context.close();
        }
    }
    public static void main(String[] args) throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        if(input.has("mode") && input.get("mode").getAsString().equals("canonical")){canonical(input);return;}
        String address = input.get("address").getAsString(), nonce = input.get("nonce").getAsString(), day = input.get("day").getAsString();
        require(address.matches("[0-9.]+") && nonce.matches("[a-f0-9]{12}") && day.matches("[0-9]{8}"));
        Path out = Path.of(input.get("directory").getAsString());
        try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                 .setHeadless(true).setArgs(List.of("--no-sandbox", "--disable-dev-shm-usage", "--no-proxy-server", "--ignore-certificate-errors-spki-list=" + input.get("pin").getAsString(), "--host-resolver-rules=MAP groupware " + address)))) {
            BrowserContext context = browser.newContext(new Browser.NewContextOptions().setTimezoneId("UTC").setLocale("en-US"));
            Page page = context.newPage(); page.setDefaultTimeout(90000);
            try {
                phase = "login"; page.navigate("https://groupware:8443/SOGo/");
                Files.writeString(out.resolve("login-elements.json"), new Gson().toJson(page.evaluate("() => [...document.querySelectorAll('input,button')].map(x=>({tag:x.tagName,id:x.id,name:x.name,type:x.type,text:x.tagName==='BUTTON'?x.innerText:''}))")));
                page.locator("input[type=text]").fill("alice");
                page.locator("input[type=password]").fill(input.get("password").getAsString());
                page.locator("button[type=submit]").click();
                page.waitForURL(Pattern.compile("https://groupware:8443/SOGo/so/alice/.*"));
                phase = "calendar"; page.navigate("https://groupware:8443/SOGo/so/alice/Calendar/view#!/calendar/week/" + day);
                page.locator(":text('Private event " + nonce + "'):visible").first().waitFor();
                page.screenshot(new Page.ScreenshotOptions().setPath(out.resolve("calendar.png")).setFullPage(true));
                Files.writeString(out.resolve("calendar-body.txt"), page.locator("body").innerText());
                phase = "contacts"; page.navigate("https://groupware:8443/SOGo/so/alice/Contacts/view");
                page.getByText(Pattern.compile(nonce)).first().waitFor();
                require(page.locator("body").innerText().contains("Private"));
                page.screenshot(new Page.ScreenshotOptions().setPath(out.resolve("contact.png")).setFullPage(true));
                Files.writeString(out.resolve("contact-body.txt"), page.locator("body").innerText());
                var cookies = context.cookies();
                Files.writeString(out.resolve("cookie-flags.json"), new Gson().toJson(cookies.stream().map(c -> Map.of("name", c.name, "secure", c.secure, "httpOnly", c.httpOnly, "domain", c.domain, "path", c.path)).toList()));
                require(cookies.stream().anyMatch(c -> c.name.equals("0xHIGHFLYxSOGo") && c.secure && c.httpOnly && c.domain.equals("groupware") && c.path.equals("/SOGo/")));
                System.out.println("{\"nativeCalendarAndContactUi\":true,\"secureHttpOnlySession\":true,\"createdObjectsThisRun\":false,\"fullStackAcceptance\":false}");
            } catch (Throwable error) {
                Files.writeString(out.resolve("failure-phase.txt"), phase);
                Files.writeString(out.resolve("failure-url.txt"), page.url());
                Files.writeString(out.resolve("failure-body.txt"), page.locator("body").innerText());
                page.screenshot(new Page.ScreenshotOptions().setPath(out.resolve("failure.png")).setFullPage(true));
                throw error;
            } finally { context.close(); }
        }
    }
}
