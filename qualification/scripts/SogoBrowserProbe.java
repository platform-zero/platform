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

/** Read existing native calendar/contact fixture through a fresh human browser session. */
public class SogoBrowserProbe {
    static String phase = "configuration";
    static void require(boolean ok) { if (!ok) throw new IllegalStateException("Native SOGo verification failed"); }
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
            BrowserContext context=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(true).setLocale("en-US"));
            context.route("**/*",route->{URI uri=URI.create(route.request().url());
                if(uri.getScheme().equals("https") && uri.getHost().equals(host) && uri.getPort()==-1)route.resume();else route.abort();});
            Page page=context.newPage();page.setDefaultTimeout(90000);
            page.navigate(origin+"/SOGo/");
            page.locator("input[type=text]").fill("alice");page.locator("input[type=password]").fill(q.get("password").getAsString());
            page.locator("button[type=submit]").first().click();
            page.waitForURL(Pattern.compile("https://groupware\\.datamancy\\.net/SOGo/so/alice/.*"));
            page.navigate(origin+"/SOGo/so/alice/Calendar/view#!/calendar/week/"+day);
            page.getByText("Original event "+nonce,new Page.GetByTextOptions().setExact(false)).first().waitFor();
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-calendar.png")));
            page.navigate(origin+"/SOGo/so/alice/Contacts/view");
            page.getByText("Original contact "+nonce,new Page.GetByTextOptions().setExact(false)).first().waitFor();
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-contact.png")));
            page.navigate(origin+"/SOGo/so/alice/Mail/view#!/Mail/0/Drafts");
            String subject="Original SOGo draft "+nonce;
            String draftId;
            if(phase.equals("INSTALL")){
                require(q.get("intentSha256").getAsString().matches("[a-f0-9]{64}"));
                // Exactly ONE compose interaction after the durable Python intent.
                // A preliminary button click could POST before waitForResponse and replay an unknown write.
                String prefix=origin+"/SOGo/so/alice/Mail/0/";
                Response compose=page.waitForResponse(r->r.url().startsWith(prefix+"compose") && r.request().method().equals("POST"),
                    ()->page.locator("button[ng-click='mailbox.newMessage($event)']").click());
                require(compose.status()==201 && compose.text().length()<8192);
                JsonObject body=JsonParser.parseString(compose.text()).getAsJsonObject();
                require(body.get("accountId").getAsString().equals("0") && body.get("mailboxPath").getAsString().equals("Drafts"));
                draftId=body.get("draftId").getAsString();require(draftId.matches("[A-Za-z0-9_-]{1,128}"));
                Locator subjectInput=page.locator("input[placeholder*='Subject'],input[aria-label*='Subject']");
                require(subjectInput.count()==1);subjectInput.fill(subject);subjectInput.press("End");
                Locator editor=page.locator("[contenteditable=true]");require(editor.count()==1);
                editor.click();page.keyboard().type("Original private keyboard draft "+nonce);
                require(editor.innerText().contains("Original private keyboard draft "+nonce));
                Locator upload=page.locator("input[type=file]");require(upload.count()==1);
                upload.setInputFiles(attachment);
                page.getByText(attachment.getFileName().toString(),new Page.GetByTextOptions().setExact(false)).first().waitFor();
                page.getByRole(AriaRole.BUTTON,new Page.GetByRoleOptions().setName(Pattern.compile("^(Save|Save draft|Close)$"))).first().click();
                page.navigate(origin+"/SOGo/so/alice/Mail/view#!/Mail/0/Drafts");
            }else draftId=q.get("originalDraftId").getAsString();
            require(draftId.matches("[A-Za-z0-9_-]{1,128}"));
            page.getByText(subject,new Page.GetByTextOptions().setExact(false)).first().waitFor();
            page.getByText(subject,new Page.GetByTextOptions().setExact(false)).first().click();
            require(page.locator("body").innerText().contains("Original private keyboard draft "+nonce));
            page.getByText(attachment.getFileName().toString(),new Page.GetByTextOptions().setExact(false)).first().waitFor();
            String href=page.url();
            require(href.contains("Drafts") && href.contains(draftId));
            Download file=page.waitForDownload(()->page.getByText(attachment.getFileName().toString(),
                new Page.GetByTextOptions().setExact(false)).first().click());
            Path downloaded=directory.resolve("sogo-original-attachment.bin");file.saveAs(downloaded);
            byte[] received=Files.readAllBytes(downloaded);
            require(received.length==attachmentBytes.length &&
                java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(received)).equals(attachmentHash));
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-draft.png")));
            require(context.cookies().stream().anyMatch(c->c.name.equals("0xHIGHFLYxSOGo") && c.secure && c.httpOnly && c.domain.equals(host)));
            BrowserContext foreign=browser.newContext(new Browser.NewContextOptions().setLocale("en-US"));
            foreign.route("**/*",route->{URI uri=URI.create(route.request().url());
                if(uri.getScheme().equals("https") && uri.getHost().equals(host) && uri.getPort()==-1)route.resume();else route.abort();});
            Page outsider=foreign.newPage();outsider.setDefaultTimeout(60000);
            outsider.navigate(origin+"/SOGo/");
            outsider.locator("input[type=text]").fill("outsider");
            outsider.locator("input[type=password]").fill(q.get("outsiderPassword").getAsString());
            outsider.locator("button[type=submit]").first().click();
            outsider.waitForURL(Pattern.compile("https://groupware\\.datamancy\\.net/SOGo/so/outsider/.*"));
            Object denied=outsider.evaluate("async url=>{const r=await fetch(url,{credentials:'same-origin'});return {status:r.status,body:await r.text()}}",
                origin+"/SOGo/dav/alice/Calendar/personal/"+nonce+".ics");
            JsonObject foreignRead=new Gson().toJsonTree(denied).getAsJsonObject();
            require(Set.of(403,404).contains(foreignRead.get("status").getAsInt()) &&
                !foreignRead.get("body").getAsString().contains(nonce));
            outsider.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("sogo-original-outsider-denial.png")));
            foreign.close();
            JsonObject result=new JsonObject();result.addProperty("nonce",nonce);result.addProperty("phase",phase);
            result.addProperty("calendarVisible",true);result.addProperty("contactVisible",true);
            result.addProperty("keyboardCompose",true);result.addProperty("draftReadback",true);
            result.addProperty("foreignDavDenied",true);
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
