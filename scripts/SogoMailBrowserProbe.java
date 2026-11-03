import com.google.gson.*;
import com.microsoft.playwright.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/** Fresh browser readback of an existing synthetic message; never submits SMTP. */
public class SogoMailBrowserProbe {
    static void require(boolean value) { if (!value) throw new IllegalStateException("Native mail browser verification failed"); }
    static void durable(Path path, String value) throws Exception {
        try (var channel = java.nio.channels.FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            var bytes = java.nio.ByteBuffer.wrap(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            while (bytes.hasRemaining()) channel.write(bytes);
            channel.force(true);
        }
        try (var directory = java.nio.channels.FileChannel.open(path.getParent(), StandardOpenOption.READ)) { directory.force(true); }
    }
    public static void main(String[] args) throws Exception {
        JsonObject in = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        String address = in.get("address").getAsString(), nonce = in.get("nonce").getAsString(), user = in.get("user").getAsString();
        require(address.matches("[0-9.]+") && nonce.matches("[a-f0-9]{12}") && Set.of("alice", "bob", "outsider").contains(user));
        Path out = Path.of(in.get("directory").getAsString());
        try (Playwright pw = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
             Browser browser = pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                 .setHeadless(true).setArgs(List.of("--no-sandbox", "--disable-dev-shm-usage", "--no-proxy-server", "--ignore-certificate-errors-spki-list=" + in.get("pin").getAsString(), "--host-resolver-rules=MAP groupware " + address)))) {
            BrowserContext context = browser.newContext(new Browser.NewContextOptions().setTimezoneId("UTC").setLocale("en-US"));
            Page page = context.newPage(); page.setDefaultTimeout(60000);
            try {
                page.navigate("https://groupware:8443/SOGo/"); page.locator("input[type=text]").fill(user); page.locator("input[type=password]").fill(in.get("password").getAsString()); page.locator("button[type=submit]").click();
                page.waitForURL(Pattern.compile("https://groupware:8443/SOGo/so/" + user + "/.*"));
                page.navigate("https://groupware:8443/SOGo/so/" + user + "/Mail/view#!/Mail/0/INBOX");
                if (in.has("messageUid")) {
                    String uid = in.get("messageUid").getAsString(); require(uid.matches("[1-9][0-9]{0,9}"));
                    String target = "https://groupware:8443/SOGo/so/bob/Mail/0/folderINBOX/" + uid + "/view";
                    Object fetched = page.evaluate("async url => {const token=document.cookie.split('; ').find(x=>x.startsWith('XSRF-TOKEN=')); if(!token)throw new Error('Missing XSRF token'); const r=await fetch(url,{credentials:'same-origin',redirect:'error',headers:{'X-XSRF-TOKEN':decodeURIComponent(token.slice(11)),'X-Requested-With':'XMLHttpRequest'}});return {status:r.status,body:await r.text()};}", target);
                    JsonObject access = new Gson().toJsonTree(fetched).getAsJsonObject();
                    Files.writeString(out.resolve("mail-access.json"), access.toString());
                    if (!user.equals("bob")) {
                        require(Set.of(403,404).contains(access.get("status").getAsInt()) && !access.get("body").getAsString().contains(nonce));
                        System.out.println("{\"nativeSogoMailboxCrossUserDenied\":true,\"createdMessagesThisRun\":false,\"fullStackAcceptance\":false}"); return;
                    }
                    require(access.get("status").getAsInt() == 200 && access.get("body").getAsString().contains(nonce));
                }
                if (in.has("send") && in.get("send").getAsBoolean()) {
                    require(user.equals("alice"));
                    Path state = Path.of(in.get("statePrefix").getAsString());
                    String binding = in.get("manifestSha256").getAsString(); require(binding.matches("[a-f0-9]{64}"));
                    String prefix = "https://groupware:8443/SOGo/so/alice/Mail/0/";
                    page.locator("button[aria-label='Write a new message']:not([ng-click])").click();
                    page.locator("button[ng-click='mailbox.newMessage($event)']").waitFor();
                    if (in.has("resumeCompose") && in.get("resumeCompose").getAsBoolean()) {
                        require(Files.readString(Path.of(state + ".compose.intent")).equals(binding + "\n" + nonce + "\n" + prefix + "compose"));
                        durable(Path.of(state + ".compose.resume.intent"), in.get("reconciliationSha256").getAsString());
                    } else durable(Path.of(state + ".compose.intent"), binding + "\n" + nonce + "\n" + prefix + "compose");
                    Response composed = page.waitForResponse(r -> r.url().startsWith(prefix + "compose"), () -> page.locator("button[ng-click='mailbox.newMessage($event)']").click());
                    String composedJson = new Gson().toJson(Map.of("status", composed.status(), "body", composed.text())); durable(Path.of(state + ".compose.outcome"), composedJson);
                    JsonObject draftResponse = JsonParser.parseString(composedJson).getAsJsonObject();
                    String draftBody = draftResponse.get("body").getAsString(); require(draftBody.length() < 8192);
                    require(draftResponse.get("status").getAsInt() == 201);
                    JsonObject draft = JsonParser.parseString(draftBody).getAsJsonObject();
                    require(draft.get("accountId").getAsString().equals("0") && draft.get("mailboxPath").getAsString().equals("Drafts"));
                    String draftId = draft.get("draftId").getAsString(); require(draftId.matches("[A-Za-z0-9_-]+"));
                    String target = prefix + "folderDrafts/" + draftId + "/send";
                    String body = new Gson().toJson(Map.of("from", "Synthetic Alice <alice@p0v3.example.org>", "to", List.of("bob@p0v3.example.org"), "cc", List.of(), "bcc", List.of(), "subject", "Private SOGo mail " + nonce, "text", "Synthetic SOGo SMTP body " + nonce, "isHTML", false, "sign", false, "encrypt", false));
                    durable(Path.of(state + ".send.intent"), new Gson().toJson(Map.of("manifestSha256", binding, "nonce", nonce, "target", target, "body", body)));
                    Object result = page.evaluate("async v => {const token = document.cookie.split('; ').find(x=>x.startsWith('XSRF-TOKEN=')); if(!token) throw new Error('Missing XSRF token'); const r=await fetch(v.target,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-XSRF-TOKEN':decodeURIComponent(token.slice(11))},body:v.body});return {status:r.status,body:await r.text()};}", Map.of("target", target, "body", body));
                    String outcome = new Gson().toJson(result); durable(Path.of(state + ".send.outcome"), outcome);
                    JsonObject response = JsonParser.parseString(outcome).getAsJsonObject();
                    require(response.get("status").getAsInt() == 200 && JsonParser.parseString(response.get("body").getAsString()).getAsJsonObject().get("status").getAsString().equals("success"));
                    System.out.println("{\"nativeSogoSmtpAccepted\":true,\"createdMessagesThisRun\":true,\"browserComposeUi\":false,\"fullStackAcceptance\":false}");
                    return;
                }
                boolean outgoing = in.has("outgoing") && in.get("outgoing").getAsBoolean();
                String subject = (outgoing ? "Private SOGo mail " : "Private mail ") + nonce;
                page.getByText(subject, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                page.locator("button[aria-label='" + subject + "']").click();
                page.getByText((outgoing ? "Synthetic SOGo SMTP body " : "Synthetic native SMTP body ") + nonce, new Page.GetByTextOptions().setExact(false)).first().waitFor();
                if (!outgoing) page.getByText("synthetic.bin", new Page.GetByTextOptions().setExact(false)).first().waitFor();
                require(context.cookies().stream().anyMatch(c -> c.name.equals("0xHIGHFLYxSOGo") && c.secure && c.httpOnly && c.domain.equals("groupware")));
                Files.writeString(out.resolve("mail-body.txt"), page.locator("body").innerText());
                page.screenshot(new Page.ScreenshotOptions().setPath(out.resolve("mail.png")).setFullPage(true));
                System.out.println("{\"nativeSogoImapBrowserReadback\":true,\"createdMessagesThisRun\":false,\"smtpViaSogo\":false,\"fullStackAcceptance\":false}");
            } catch (Throwable error) {
                Files.writeString(out.resolve("failure-body.txt"), page.locator("body").innerText()); Files.writeString(out.resolve("failure-url.txt"), page.url());
                Files.writeString(out.resolve("elements.json"), new Gson().toJson(page.evaluate("() => [...document.querySelectorAll('a,button,input')].map(x=>({tag:x.tagName,id:x.id,name:x.name,type:x.type,text:x.innerText,title:x.title,aria:x.getAttribute('aria-label'),click:x.getAttribute('ng-click')}))")));
                page.screenshot(new Page.ScreenshotOptions().setPath(out.resolve("failure.png")).setFullPage(true)); throw error;
            } finally { context.close(); }
        }
    }
}
