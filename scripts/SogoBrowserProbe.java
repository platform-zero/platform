import com.google.gson.*;
import com.microsoft.playwright.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/** Read existing native calendar/contact fixture through a fresh human browser session. */
public class SogoBrowserProbe {
    static String phase = "configuration";
    static void require(boolean ok) { if (!ok) throw new IllegalStateException("Native SOGo verification failed"); }
    public static void main(String[] args) throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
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
