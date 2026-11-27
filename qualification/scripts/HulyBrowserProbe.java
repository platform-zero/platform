import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Private synthetic Huly browser diagnostics; not an acceptance pass. */
public class HulyBrowserProbe {
    static void require(boolean value) { if (!value) throw new IllegalStateException("Private Huly assertion failed"); }
    public static void main(String[] args) {
        Path directory = null;
        try {
            JsonObject input = JsonParser.parseString(new String(System.in.readNBytes(65537), StandardCharsets.UTF_8)).getAsJsonObject();
            directory = Path.of(input.get("directory").getAsString());
            String address = input.get("address").getAsString(), mode = input.get("mode").getAsString();
            require(address.matches("[0-9.]+") && InetAddress.getByName(address).isSiteLocalAddress());
            require(Set.of("inspect", "login", "workspace-form").contains(mode));
            try (Playwright pw = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
                 Browser browser = pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true)
                    .setArgs(List.of("--no-proxy-server", "--host-resolver-rules=MAP huly " + address + ", MAP * ~NOTFOUND", "--ignore-certificate-errors-spki-list=" + input.get("pin").getAsString())))) {
                BrowserContext context = browser.newContext();
                context.route("**/*", route -> { URI uri = URI.create(route.request().url());
                    if (uri.getPath().startsWith("/_accounts") && "POST".equals(route.request().method()) && route.request().postData() != null) {
                        JsonObject body = JsonParser.parseString(route.request().postData()).getAsJsonObject();
                        if (body.has("method") && body.get("method").getAsString().equals("createWorkspace")) { route.abort(); return; }
                    }
                    if ("https".equals(uri.getScheme()) && "huly".equals(uri.getHost()) && uri.getPort() == 8443) route.resume(); else route.abort(); });
                Page page = context.newPage(); page.setDefaultTimeout(90000);
                List<String> errors = new ArrayList<>(); page.onPageError(errors::add);
                try {
                    page.navigate("https://huly:8443/"); page.locator("input").first().waitFor();
                    if (!mode.equals("inspect")) {
                        page.locator("input[type=text]").fill(input.get("email").getAsString());
                        page.locator("input[type=password]").fill(input.get("password").getAsString());
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Log In").setExact(true)).click();
                        page.waitForTimeout(5000);
                    }
                    if (mode.equals("workspace-form")) {
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Create workspace").setExact(true)).click();
                        page.waitForTimeout(1500);
                    }
                    Files.writeString(directory.resolve("elements.json"), new Gson().toJson(page.evaluate("()=>Array.from(document.querySelectorAll('input,button,a')).slice(0,150).map(e=>({tag:e.tagName,type:e.type,placeholder:e.getAttribute('placeholder'),text:e.innerText?.slice(0,200),label:e.getAttribute('aria-label')}))")));
                    Files.writeString(directory.resolve("body.txt"), page.locator("body").innerText());
                    Files.writeString(directory.resolve("url.txt"), page.url());
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("browser.png")));
                    Files.writeString(directory.resolve("errors.json"), new Gson().toJson(errors));
                    System.out.println("{\"diagnosticCaptured\":true,\"fullStackAcceptance\":false}");
                } catch (Exception error) {
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("failure.png")));
                    throw error;
                }
            }
        } catch (Exception error) {
            System.err.println("Private Huly browser diagnostic failed; protected artifacts retained."); System.exit(1);
        }
    }
}
