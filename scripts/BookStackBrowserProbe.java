import com.microsoft.playwright.*;
import com.microsoft.playwright.options.AriaRole;
import com.google.gson.*;
import java.net.URI;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

/** Native synthetic book/chapter/page authoring; never substitutes for public or independent acceptance. */
public class BookStackBrowserProbe {
    static String phase = "configuration";
    static void require(boolean value) { if (!value) throw new IllegalStateException("Private wiki restriction failed"); }
    static void restrict(BrowserContext context) {
        context.route("**/*", route -> {
            URI uri = URI.create(route.request().url());
            if ("http".equals(uri.getScheme()) && "bookstack".equals(uri.getHost()) && uri.getPort() == 8080) route.resume(); else route.abort();
        });
    }
    static void login(Page page, String email, String password) {
        page.locator("input[name=email]").fill(email);
        page.locator("input[name=password]").fill(password);
        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Log In").setExact(true)).click();
    }
    public static void main(String[] args) {
        try {
            JsonObject input = JsonParser.parseString(new String(System.in.readNBytes(16385), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
            Path directory = Path.of(input.get("directory").getAsString());
            require(directory.isAbsolute() && directory.toRealPath().equals(directory)
                && Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------")));
            String address = input.get("address").getAsString(), nonce = input.get("nonce").getAsString();
            require(address.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") && java.net.InetAddress.getByName(address).isSiteLocalAddress());
            require(nonce.matches("[a-f0-9]{12}"));
            boolean create = input.get("mode").getAsString().equals("create");
            String content = "Synthetic knowledge entry " + nonce;
            try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1"))); Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions()
                    .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true)
                    .setArgs(List.of("--no-proxy-server", "--host-resolver-rules=MAP bookstack " + address + ", MAP * ~NOTFOUND")))) {
                BrowserContext context = browser.newContext(new Browser.NewContextOptions().setLocale("en-US").setTimezoneId("UTC"));
                restrict(context);
                Page page = context.newPage(); page.setDefaultTimeout(45000);
                try {
                    phase = "login";
                    page.navigate("http://bookstack:8080/login");
                    if (create) {
                        login(page, "admin@admin.com", "password");
                        page.getByText("These credentials do not match our records.", new Page.GetByTextOptions().setExact(true)).waitFor();
                    }
                    login(page, "fixture@localhost.invalid", input.get("password").getAsString());
                    page.waitForURL(url -> !URI.create(url).getPath().equals("/login"));
                    String pageUrl;
                    if (create) {
                        phase = "book-create";
                        page.navigate("http://bookstack:8080/books");
                        page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("Create New Book").setExact(true)).click();
                        page.locator("input[name=name]").fill("Fixture book " + nonce);
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Save Book").setExact(true)).click();
                        page.waitForURL(url -> !url.contains("/create"));
                        phase = "chapter-create";
                        page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("New Chapter").setExact(true)).first().click();
                        page.locator("input[name=name]").fill("Fixture chapter " + nonce);
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Save Chapter").setExact(true)).click();
                        page.waitForURL(url -> !url.contains("/create-chapter"));
                        phase = "page-create";
                        page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("New Page").setExact(true)).first().click();
                        page.locator("input[name=name]").fill("Fixture page " + nonce);
                        page.frameLocator("#html-editor_ifr").locator("body[contenteditable=true]").pressSequentially(content);
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Save Page").setExact(true)).click();
                        page.waitForURL(url -> URI.create(url).getPath().contains("/page/") && !url.contains("/draft/"));
                        pageUrl = "http://bookstack:8080" + URI.create(page.url()).getPath();
                    } else {
                        pageUrl = input.get("pageUrl").getAsString();
                    }
                    require(pageUrl.matches("http://bookstack:8080/books/[a-z0-9-]+/page/[a-z0-9-]+"));
                    phase = "page-readback";
                    page.navigate(pageUrl);
                    page.getByRole(AriaRole.HEADING, new Page.GetByRoleOptions().setName("Fixture page " + nonce).setExact(true).setLevel(1)).waitFor();
                    page.getByText(content, new Page.GetByTextOptions().setExact(true)).waitFor();
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(create ? "created-page.png" : "persisted-page.png")));
                    phase = "native-search";
                    page.locator("#header-search-box-input").fill(nonce);
                    page.locator("#header-search-box-input").press("Enter");
                    page.waitForURL(url -> URI.create(url).getPath().equals("/search"));
                    page.locator("a[href='" + pageUrl + "']").first().click();
                    page.getByText(content, new Page.GetByTextOptions().setExact(true)).waitFor();
                    phase = "anonymous-page-denial";
                    BrowserContext anonymous = browser.newContext(); restrict(anonymous);
                    Page guest = anonymous.newPage();
                    guest.navigate(pageUrl);
                    guest.waitForURL(url -> URI.create(url).getPath().equals("/login"));
                    require(!guest.locator("body").innerText().contains(content));
                    JsonObject result = new JsonObject();
                    result.addProperty("nativeWikiJourney", true); result.addProperty("pageUrl", pageUrl);
                    result.addProperty("nativeSearchVerified", true);
                    result.addProperty("anonymousPageDenied", true); result.addProperty("fullStackAcceptance", false);
                    if (create) result.addProperty("defaultAdministratorDenied", true);
                    System.out.println(result);
                } catch (Exception failure) {
                    try {
                        Files.writeString(directory.resolve("failure-message.txt"), String.valueOf(failure.getMessage()).replace(input.get("password").getAsString(), "[redacted]"));
                        Files.writeString(directory.resolve("elements.json"), new Gson().toJson(page.locator("input,button,a,iframe,[contenteditable]").evaluateAll(
                            "els=>els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,id:e.id,name:e.name,type:e.type,role:e.getAttribute('role'),editable:e.getAttribute('contenteditable'),text:e.tagName==='INPUT'?null:e.innerText?.slice(0,100)}))")));
                        page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("diagnostic.png")));
                    } catch (Exception ignored) {}
                    System.err.println("Wiki browser failed at " + phase + ": " + failure.getClass().getSimpleName());
                    throw new IllegalStateException("Native wiki journey failed", failure);
                }
            }
        } catch (Exception failure) {
            System.err.println("Wiki browser configuration failed: " + failure.getClass().getSimpleName());
            System.exit(1);
        }
    }
}
