import com.microsoft.playwright.*;
import com.google.gson.*;
import java.net.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

/** Real private Chromium views, separate from API/restart/restore checks. Never a full-stack approval. */
public class PrivateApplicationBrowserProbe {
    static String phase = "configuration";
    static void require(boolean value) { if (!value) throw new IllegalStateException("Private fixture restriction failed"); }
    public static void main(String[] args) {
        try { run(); }
        catch (Exception error) {
            System.err.println("Private application browser failed at " + phase + ": " + error.getClass().getSimpleName());
            System.exit(1);
        }
    }
    static void run() throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        String app = input.get("application").getAsString(), address = input.get("address").getAsString();
        require(Set.of("forgejo", "planka").contains(app));
        require(address.matches("[0-9.]+") && InetAddress.getByName(address).isSiteLocalAddress());
        int port = app.equals("forgejo") ? 3000 : 1337;
        String base = "http://" + app + ":" + port;
        Path directory = Path.of(input.get("directory").getAsString());
        require(directory.toRealPath().equals(directory) && Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------")));
        try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true)
                .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                .setArgs(List.of("--no-proxy-server", "--host-resolver-rules=MAP " + app + " " + address + ", MAP * ~NOTFOUND")))) {
            BrowserContext context = browser.newContext();
            context.route("**/*", route -> {
                URI uri = URI.create(route.request().url());
                if ("http".equals(uri.getScheme()) && app.equals(uri.getHost()) && uri.getPort() == port) route.resume(); else route.abort();
            });
            Page page = context.newPage();
            page.setDefaultTimeout(25000);
            phase = "login-navigation";
            page.navigate(base + (app.equals("forgejo") ? "/user/login" : "/login"));
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("login.png")));
            phase = "login-username";
            String username = input.get("username").getAsString();
            if (app.equals("forgejo")) page.locator("input[name='user_name']").fill(username);
            else page.locator("input[type='email'], input[type='text']").first().fill(username);
            phase = "login-password";
            page.locator("input[type='password']").fill(input.get("password").getAsString());
            phase = "login-submit";
            page.locator("input[type='password']").press("Enter");
            phase = "login-complete";
            page.waitForURL(url -> !url.contains("/login"));
            if (app.equals("forgejo")) {
                phase = "repository";
                require(username.matches("journey-[a-f0-9]{12}"));
                page.navigate(base + "/" + username + "/lifecycle");
                page.getByText("README.md", new Page.GetByTextOptions().setExact(true)).first().waitFor();
                page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("repository.png")));
                phase = "issue-comment";
                page.locator("a[href='/" + username + "/lifecycle/issues']").first().click();
                page.getByText("Persistent workflow " + input.get("fixtureId").getAsString(), new Page.GetByTextOptions().setExact(true)).first().click();
                page.getByText("Git push and issue creation succeeded", new Page.GetByTextOptions().setExact(true)).first().waitFor();
            } else {
                phase = "project";
                page.getByText(input.get("fixtureId").getAsString(), new Page.GetByTextOptions().setExact(true)).first().waitFor();
                phase = "card-comment";
                String card = input.get("cardId").getAsString();
                require(card.matches("[0-9]+"));
                page.navigate(base + "/cards/" + card);
                page.getByText("Created, moved and retained through restart", new Page.GetByTextOptions().setExact(true)).first().waitFor();
            }
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("workflow.png")));
            System.out.println("{\"browserLogin\":true,\"browserApplicationReadback\":true,\"fullStackAcceptance\":false}");
        }
    }
}
