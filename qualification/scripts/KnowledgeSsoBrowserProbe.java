import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Actual native OIDC authorization-code/PKCE, required actions and private wiki authoring. */
public class KnowledgeSsoBrowserProbe {
    static String phase = "configuration";
    static final String ORIGIN = "https://knowledge:8443";
    static void require(boolean value) { if (!value) throw new IllegalStateException("Private SSO restriction failed"); }
    static String otp(String secret) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(secret.getBytes(java.nio.charset.StandardCharsets.UTF_8), "HmacSHA1"));
        byte[] digest = mac.doFinal(ByteBuffer.allocate(8).putLong(System.currentTimeMillis() / 30000).array());
        return String.format("%06d", (ByteBuffer.wrap(digest, digest[digest.length - 1] & 15, 4).getInt() & 0x7fffffff) % 1000000);
    }
    static void save(Path path, JsonObject state) throws Exception {
        require(Files.getPosixFilePermissions(path).equals(PosixFilePermissions.fromString("rw-------")) && !Files.isSymbolicLink(path));
        Path temporary = path.resolveSibling("state.next");
        try (var channel = java.nio.channels.FileChannel.open(temporary, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
            ByteBuffer bytes = ByteBuffer.wrap(state.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            while (bytes.hasRemaining()) channel.write(bytes); channel.force(true);
        }
        Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        try (var channel = java.nio.channels.FileChannel.open(path.getParent(), StandardOpenOption.READ)) { channel.force(true); }
    }
    static BrowserContext context(Browser browser) {
        BrowserContext context = browser.newContext(new Browser.NewContextOptions().setLocale("en-US").setTimezoneId("UTC"));
        context.route("**/*", route -> {
            URI uri = URI.create(route.request().url());
            if ("https".equals(uri.getScheme()) && "knowledge".equals(uri.getHost()) && uri.getPort() == 8443) route.resume(); else route.abort();
        });
        return context;
    }
    static void credentials(Page page, String user, String password) {
        page.locator("#oidc-login").click();
        page.locator("#username").fill(user); page.locator("#password").fill(password); page.locator("#kc-login").click();
    }
    static void submit(Page page) { page.locator("input[type=submit],button[type=submit]").last().click(); }
    static boolean login(Page page, JsonObject state, Path statePath) throws Exception {
        boolean passwordChangedHere = false, totpEnrolledHere = false;
        page.navigate(ORIGIN + "/login");
        credentials(page, "owner", state.get(state.get("changed").getAsBoolean() ? "password" : "initialPassword").getAsString());
        for (int step = 0; step < 8; step++) {
            page.waitForFunction("() => !location.pathname.startsWith('/identity/') || !!document.querySelector('input[name=password-new],input[name=totpSecret],input[name=otp]')");
            if (!URI.create(page.url()).getPath().startsWith("/identity/")) break;
            if (page.locator("input[name=password-new]").count() > 0) {
                phase = "required-password-change";
                page.locator("input[name=password-new]").fill(state.get("password").getAsString());
                page.locator("input[name=password-confirm]").fill(state.get("password").getAsString());
                state.addProperty("changed", true); save(statePath, state); submit(page); passwordChangedHere = true;
            } else if (page.locator("input[name=totpSecret]").count() > 0) {
                phase = "required-totp-enrollment";
                String secret = page.locator("input[name=totpSecret]").inputValue();
                state.addProperty("totpSecret", secret); save(statePath, state);
                page.locator("input[name=totp]").fill(otp(secret));
                if (page.locator("input[name=userLabel]").count() > 0) page.locator("input[name=userLabel]").fill("Private fixture authenticator");
                submit(page); totpEnrolledHere = true;
            } else {
                phase = "required-totp-login";
                require(!state.get("totpSecret").getAsString().isEmpty());
                page.locator("input[name=otp]").fill(otp(state.get("totpSecret").getAsString())); submit(page);
            }
        }
        page.waitForURL(url -> !URI.create(url).getPath().startsWith("/identity/"));
        require(!URI.create(page.url()).getPath().equals("/login"));
        require(state.get("changed").getAsBoolean() && !state.get("totpSecret").getAsString().isEmpty());
        state.addProperty("enrolled", true); save(statePath, state);
        return passwordChangedHere && totpEnrolledHere;
    }
    public static void main(String[] args) {
        try {
            JsonObject input = JsonParser.parseString(new String(System.in.readNBytes(32769), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
            Path directory = Path.of(input.get("directory").getAsString()), statePath = directory.resolve("state.json");
            require(directory.isAbsolute() && directory.toRealPath().equals(directory) && Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------")));
            JsonObject state = JsonParser.parseString(Files.readString(statePath)).getAsJsonObject();
            String address = input.get("address").getAsString(), spki = input.get("spki").getAsString();
            require(address.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") && InetAddress.getByName(address).isSiteLocalAddress());
            require(spki.matches("[A-Za-z0-9+/]{43}="));
            String nonce = input.get("nonce").getAsString(); require(nonce.matches("[a-f0-9]{12}"));
            boolean create = input.get("mode").getAsString().equals("create");
            try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
                 Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true)
                    .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                    .setArgs(List.of("--no-proxy-server", "--host-resolver-rules=MAP knowledge " + address + ", MAP * ~NOTFOUND", "--ignore-certificate-errors-spki-list=" + spki)))) {
                BrowserContext owner = context(browser); Page page = owner.newPage(); page.setDefaultTimeout(60000);
                boolean[] pkce = {false};
                page.onRequest(request -> {
                    URI uri = URI.create(request.url());
                    if (uri.getPath().endsWith("/protocol/openid-connect/auth")) {
                        Map<String,String> values = new HashMap<>();
                        for (String item : uri.getRawQuery().split("&")) {
                            String[] pair = item.split("=", 2);
                            if (pair.length == 2) values.put(pair[0], URLDecoder.decode(pair[1], java.nio.charset.StandardCharsets.UTF_8));
                        }
                        pkce[0] = "S256".equals(values.get("code_challenge_method")) && "bookstack".equals(values.get("client_id"))
                            && (ORIGIN + "/oidc/callback").equals(values.get("redirect_uri")) && values.getOrDefault("code_challenge", "").matches("[A-Za-z0-9_-]{43}");
                    }
                });
                try {
                    phase = "native-owner-oidc"; boolean onboardingPerformed = login(page, state, statePath); require(pkce[0]);
                    String content = "Private federated knowledge " + nonce;
                    String pageUrl;
                    if (create) {
                        phase = "sso-authoring";
                        page.navigate(ORIGIN + "/books");
                        page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("Create New Book").setExact(true)).click();
                        page.locator("input[name=name]").fill("SSO book " + nonce);
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Save Book").setExact(true)).click();
                        page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("New Page").setExact(true)).first().click();
                        page.locator("input[name=name]").fill("SSO page " + nonce);
                        page.frameLocator("#html-editor_ifr").locator("body[contenteditable=true]").pressSequentially(content);
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Save Page").setExact(true)).click();
                        page.waitForURL(url -> URI.create(url).getPath().contains("/page/") && !url.contains("/draft/"));
                        pageUrl = ORIGIN + URI.create(page.url()).getPath();
                    } else pageUrl = input.get("pageUrl").getAsString();
                    require(pageUrl.matches("https://knowledge:8443/books/[a-z0-9-]+/page/[a-z0-9-]+"));
                    page.navigate(pageUrl); page.getByText(content, new Page.GetByTextOptions().setExact(true)).waitFor();
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(create ? "sso-created.png" : "sso-persisted.png")));
                    phase = "password-only-denial";
                    BrowserContext partial = context(browser); Page challenged = partial.newPage(); challenged.setDefaultTimeout(60000);
                    challenged.navigate(ORIGIN + "/login"); credentials(challenged, "owner", state.get("password").getAsString());
                    challenged.locator("input[name=otp]").waitFor();
                    require(!challenged.locator("body").innerText().contains(content)); partial.close();
                    phase = "unprovisioned-subject-denial";
                    BrowserContext outsider = context(browser); Page denied = outsider.newPage(); denied.setDefaultTimeout(60000);
                    denied.navigate(ORIGIN + "/login"); credentials(denied, "outsider", input.get("outsiderPassword").getAsString());
                    denied.waitForURL(url -> URI.create(url).getPath().equals("/login"));
                    Files.writeString(directory.resolve("denied-elements.json"), new Gson().toJson(denied.locator(".notification,[role=alert],button").evaluateAll("els=>els.map(e=>({tag:e.tagName,id:e.id,css:e.className,text:e.innerText?.slice(0,250)}))")));
                    denied.locator(".notification.neg").waitFor();
                    require(denied.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("Settings").setExact(true)).count() == 0);
                    phase = "local-password-bypass-denial";
                    BrowserContext local = context(browser); Page localLogin = local.newPage();
                    localLogin.navigate(ORIGIN + "/login?prevent_auto_init=true");
                    Object localResult = localLogin.evaluate("async password => { const token=document.querySelector('meta[name=token]').content; const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-TOKEN':token},body:new URLSearchParams({email:'fixture@localhost.invalid',password})}); return {status:r.status,path:new URL(r.url).pathname}; }", input.get("localPassword").getAsString());
                    JsonObject localStatus = JsonParser.parseString(new Gson().toJson(localResult)).getAsJsonObject();
                    Files.writeString(directory.resolve("local-login-status.json"), localStatus.toString());
                    require(localStatus.get("status").getAsInt() == 200 && localStatus.get("path").getAsString().equals("/login"));
                    localLogin.navigate(ORIGIN + "/books");
                    localLogin.waitForURL(url -> URI.create(url).getPath().equals("/login"));
                    localLogin.locator("#oidc-login").waitFor();
                    JsonObject result = new JsonObject(); result.addProperty("nativeOidcJourney", true);
                    if (create) result.addProperty("requiredActionsPerformedThisRun", onboardingPerformed);
                    result.addProperty("localPasswordBypassDenied", true); result.addProperty("pageUrl", pageUrl);
                    result.addProperty("pkceS256Observed", true); result.addProperty("passwordChangeAndTotp", true);
                    result.addProperty("passwordOnlyDenied", true); result.addProperty("unprovisionedSubjectDenied", true);
                    result.addProperty("fullStackAcceptance", false); System.out.println(result);
                } catch (Exception failure) {
                    // Never screenshot enrollment secrets, or include credentials/codes/callback URLs in diagnostics.
                    Files.writeString(directory.resolve("diagnostic.json"), new Gson().toJson(page.locator("input,button,a,.notification.error").evaluateAll(
                        "els=>els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,name:e.name,id:e.id,type:e.type,text:e.tagName==='INPUT'?null:e.innerText?.slice(0,180)}))")));
                    throw failure;
                }
            }
        } catch (Exception failure) {
            System.err.println("Private SSO failed at " + phase + ": " + failure.getClass().getSimpleName()); System.exit(1);
        }
    }
}
