import com.microsoft.playwright.*;
import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Real Chromium against the disposable private realm, never a public acceptance receipt. */
public class IdentityBrowserProbe {
    static String phase = "configuration";
    static String encode(String value) { return URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8); }
    static String form(Map<String, String> values) {
        return values.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue())).reduce((a,b) -> a + "&" + b).orElse("");
    }
    static String random() {
        byte[] bytes = new byte[48]; new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
    static void require(boolean condition, String reason) { if (!condition) throw new IllegalStateException(reason); }
    static String otp(String secret) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(secret.getBytes(java.nio.charset.StandardCharsets.UTF_8), "HmacSHA1"));
        byte[] digest = mac.doFinal(ByteBuffer.allocate(8).putLong(System.currentTimeMillis() / 30000).array());
        int offset = digest[digest.length - 1] & 15;
        return String.format("%06d", (ByteBuffer.wrap(digest, offset, 4).getInt() & 0x7fffffff) % 1000000);
    }
    static HttpResponse<String> post(HttpClient client, String endpoint, Map<String, String> fields) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(endpoint)).timeout(Duration.ofSeconds(20))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form(fields))).build(), HttpResponse.BodyHandlers.ofString());
    }
    public static void main(String[] args) {
        try { run(); }
        catch (Exception e) {
            System.err.println("Chromium identity probe failed at " + phase + ": " + e.getClass().getSimpleName());
            if (phase.equals("launch")) System.err.println(e.getMessage());
            System.exit(1);
        }
    }
    static void run() throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        String base = input.get("base").getAsString();
        URI baseUri = URI.create(base);
        String address = input.get("address").getAsString();
        require(address.matches("[0-9.]+") && baseUri.getHost().matches("p0v3-identity-[a-f0-9]{12}-(restored-)?kc"), "Private fixture only");
        Path directory = Path.of(input.get("directory").getAsString());
        require(directory.toRealPath().equals(directory) && Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------")), "Private artifact directory required");
        Path stateFile = directory.resolve("chromium-state.json");
        boolean restored = input.has("mode") && input.get("mode").getAsString().equals("restored");
        JsonObject saved = restored ? JsonParser.parseString(Files.readString(stateFile)).getAsJsonObject() : null;
        String password = restored ? saved.get("password").getAsString() : input.get("temporaryPassword").getAsString();
        String newPassword = restored ? password : input.get("newPassword").getAsString();
        String secret = restored ? saved.get("secret").getAsString() : null;
        String callback = "http://127.0.0.1:18765/callback";
        String realmPath = "/realms/p0v3/protocol/openid-connect/";
        String tokenEndpoint = "http://" + address + ":8080" + realmPath + "token";
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER).build();
        var denied = post(http, tokenEndpoint, Map.of("grant_type", "password", "client_id", "onboarding-probe", "username", "new-human", "password", password));
        require(denied.statusCode() == 400 && JsonParser.parseString(denied.body()).getAsJsonObject().get("error").getAsString().equals("invalid_grant"), "Password-only grant was not denied");
        var captured = new ConcurrentHashMap<String,String>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 18765), 0);
        server.createContext("/callback", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (query != null) for (String pair : query.split("&")) {
                String[] split = pair.split("=", 2);
                if (split.length == 2) captured.put(URLDecoder.decode(split[0], java.nio.charset.StandardCharsets.UTF_8), URLDecoder.decode(split[1], java.nio.charset.StandardCharsets.UTF_8));
            }
            byte[] body = "Authenticated through Keycloak".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (var stream = exchange.getResponseBody()) { stream.write(body); }
        });
        String verifier = random(), state = random();
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        server.start();
        phase = "launch";
        try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true)
                 .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                 .setArgs(List.of("--host-resolver-rules=MAP " + baseUri.getHost() + " " + address)))) {
            phase = "login";
            BrowserContext context = browser.newContext();
            context.route("**/*", route -> {
                String host = URI.create(route.request().url()).getHost();
                if (baseUri.getHost().equals(host) || "127.0.0.1".equals(host)) route.resume(); else route.abort();
            });
            Page page = context.newPage();
            page.setDefaultTimeout(20000);
            page.navigate(base + realmPath + "auth?" + form(Map.of("client_id", "onboarding-probe", "redirect_uri", callback,
                "response_type", "code", "scope", "openid", "state", state, "code_challenge", challenge, "code_challenge_method", "S256")));
            page.locator("input[name=username]").waitFor();
            Path loginScreenshot = directory.resolve(restored ? "chromium-restored-login.png" : "chromium-login.png");
            page.screenshot(new Page.ScreenshotOptions().setPath(loginScreenshot));
            Files.setPosixFilePermissions(loginScreenshot, PosixFilePermissions.fromString("rw-------"));
            page.locator("input[name=username]").fill("new-human");
            page.locator("input[name=password]").fill(password);
            page.locator("#kc-login").click();
            phase = "required-actions";
            boolean changed = false, enrolled = false;
            for (int i = 0; i < (restored ? 1 : 2); i++) {
                require(captured.isEmpty(), "Authorization completed before mandatory actions");
                page.locator("input[name=password-new],input[name=totpSecret],input[name=otp]").first()
                    .waitFor(new Locator.WaitForOptions().setState(com.microsoft.playwright.options.WaitForSelectorState.ATTACHED));
                if (restored && page.locator("input[name=otp]").count() == 1) {
                    page.locator("input[name=otp]").fill(otp(secret));
                } else if (!restored && page.locator("input[name=password-new]").count() == 1 && !changed) {
                    page.locator("input[name=password-new]").fill(newPassword);
                    page.locator("input[name=password-confirm]").fill(newPassword);
                    changed = true;
                } else if (!restored && page.locator("input[name=totpSecret]").count() == 1 && !enrolled) {
                    require(page.locator("#kc-totp-secret-qr-code").isVisible(), "Enrollment QR missing");
                    secret = page.locator("input[name=totpSecret]").inputValue();
                    page.locator("input[name=totp]").fill(otp(secret));
                    page.locator("input[name=userLabel]").fill("chromium-private-acceptance");
                    enrolled = true;
                } else throw new IllegalStateException("Unexpected required action");
                page.locator("input[type=submit],button[type=submit]").first().click();
            }
            phase = "callback";
            page.waitForURL("http://127.0.0.1:18765/callback?**");
            require(state.equals(captured.get("state")) && captured.containsKey("code") && (restored || (changed && enrolled)), "Incomplete authorization callback");
            var tokens = post(http, tokenEndpoint, Map.of("grant_type", "authorization_code", "client_id", "onboarding-probe",
                "code", captured.get("code"), "redirect_uri", callback, "code_verifier", verifier));
            require(tokens.statusCode() == 200 && JsonParser.parseString(tokens.body()).getAsJsonObject().has("id_token"), "PKCE exchange failed");
            Path screenshot = directory.resolve(restored ? "chromium-restored.png" : "chromium-onboarding.png");
            page.screenshot(new Page.ScreenshotOptions().setPath(screenshot));
            Files.setPosixFilePermissions(screenshot, PosixFilePermissions.fromString("rw-------"));
            if (!restored) {
                JsonObject data = new JsonObject(); data.addProperty("password", newPassword); data.addProperty("secret", secret);
                Files.createFile(stateFile, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                Files.writeString(stateFile, data.toString());
            }
            System.out.println(restored
                ? "{\"restoredPasswordOnlyDenied\":true,\"restoredTotpLoginSucceeded\":true,\"restoredPkceCodeExchangeSucceeded\":true,\"chromiumRestoreJourney\":true}"
                : "{\"unenrolledTokenDenied\":true,\"passwordResetCompleted\":true,\"totpEnrollmentCompleted\":true,\"pkceCodeExchangeSucceeded\":true,\"chromiumOnboardingJourney\":true}");
            context.close();
        } finally { server.stop(0); }
    }
}
