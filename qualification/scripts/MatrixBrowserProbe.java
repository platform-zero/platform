import com.microsoft.playwright.*;
import com.google.gson.*;
import com.microsoft.playwright.options.AriaRole;
import java.net.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import java.util.regex.Pattern;

/** Native Element login, media, E2EE delivery and fresh-device recovery from encrypted room-key backup. */
public class MatrixBrowserProbe {
    static String phase = "configuration";
    static Path directory;
    static final List<String> privateValues = new ArrayList<>();
    static void require(boolean value) { if (!value) throw new IllegalStateException("Private Matrix fixture restriction failed"); }
    public static void main(String[] args) {
        try { run(); }
        catch (Exception error) {
            System.err.println("Matrix browser failed at " + phase + ": " + error.getClass().getSimpleName());
            String detail = String.valueOf(error.getMessage());
            for (String value : privateValues) detail = detail.replace(value, "[redacted]");
            detail = detail.replaceAll("[A-Za-z0-9_+/=-]{24,}", "[redacted]");
            System.err.println(detail.substring(0, Math.min(detail.length(), 1800)));
            System.exit(1);
        }
    }
    static BrowserContext context(Browser browser) {
        // The wrapper validates CA and hostname; Chromium trusts only that leaf's exact SPKI.
        BrowserContext context = browser.newContext();
        context.route("**/*", route -> {
            URI uri = URI.create(route.request().url());
            if ("https".equals(uri.getScheme()) && "element".equals(uri.getHost()) && uri.getPort() == 8443) route.resume(); else route.abort();
        });
        return context;
    }
    static void diagnostics(Page page, String who) {
        try {
            Object fields = page.locator("input,button,[role=button],h1,h2").evaluateAll("els => els.map(e => ({tag:e.tagName,type:e.getAttribute('type'),id:e.id,css:e.className,aria:e.getAttribute('aria-label'),label:(e.tagName==='INPUT'?e.getAttribute('placeholder'):e.innerText)?.slice(0,100)}))");
            Files.writeString(directory.resolve(who + "-elements.json"), new Gson().toJson(fields));
        } catch (Exception ignored) {}
    }
    // Explicitly inspect the resolved Boolean: a pending Promise is not readiness evidence.
    static void awaitAsync(Page page, String expression, Object argument) {
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(90);
        do {
            if (Boolean.TRUE.equals(page.evaluate(expression, argument))) return;
            page.waitForTimeout(500);
        } while (System.nanoTime() < deadline);
        throw new IllegalStateException("Asynchronous Matrix readiness did not converge");
    }
    static Locator button(Page page, String name) { return page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName(name).setExact(true)); }
    static Page login(BrowserContext context, JsonObject user, String who, String room) throws Exception {
        return login(context, user, who, room, null);
    }
    static Page login(BrowserContext context, JsonObject user, String who, String room, String recoveryKey) throws Exception {
        Page page = context.newPage(); page.setDefaultTimeout(45000);
        try {
            phase = who + "-login";
            page.navigate("https://element:8443/#/login");
            page.locator("input[type=text]").last().fill(user.get("username").getAsString());
            page.locator("input[type=password]").fill(user.get("password").getAsString());
            page.locator("input[type=password]").press("Enter");
            if (recoveryKey != null) {
                phase = who + "-identity-recovery";
                button(page, "Use recovery key").first().click();
                page.locator(".mx_Dialog [title='Recovery key']").fill(recoveryKey);
                button(page, "Continue").click();
                button(page, "Done").click();
            }
            page.waitForURL(url -> !url.contains("/login"));
            if (recoveryKey != null) {
                phase = who + "-backup-ready";
                awaitAsync(page, "async () => { const c=window.mxMatrixClientPeg?.get()?.getCrypto(); return !!c && !!(await c.getActiveSessionBackupVersion()) && !!(await c.getSessionBackupPrivateKey()); }", null);
            }
            phase = who + "-room";
            page.navigate("https://element:8443/#/room/" + URLEncoder.encode(room, java.nio.charset.StandardCharsets.UTF_8));
            return page;
        } catch (Exception error) { diagnostics(page, who); throw error; }
    }
    static void run() throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        String address = input.get("address").getAsString(), room = input.get("roomId").getAsString();
        require(address.matches("[0-9.]+") && InetAddress.getByName(address).isSiteLocalAddress());
        require(room.startsWith("!") && room.length() < 256);
        directory = Path.of(input.get("directory").getAsString());
        require(directory.toRealPath().equals(directory) && Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------")));
        String fixture = input.get("fixtureId").getAsString(); require(fixture.matches("p0v3-synapse-[a-f0-9]{12}"));
        for (String who : List.of("alice", "bob")) privateValues.add(input.getAsJsonObject(who).get("password").getAsString());
        String nonce = fixture.substring(fixture.length() - 12);
        for (String who : List.of("alice", "bob")) require(input.getAsJsonObject(who).get("username").getAsString().equals("fixture_" + nonce + "_" + who));
        String original = "Private persisted Matrix message " + nonce;
        String message = "Private browser delivery " + UUID.randomUUID();
        String pin = input.get("certificatePin").getAsString(); require(pin.matches("[a-zA-Z0-9+/]{43}="));
        try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true)
                .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                .setArgs(List.of("--no-proxy-server", "--ignore-certificate-errors-spki-list=" + pin, "--host-resolver-rules=MAP element " + address + ", MAP * ~NOTFOUND")))) {
            phase = "asynchronous-readiness-regression";
            BrowserContext check = context(browser);
            Page sanity = check.newPage();
            sanity.evaluate("window.__privateReadinessCounter = 0");
            awaitAsync(sanity, "async () => { await new Promise(resolve => setTimeout(resolve, 20)); return ++window.__privateReadinessCounter >= 2; }", null);
            require(((Number) sanity.evaluate("window.__privateReadinessCounter")).intValue() == 2);
            check.close();
            BrowserContext alice = context(browser), bob = context(browser);
            Page sender = login(alice, input.getAsJsonObject("alice"), "alice", room);
            try {
                phase = "alice-history";
                sender.getByText(original, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                phase = "alice-send";
                Locator composer = sender.locator("[contenteditable=true][role=textbox]").last();
                composer.fill(message); composer.press("Enter");
                sender.getByText(message, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                Page receiver = login(bob, input.getAsJsonObject("bob"), "bob", room);
                try {
                    phase = "bob-delivery";
                    receiver.getByText(message, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                    phase = "authenticated-media-service-worker";
                    receiver.waitForFunction("navigator.serviceWorker.controller !== null");
                    phase = "browser-media-download";
                    phase = "fixture-recovery-key-setup";
                    button(receiver, "Create recovery key").click();
                    receiver.locator(".mx_Dialog").getByRole(AriaRole.BUTTON,
                        new Locator.GetByRoleOptions().setName("Create recovery key").setExact(true)).click();
                    Locator keyDisplay = receiver.locator(".mx_Dialog").getByText(Pattern.compile("^[1-9A-HJ-NP-Za-km-z\\s]{48,80}$")).last();
                    phase = "recovery-key-display";
                    keyDisplay.waitFor();
                    String recoveryKey = keyDisplay.innerText().trim();
                    privateValues.add(recoveryKey); privateValues.add(recoveryKey.replaceAll("\\s", ""));
                    require(recoveryKey.replaceAll("\\s", "").matches("[1-9A-HJ-NP-Za-km-z]{40,60}"));
                    Path keyFile = directory.resolve("recovery-key.txt");
                    Files.createFile(keyFile, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                    Files.writeString(keyFile, recoveryKey);
                    button(receiver, "Continue").click();
                    phase = "recovery-key-confirmation";
                    receiver.locator(".mx_Dialog input:visible, .mx_Dialog textarea:visible").last().fill(recoveryKey);
                    phase = "recovery-key-confirm-submit";
                    button(receiver, "Finish set up").click();
                    phase = "recovery-key-finish";
                    button(receiver, "Close dialog").click();
                    phase = "browser-media-download";
                    Download download = receiver.waitForDownload(() -> receiver.locator("button[aria-label='Download']").first().click());
                    Path media = directory.resolve("browser-media.bin"); download.saveAs(media);
                    require(java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(media)))
                        .equals(input.get("mediaSha256").getAsString()));
                    receiver.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("delivery.png")));
                    phase = "encrypted-room";
                    String encryptedRoom = input.get("encryptedRoomId").getAsString();
                    require(encryptedRoom.startsWith("!") && encryptedRoom.length() < 256);
                    String encryptedUrl = "https://element:8443/#/room/" + URLEncoder.encode(encryptedRoom, java.nio.charset.StandardCharsets.UTF_8);
                    sender.navigate(encryptedUrl); receiver.navigate(encryptedUrl);
                    receiver.getByText("Encrypted fixture " + nonce, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                    String encryptedMessage = "Private encrypted delivery " + input.get("browserNonce").getAsString();
                    phase = "encrypted-send";
                    Locator encryptedComposer = sender.locator("[contenteditable=true][role=textbox]").last();
                    encryptedComposer.fill(encryptedMessage); encryptedComposer.press("Enter");
                    phase = "encrypted-receive";
                    receiver.getByText(encryptedMessage, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                    receiver.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("encrypted-delivery.png")));
                    phase = "encrypted-key-backup";
                    awaitAsync(receiver, """
                        async room => {
                            const token = window.mxMatrixClientPeg?.get()?.getAccessToken(); if (!token) return false;
                            const options = {headers: {Authorization: 'Bearer ' + token}, signal: AbortSignal.timeout(5000)};
                            const version = await fetch('/_matrix/client/v3/room_keys/version', options);
                            if (!version.ok) return false;
                            const backup = await version.json();
                            const messages = await fetch('/_matrix/client/v3/rooms/' + encodeURIComponent(room) + '/messages?dir=b&limit=10', options);
                            if (!messages.ok) return false;
                            const event = (await messages.json()).chunk.find(e => e.type === 'm.room.encrypted');
                            if (!event) return false;
                            const key = await fetch('/_matrix/client/v3/room_keys/keys/' + encodeURIComponent(room) + '/' + encodeURIComponent(event.content.session_id) + '?version=' + encodeURIComponent(backup.version), options);
                            return key.ok && !!(await key.json()).session_data;
                        }
                        """, encryptedRoom);
                    // Neither original device remains available to share its cached room keys.
                    alice.close(); bob.close();
                    phase = "fresh-device-recovery";
                    BrowserContext fresh = context(browser);
                    Page restored = login(fresh, input.getAsJsonObject("bob"), "recovered-bob", encryptedRoom, recoveryKey);
                    try {
                        phase = "recovered-message-readback";
                        restored.getByText(encryptedMessage, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                        restored.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("recovered-delivery.png")));
                    } catch (Exception error) {
                        diagnostics(restored, "recovered-bob");
                        Object cryptoState = restored.evaluate("""
                            async room => {
                                const client = window.mxMatrixClientPeg?.get();
                                if (!client) return {available: Object.keys(window).filter(k => /matrix|client|mx/i.test(k))};
                                const crypto = client.getCrypto();
                                return {backupTrust: await crypto.isKeyBackupTrusted(await crypto.getKeyBackupInfo()),
                                    activeBackup: await crypto.getActiveSessionBackupVersion(),
                                    hasCachedBackupKey: !!(await crypto.getSessionBackupPrivateKey()),
                                    hasStoredBackupKey: !!(await client.isKeyBackupKeyStored()),
                                    errors: client.getRoom(room)?.getLiveTimeline().getEvents().filter(e=>e.getWireType()==='m.room.encrypted')
                                        .map(e=>({failure:e.isDecryptionFailure(), reason:e.decryptionFailureReason, body:e.getContent().body}))};
                            }
                            """, encryptedRoom);
                        Files.writeString(directory.resolve("crypto-state.json"), new Gson().toJson(cryptoState));
                        restored.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("recovery-failure.png")));
                        throw error;
                    }
                } catch (Exception error) { diagnostics(receiver, "bob"); throw error; }
            } catch (Exception error) { diagnostics(sender, "alice"); throw error; }
            System.out.println("{\"nativeElementLogin\":true,\"browserRoomHistory\":true,\"browserCrossUserMessageDelivery\":true,\"authenticatedMediaServiceWorker\":true,\"browserMediaDigestVerified\":true,\"endToEndEncryptionTest\":false,\"nativeRecoveryKeySetup\":true,\"encryptedSessionBackupConfirmed\":true,\"originalCryptoDevicesClosed\":true,\"freshDeviceDecryptionVerified\":true,\"encryptedKeyRecoveryTest\":true,\"fullStackAcceptance\":false}");
        }
    }
}
