import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import com.google.gson.*;
import java.net.*;
import java.nio.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

/** One native synthetic workspace creation with durable no-replay intent; not full acceptance. */
public class HulyWorkspaceProbe {
    static void require(boolean value) { if (!value) throw new IllegalStateException("Private Huly workspace assertion failed"); }
    static void exclusive(Path path, String text) throws Exception {
        try (FileChannel channel = FileChannel.open(path, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
            ByteBuffer bytes = ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)); while (bytes.hasRemaining()) channel.write(bytes); channel.force(true);
        }
        try (FileChannel channel = FileChannel.open(path.getParent(), StandardOpenOption.READ)) { channel.force(true); }
    }
    public static void main(String[] args) {
        Path directory = null; String phase = "configuration";
        try {
            JsonObject input = JsonParser.parseString(new String(System.in.readNBytes(65537), StandardCharsets.UTF_8)).getAsJsonObject();
            directory = Path.of(input.get("directory").getAsString()); Path intent = Path.of(input.get("intent").getAsString());
            JsonObject state = JsonParser.parseString(Files.readString(intent)).getAsJsonObject();
            String address = input.get("address").getAsString(), mode = input.get("mode").getAsString();
            boolean resume = mode.equals("resume-workspace-form"), create = mode.equals("create-workspace") || resume; require(create || mode.equals("verify-workspace") || mode.equals("inspect-projects") || mode.equals("inspect-issue-form") || mode.equals("create-issue") || mode.equals("verify-issue"));
            require(address.matches("[0-9.]+") && InetAddress.getByName(address).isSiteLocalAddress());
            require(!Files.isSymbolicLink(intent) && state.get("manifestSha256").equals(input.get("manifestSha256")));
            if (create) {
                require(!state.has("workspace"));
                if (resume) {
                    JsonObject reconciliation = JsonParser.parseString(Files.readString(Path.of(intent + ".reconciliation"))).getAsJsonObject();
                    String hash = HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(intent)));
                    require(reconciliation.get("intentSha256").getAsString().equals(hash) && reconciliation.get("observedWorkspaceCount").getAsInt() == 0 && reconciliation.get("previousPhase").getAsString().equals("workspace-form"));
                }
                exclusive(Path.of(intent + (resume ? ".resume-started" : ".started")), "Native creation attempt claimed; do not remove or replay.\n");
            }
            else require(state.has("workspace") && state.has("workspaceUrl"));
            try (Playwright pw = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
                 Browser browser = pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true)
                    .setArgs(List.of("--no-proxy-server", "--host-resolver-rules=MAP huly " + address + ", MAP * ~NOTFOUND", "--ignore-certificate-errors-spki-list=" + input.get("pin").getAsString())))) {
                BrowserContext context = browser.newContext(); AtomicInteger attempts = new AtomicInteger();
                context.route("**/*", route -> {
                    URI uri = URI.create(route.request().url());
                    if (!"https".equals(uri.getScheme()) || !"huly".equals(uri.getHost()) || uri.getPort() != 8443) { route.abort(); return; }
                    if (uri.getPath().startsWith("/_accounts") && "POST".equals(route.request().method()) && route.request().postData() != null) {
                        JsonObject body = JsonParser.parseString(route.request().postData()).getAsJsonObject();
                        if (body.has("method") && body.get("method").getAsString().equals("createWorkspace")) {
                            JsonObject params = body.getAsJsonObject("params");
                            if (!create || attempts.incrementAndGet() != 1 || !params.get("workspaceName").equals(state.get("workspaceName")) || !params.has("configuration") || params.getAsJsonObject("configuration").get("withDemoContent").getAsBoolean()) { route.abort(); return; }
                        }
                    }
                    route.resume();
                });
                Page page = context.newPage(); page.setDefaultTimeout(90000); List<String> errors = new ArrayList<>(); page.onPageError(errors::add);
                try {
                    phase = "native-login"; page.navigate("https://huly:8443/");
                    page.locator("input[type=text]").fill(input.get("email").getAsString()); page.locator("input[type=password]").fill(input.get("password").getAsString());
                    page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Log In").setExact(true)).click();
                    if (create) {
                        page.getByText("Select workspace", new Page.GetByTextOptions().setExact(true)).waitFor();
                        phase = "workspace-form"; page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Create workspace").setExact(true)).click();
                        page.locator("input[type=text]").fill(state.get("workspaceName").getAsString());
                        if (page.locator("input[type=checkbox]").isChecked()) page.getByText("Create sample projects and demo content", new Page.GetByTextOptions().setExact(true)).click();
                        require(!page.locator("input[type=checkbox]").isChecked());
                        phase = "workspace-create-once";
                        Response response = page.waitForResponse(r -> r.url().contains("/_accounts") && r.request().postData() != null && r.request().postData().contains("\"createWorkspace\""),
                            () -> page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Create workspace").setExact(true)).click());
                        require(response.status() == 200 && attempts.get() == 1); byte[] bytes = response.body(); require(bytes.length <= 65536);
                        JsonObject body = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject(); require(!body.has("error"));
                        JsonObject result = body.getAsJsonObject("result"); require(result.has("workspace") && result.has("workspaceUrl"));
                        state.add("workspace", result.get("workspace")); state.add("workspaceUrl", result.get("workspaceUrl")); state.addProperty("phase", "creation-acknowledged");
                        Path next = Path.of(intent + ".next"); exclusive(next, state.toString()); Files.move(next, intent, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                        try (FileChannel channel = FileChannel.open(intent.getParent(), StandardOpenOption.READ)) { channel.force(true); }
                    } else {
                        page.waitForURL(url -> URI.create(url).getPath().endsWith("/selectWorkspace") || URI.create(url).getPath().startsWith("/workbench/"));
                        page.navigate("https://huly:8443/workbench/" + URLEncoder.encode(state.get("workspaceUrl").getAsString(), StandardCharsets.UTF_8));
                    }
                    phase = "native-workspace-load";
                    String slug = state.get("workspaceUrl").getAsString();
                    page.waitForURL(url -> URI.create(url).getPath().startsWith("/workbench/" + slug), new Page.WaitForURLOptions().setTimeout(360000));
                    page.waitForFunction("()=>!document.body.innerText.includes('Creation in progress')&&['My work','Planner','Tracker','Documents'].some(s=>document.body.innerText.includes(s))", null, new Page.WaitForFunctionOptions().setTimeout(360000));
                    require(attempts.get() == (create ? 1 : 0));
                    if (mode.equals("inspect-projects")) {
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("All projects").setExact(true)).click();
                        page.waitForTimeout(3000);
                    }
                    if (mode.equals("inspect-issue-form")) {
                        page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("New issue").setExact(true)).click();
                        page.waitForTimeout(1500);
                    }
                    if (mode.equals("create-issue") || mode.equals("verify-issue")) {
                        Path issuePath = Path.of(intent + ".issue.intent"); JsonObject issue;
                        if (mode.equals("create-issue")) {
                            require(!Files.exists(issuePath));
                            String nonce = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
                            issue = new JsonObject(); issue.add("manifestSha256", state.get("manifestSha256")); issue.add("workspace", state.get("workspace"));
                            issue.addProperty("title", "Private issue " + nonce); issue.addProperty("description", "Synthetic native Huly description " + nonce); issue.addProperty("phase", "creation-intent");
                            phase = "issue-form"; page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("New issue").setExact(true)).click();
                            page.getByPlaceholder("Issue title").fill(issue.get("title").getAsString());
                            page.locator("[contenteditable=true]").click(); page.keyboard().type(issue.get("description").getAsString());
                            // Claim immediately before the actual submit, not before harmless form navigation.
                            exclusive(issuePath, issue.toString()); phase = "issue-create-once";
                            page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Create issue").setExact(true)).click();
                            page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Create issue").setExact(true)).waitFor(new Locator.WaitForOptions().setState(WaitForSelectorState.HIDDEN));
                            String link = page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName(issue.get("title").getAsString()).setExact(true)).first().getAttribute("href");
                            exclusive(Path.of(issuePath + ".permalink"), link + "\n");
                        } else issue = JsonParser.parseString(Files.readString(issuePath)).getAsJsonObject();
                        require(issue.get("manifestSha256").equals(state.get("manifestSha256")) && issue.get("workspace").equals(state.get("workspace")));
                        phase = "issue-native-readback";
                        Path linkPath = Path.of(issuePath + ".permalink"); require(!Files.isSymbolicLink(linkPath));
                        URI link = URI.create(Files.readString(linkPath).trim());
                        require("https".equals(link.getScheme()) && "huly".equals(link.getHost()) && link.getPort() == 8443 && link.getUserInfo() == null && link.getQuery() == null && link.getFragment() == null && link.getPath().startsWith("/workbench/" + slug + "/tracker/"));
                        // Use the native permalink, not a row click racing initial application navigation.
                        page.navigate(link.toString());
                        page.getByText(issue.get("description").getAsString(), new Page.GetByTextOptions().setExact(true)).first().waitFor();
                        page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("native-issue.png")));
                        Files.writeString(directory.resolve("native-issue-body.txt"), page.locator("body").innerText());
                        phase = "outsider-native-denial";
                        try (BrowserContext outsider = browser.newContext()) {
                            outsider.route("**/*", route -> { URI uri = URI.create(route.request().url()); if ("https".equals(uri.getScheme()) && "huly".equals(uri.getHost()) && uri.getPort() == 8443) route.resume(); else route.abort(); });
                            Page denied = outsider.newPage(); denied.setDefaultTimeout(90000); denied.navigate("https://huly:8443/");
                            denied.locator("input[type=text]").fill(input.get("outsiderEmail").getAsString()); denied.locator("input[type=password]").fill(input.get("outsiderPassword").getAsString());
                            Response login = denied.waitForResponse(r -> r.url().contains("/_accounts") && r.request().postData() != null && r.request().postData().contains("\"login\""),
                                () -> denied.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Log In").setExact(true)).click());
                            require(login.status() == 200); JsonObject identity = JsonParser.parseString(login.text()).getAsJsonObject(); require(!identity.has("error"));
                            denied.getByText("Select workspace", new Page.GetByTextOptions().setExact(true)).waitFor();
                            Map<String, Object> query = Map.of("token", identity.getAsJsonObject("result").get("token").getAsString(), "workspaceUrl", state.get("workspaceUrl").getAsString());
                            JsonObject rejected = JsonParser.parseString(new Gson().toJson(denied.evaluate("async a=>{const r=await fetch('/_accounts',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+a.token},body:JSON.stringify({id:1,method:'selectWorkspace',params:{workspaceUrl:a.workspaceUrl,kind:'external'}})});return {status:r.status,body:await r.json()};}", query))).getAsJsonObject();
                            require(rejected.get("status").getAsInt() == 200 && rejected.getAsJsonObject("body").has("error") && rejected.getAsJsonObject("body").getAsJsonObject("error").get("code").getAsString().endsWith(":Forbidden"));
                            require(denied.getByText(state.get("workspaceName").getAsString(), new Page.GetByTextOptions().setExact(true)).count() == 0);
                        }
                        Files.writeString(directory.resolve("issue-proof.json"), "{\"nativeIssueAndDescription\":true,\"outsiderWorkspaceDenied\":true,\"createdIssueThisRun\":" + mode.equals("create-issue") + "}");
                    }
                    Files.writeString(directory.resolve("workspace-elements.json"), new Gson().toJson(page.evaluate("()=>Array.from(document.querySelectorAll('input,button,a,[role=button],textarea,[contenteditable]')).slice(0,250).map(e=>({tag:e.tagName,type:e.type,placeholder:e.getAttribute('placeholder'),text:e.innerText?.slice(0,200),label:e.getAttribute('aria-label'),attributes:Object.fromEntries(Array.from(e.attributes).filter(a=>a.name!=='value').map(a=>[a.name,a.value]))}))")));
                    Files.writeString(directory.resolve("workspace-body.txt"), page.locator("body").innerText());
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("workspace.png")));
                    System.out.println("{\"workspaceNativeUiObserved\":true,\"fullStackAcceptance\":false}");
                } catch (Exception error) {
                    Files.writeString(directory.resolve("workspace-body.txt"), page.locator("body").innerText());
                    Files.writeString(directory.resolve("workspace-errors.json"), new Gson().toJson(errors));
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("workspace-failure.png"))); throw error;
                }
            }
        } catch (Exception error) { System.err.println("Private Huly workspace diagnostic failed at " + phase + "; retain intent and never replay an uncertain creation."); System.exit(1); }
    }
}
