import com.google.gson.*;
import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

class SeafileBrowserProbe {
    static void require(boolean value) { if(!value) throw new IllegalStateException("Native file browser assertion failed"); }
    public static void main(String[] args) throws Exception {
        JsonObject cfg=JsonParser.parseString(new String(System.in.readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();
        Path dir=Path.of(cfg.get("directory").getAsString());String label=cfg.get("label").getAsString();String phase="launch";
        try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true).setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--host-resolver-rules=MAP files "+cfg.get("address").getAsString(),"--ignore-certificate-errors-spki-list="+cfg.get("pin").getAsString(),"--no-proxy-server")))) {
            try(BrowserContext context=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false))) {
                context.route("**/*",r->{String u=r.request().url();if(u.startsWith("https://files:8443/")||u.startsWith("data:")||u.startsWith("blob:"))r.resume();else r.abort();});
                Page page=context.newPage();page.setDefaultTimeout(60000);
                try {
                    phase="native-login";page.navigate("https://files:8443/accounts/login/");
                    page.locator("input[name=login]").fill("owner@localhost.invalid");page.locator("input[name=password]").fill(cfg.get("password").getAsString());
                    page.locator("button[type=submit],input[type=submit]").click();
                    page.getByText(label,new Page.GetByTextOptions().setExact(true)).waitFor();
                    if(page.getByText("Welcome to Seafile",new Page.GetByTextOptions().setExact(true)).isVisible()) {
                        page.keyboard().press("Escape");
                        page.getByText("Welcome to Seafile",new Page.GetByTextOptions().setExact(true)).waitFor(new Locator.WaitForOptions().setState(WaitForSelectorState.HIDDEN));
                    }
                    phase="library-open";page.getByText(label,new Page.GetByTextOptions().setExact(true)).click();
                    page.getByText("fixture.bin",new Page.GetByTextOptions().setExact(true)).waitFor();
                    if(cfg.get("upload").getAsBoolean()) {
                        phase="native-file-upload";
                        page.locator("span[aria-label='More operations']").first().click();
                        FileChooser chooser=page.waitForFileChooser(()->page.getByText("Upload Files",new Page.GetByTextOptions().setExact(true)).click());
                        Response uploaded=page.waitForResponse(r->r.url().startsWith("https://files:8443/seafhttp/upload")&&r.request().method().equals("POST"),()->chooser.setFiles(new FilePayload("browser.txt","text/plain","Native browser upload: synthetic only.\n".getBytes(StandardCharsets.UTF_8))));
                        require(uploaded.status()==200);uploaded.finished();
                    }
                    page.locator("table a").filter(new Locator.FilterOptions().setHasText(Pattern.compile("^browser\\.txt$"))).first().waitFor();
                    page.screenshot(new Page.ScreenshotOptions().setPath(dir.resolve(cfg.get("phase").getAsString()+"-library.png")));
                    System.out.println("{\"passed\":true,\"nativeBrowserLogin\":true,\"nativeLibraryListing\":true}");
                } catch(Exception e) {
                    page.screenshot(new Page.ScreenshotOptions().setPath(dir.resolve("browser-failure.png")));
                    JsonObject d=new JsonObject();d.addProperty("phase",phase);d.addProperty("text",page.locator("body").innerText());
                    Files.writeString(dir.resolve("browser-diagnostic.json"),d.toString());
                    Files.writeString(dir.resolve("browser-elements.json"),new Gson().toJson(page.evaluate("()=>Array.from(document.querySelectorAll('button,input,[role=button]')).map(e=>({tag:e.tagName,id:e.id,type:e.type,title:e.title,aria:e.getAttribute('aria-label'),text:e.innerText})).slice(0,150)")));throw e;
                }
            }
        }
    }
}
