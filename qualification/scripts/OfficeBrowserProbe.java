import com.google.gson.*;
import com.microsoft.playwright.*;
import com.microsoft.playwright.options.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

class OfficeBrowserProbe {
    static void require(boolean value) { if(!value)throw new IllegalStateException("Native office assertion failed"); }
    public static void main(String[] args) throws Exception {
        JsonObject cfg=JsonParser.parseString(new String(System.in.readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();
        Path directory=Path.of(cfg.get("directory").getAsString());String phase="login";
        try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true).setArgs(List.of("--no-sandbox","--disable-dev-shm-usage","--no-proxy-server","--host-resolver-rules=MAP files "+cfg.get("address").getAsString()+", MAP office "+cfg.get("officeAddress").getAsString(),"--ignore-certificate-errors-spki-list="+cfg.get("pins").getAsString())))) {
            try(BrowserContext context=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false).setViewportSize(1440,1000))) {
                context.route("**/*",r->{String u=r.request().url();if(u.startsWith("https://files:8443/")||u.startsWith("https://office:8443/")||u.startsWith("data:")||u.startsWith("blob:"))r.resume();else r.abort();});
                Page page=context.newPage();page.setDefaultTimeout(90000);
                try {
                    page.navigate("https://files:8443/accounts/login/");page.locator("input[name=login]").fill(cfg.get("role").getAsString()+"@localhost.invalid");page.locator("input[name=password]").fill(cfg.get("password").getAsString());page.locator("button[type=submit],input[type=submit]").click();
                    page.getByText(cfg.get("label").getAsString(),new Page.GetByTextOptions().setExact(true)).waitFor();
                    if(page.getByText("Welcome to Seafile",new Page.GetByTextOptions().setExact(true)).isVisible())page.keyboard().press("Escape");
                    phase="native-document-open";
                    page.navigate("https://files:8443/lib/"+cfg.get("repo").getAsString()+"/file/draft.docx");
                    page.waitForCondition(()->page.frames().stream().anyMatch(f->f.url().startsWith("https://office:8443/")&&f.url().contains("documenteditor")));
                    Frame editor=page.frames().stream().filter(f->f.url().startsWith("https://office:8443/")&&f.url().contains("documenteditor")).findFirst().orElseThrow();
                    phase="editor-ready";editor.locator("#id_viewer").waitFor();
                    editor.locator(".asc-loadmask").waitFor(new Locator.WaitForOptions().setState(WaitForSelectorState.HIDDEN));
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(cfg.get("role").getAsString()+"-office-open.png")));
                    if(!cfg.get("edit").getAsBoolean()) {
                        phase="read-only-view";
                        editor.getByText("View",new Frame.GetByTextOptions().setExact(true)).first().waitFor();
                        require(!editor.getByText("Home",new Frame.GetByTextOptions().setExact(true)).isVisible());
                        require(!editor.getByText("Insert",new Frame.GetByTextOptions().setExact(true)).isVisible());
                    } else {
                        require(editor.getByText("Home",new Frame.GetByTextOptions().setExact(true)).isVisible());
                    }
                    phase="native-keyboard-edit";
                    editor.locator("#id_viewer_overlay").click(new Locator.ClickOptions().setPosition(500,200));
                    page.keyboard().press("Control+End");page.keyboard().press("Enter");page.keyboard().type(cfg.get("marker").getAsString(),new Keyboard.TypeOptions().setDelay(40));page.keyboard().press("Control+s");
                    page.waitForTimeout(10000);page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(cfg.get("role").getAsString()+"-office-edited.png")));
                    // Close the native editor to trigger its normal final save callback.
                    page.navigate("https://files:8443/");page.waitForTimeout(12000);
                    System.out.println("{\"passed\":true,\"nativeEditorKeyboardJourney\":true}");
                } catch(Exception e) {
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("office-failure.png")));
                    JsonObject data=new JsonObject();data.addProperty("phase",phase);data.addProperty("text",page.locator("body").innerText());JsonArray frames=new JsonArray();
                    for(Frame frame:page.frames()){JsonObject f=new JsonObject();f.addProperty("url",frame.url().split("\\?")[0]);try{f.addProperty("text",frame.locator("body").innerText());}catch(Exception ignored){}frames.add(f);}data.add("frames",frames);Files.writeString(directory.resolve("office-diagnostic.json"),data.toString());throw e;
                }
            }
        }
    }
}
