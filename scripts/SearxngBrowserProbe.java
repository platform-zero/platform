import com.microsoft.playwright.*;
import com.google.gson.*;
import java.net.URI;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Native search form and rendered results, without navigating to result destinations. */
public class SearxngBrowserProbe {
    static void require(boolean condition){if(!condition)throw new IllegalStateException("Private search assertion failed");}
    public static void main(String[] args){
        try{
            JsonObject input=JsonParser.parseString(new String(System.in.readNBytes(16385),StandardCharsets.UTF_8)).getAsJsonObject();
            String ip=input.get("address").getAsString();require(ip.matches("[0-9.]+")&&java.net.InetAddress.getByName(ip).isSiteLocalAddress());
            Path directory=Path.of(input.get("directory").getAsString());
            try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
                Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome")).setHeadless(true)
                    .setArgs(List.of("--no-proxy-server","--host-resolver-rules=MAP search "+ip+", MAP * ~NOTFOUND","--ignore-certificate-errors-spki-list="+input.get("pin").getAsString())))){
                BrowserContext context=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(false));
                context.route("**/*",r->{URI u=URI.create(r.request().url());if("https".equals(u.getScheme())&&"search".equals(u.getHost())&&u.getPort()==8443)r.resume();else r.abort();});
                Page page=context.newPage();page.setDefaultTimeout(45000);page.onResponse(r->{if(URI.create(r.url()).getPath().equals("/search"))System.err.println("Search response "+r.request().method()+" "+r.status());});boolean[] dialog={false};page.onDialog(d->{dialog[0]=true;d.dismiss();});
                page.navigate("https://search:8443/");page.locator("#q").fill("otter");
                Response response=page.waitForResponse(r->URI.create(r.url()).getPath().equals("/search")&&r.request().method().equals("POST"),()->page.locator("#q").press("Enter"));require(response.status()==200);
                page.locator(".result").first().waitFor();require(new HashSet<>(page.locator(".result h3").allTextContents()).equals(Set.of("Otter habitat","Otter astronomy")));
                page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve(input.get("label").getAsString()+"-search.png")));
                page.locator("#q").fill("zzmissingfixturezz");Response empty=page.waitForResponse(r->URI.create(r.url()).getPath().equals("/search")&&r.request().method().equals("POST"),()->page.locator("#q").press("Enter"));require(empty.status()==200);
                page.waitForFunction("()=>document.querySelectorAll('.result').length===0");require(!dialog[0]);
                System.out.println("{\"nativeBrowserSearch\":true,\"exactRenderedResults\":true,\"emptySearch\":true,\"fullStackAcceptance\":false}");
            }
        }catch(Exception e){System.err.println("Private search browser failed: "+e.getClass().getSimpleName());System.err.println(String.valueOf(e.getMessage()).substring(0,Math.min(1500,String.valueOf(e.getMessage()).length())));System.exit(1);}
    }
}
