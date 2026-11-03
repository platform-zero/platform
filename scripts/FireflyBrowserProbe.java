import com.microsoft.playwright.*;
import com.microsoft.playwright.options.AriaRole;
import com.google.gson.*;
import java.net.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

/** Synthetic financial fixtures through the pinned application's actual browser UI. */
public class FireflyBrowserProbe {
    static String phase = "configuration";
    static Path directory;
    static void require(boolean condition) { if (!condition) throw new IllegalStateException("Private financial fixture restriction failed"); }
    static void diagnostic(Page page) {
        try {
            Object fields = page.locator("input,select,textarea,button,h1,h2,h3").evaluateAll("els => els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,id:e.id,name:e.name,type:e.type,aria:e.getAttribute('aria-label'),placeholder:e.getAttribute('placeholder'),text:e.tagName==='INPUT'?null:e.innerText?.slice(0,140),href:e.tagName==='A'?e.getAttribute('href'):null}))");
            Files.writeString(directory.resolve("elements.json"), new Gson().toJson(fields));
            Files.writeString(directory.resolve("autocomplete.json"), new Gson().toJson(page.locator("#source_0,#dest_0,datalist").evaluateAll("els=>els.map(e=>({tag:e.tagName,attrs:Array.from(e.attributes).filter(a=>a.name!=='value').map(a=>[a.name,a.value]),options:e.tagName==='DATALIST'?Array.from(e.options).map(o=>o.value):null}))")));
            Files.writeString(directory.resolve("guidance.json"), new Gson().toJson(page.locator("[class*=introjs],[class*=driver],[class*=shepherd]").evaluateAll("els=>els.filter(e=>e.getClientRects().length).map(e=>({tag:e.tagName,css:e.className,aria:e.getAttribute('aria-label'),text:e.innerText?.slice(0,200)}))")));
            Files.writeString(directory.resolve("dialogs.json"), new Gson().toJson(page.locator(".modal.show").evaluateAll("els=>els.map(e=>({id:e.id,text:e.innerText}))")));
            Files.writeString(directory.resolve("validation.json"), new Gson().toJson(page.locator(".alert,.invalid-feedback,.help-block").allTextContents()));
            page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("diagnostic.png")));
        } catch (Exception ignored) {}
    }
    static JsonObject api(Page page, String path) {
        Object result = page.evaluate("async path => { const r=await fetch(path,{headers:{Accept:'application/json','X-CSRF-TOKEN':document.querySelector('meta[name=csrf-token]').content,'X-Requested-With':'XMLHttpRequest'}}); if(!r.ok)throw new Error('Financial readback HTTP '+r.status); return await r.json(); }", path);
        return JsonParser.parseString(new Gson().toJson(result)).getAsJsonObject();
    }
    static void financialReadback(Page page, String accountUrl, String transactionUrl, String nonce) {
        phase = "readback-url-validation";
        require(accountUrl.matches("http://firefly:8080/accounts/show/[0-9]+"));
        require(transactionUrl.matches("http://firefly:8080/transactions/show/[0-9]+"));
        String accountId = accountUrl.substring(accountUrl.lastIndexOf('/') + 1);
        String transactionId = transactionUrl.substring(transactionUrl.lastIndexOf('/') + 1);
        page.navigate(transactionUrl);
        page.getByText("Fixture expense " + nonce, new Page.GetByTextOptions().setExact(true)).first().waitFor();
        page.getByText("-€12.34", new Page.GetByTextOptions().setExact(true)).first().waitFor();
        phase = "transaction-api-readback";
        JsonObject transaction = api(page, "/api/v1/transactions/" + transactionId).getAsJsonObject("data")
            .getAsJsonObject("attributes").getAsJsonArray("transactions").get(0).getAsJsonObject();
        require(transaction.get("source_id").getAsString().equals(accountId)
            && transaction.get("source_name").getAsString().equals("Fixture wallet " + nonce)
            && transaction.get("destination_name").getAsString().equals("Fixture merchant " + nonce)
            && transaction.get("type").getAsString().equals("withdrawal")
            && new java.math.BigDecimal(transaction.get("amount").getAsString()).compareTo(new java.math.BigDecimal("12.34")) == 0);
        phase = "balance-api-readback";
        JsonObject account = api(page, "/api/v1/accounts/" + accountId).getAsJsonObject("data").getAsJsonObject("attributes");
        require(account.get("currency_code").getAsString().equals("EUR")
            && new java.math.BigDecimal(account.get("current_balance").getAsString()).compareTo(new java.math.BigDecimal("87.66")) == 0);
        phase = "balance-visible-readback";
        page.navigate(accountUrl);
        page.getByText("Fixture expense " + nonce, new Page.GetByTextOptions().setExact(true)).first().waitFor();
        page.getByText("€87.66", new Page.GetByTextOptions().setExact(true)).first().waitFor();
    }
    public static void main(String[] args) {
        try { run(); }
        catch (Exception error) { System.err.println("Firefly browser failed at " + phase + ": " + error.getClass().getSimpleName()); System.exit(1); }
    }
    static void run() throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        String address = input.get("address").getAsString();
        require(address.matches("[0-9.]+") && InetAddress.getByName(address).isSiteLocalAddress());
        directory = Path.of(input.get("directory").getAsString());
        require(directory.toRealPath().equals(directory) && Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------")));
        try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1")));
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true)
                .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                .setArgs(List.of("--no-proxy-server", "--host-resolver-rules=MAP firefly " + address + ", MAP * ~NOTFOUND")))) {
            BrowserContext context = browser.newContext(new Browser.NewContextOptions().setTimezoneId("UTC").setLocale("en-US"));
            context.route("**/*", route -> {
                URI uri = URI.create(route.request().url());
                if ("http".equals(uri.getScheme()) && "firefly".equals(uri.getHost()) && uri.getPort() == 8080) route.resume(); else route.abort();
            });
            Page page = context.newPage(); page.setDefaultTimeout(45000);
            page.onResponse(response -> {
                try {
                    String path = URI.create(response.url()).getPath();
                    if (path.contains("/api/")) Files.writeString(directory.resolve("api-status.log"), response.status() + " " + path + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                } catch (Exception ignored) {}
            });
            page.onRequestFailed(request -> {
                try { Files.writeString(directory.resolve("request-failures.log"), URI.create(request.url()).getPath() + " " + request.failure() + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND); }
                catch (Exception ignored) {}
            });
            page.onPageError(error -> {
                try {
                    String safe = error.replace(input.get("password").getAsString(), "[redacted]").replaceAll("[A-Za-z0-9_+/=-]{24,}", "[redacted]");
                    Files.writeString(directory.resolve("page-errors.log"), safe + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                } catch (Exception ignored) {}
            });
            page.addLocatorHandler(page.locator(".shepherd-element.shepherd-enabled"), overlay ->
                overlay.getByRole(AriaRole.BUTTON, new Locator.GetByRoleOptions().setName("Close Tour").setExact(true)).click());
            Locator guidance = page.locator(".modal.show:has(#revisitCheckbox)");
            page.addLocatorHandler(guidance, overlay -> {
                guidance.locator("#revisitCheckbox").uncheck();
                guidance.getByRole(AriaRole.BUTTON, new Locator.GetByRoleOptions().setName("Close").setExact(true)).last().click();
            });
            try {
                phase = "native-login-or-first-registration";
                page.navigate("http://firefly:8080/login");
                require(((Number) page.evaluate("async () => (await fetch('/api/v1/accounts',{headers:{Accept:'application/json'}})).status")).intValue() == 401);
                page.locator("input[name=email]").fill("fixture@localhost.invalid");
                page.locator("input[name=password]").fill(input.get("password").getAsString());
                if (page.locator("input[name=password_confirmation]").count() > 0)
                    page.locator("input[name=password_confirmation]").fill(input.get("password").getAsString());
                page.locator("button[type=submit]").click();
                page.waitForURL(url -> !url.contains("/login") && !url.contains("/register"));
                String nonce = input.get("nonce").getAsString(); require(nonce.matches("[a-f0-9]{12}"));
                if (input.get("mode").getAsString().equals("verify")) {
                    phase = "persisted-financial-readback";
                    financialReadback(page, input.get("accountUrl").getAsString(), input.get("transactionUrl").getAsString(), nonce);
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("persisted-account.png")));
                    System.out.println("{\"financialJourney\":true,\"freshLoginVerified\":true,\"fullStackAcceptance\":false}");
                    return;
                }
                phase = "onboarding";
                if (page.url().contains("/new-user")) {
                    page.locator("input[name=bank_name]").fill("Private fixture opening account");
                    page.locator("input[name=bank_balance]").fill("1000.00");
                    page.locator("select[name=language]").selectOption("en_US");
                    page.locator("input[type=submit][name=submit]").click();
                    page.waitForURL(url -> !url.contains("/new-user"));
                }
                phase = "asset-account-create";
                String accountName = "Fixture wallet " + nonce;
                page.navigate("http://firefly:8080/accounts/create/asset");
                String openingDate = java.time.LocalDate.now(java.time.ZoneOffset.UTC).minusDays(1).toString();
                boolean accountFormReady = false;
                for (int attempt = 0; attempt < 4 && !accountFormReady; attempt++) {
                    page.locator("input[name=name]").fill(accountName);
                    page.locator("input[name=opening_balance]").fill("100.00");
                    page.locator("input[name=opening_balance_date]").fill(openingDate);
                    page.locator("input[name=create_another]").uncheck();
                    accountFormReady = page.locator("input[name=name]").inputValue().equals(accountName)
                        && page.locator("input[name=opening_balance]").inputValue().equals("100.00")
                        && page.locator("input[name=opening_balance_date]").inputValue().equals(openingDate);
                }
                require(accountFormReady); // A guidance overlay can steal focus; never submit unchecked financial values.
                page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Store new asset account").setExact(true)).click();
                page.waitForURL(url -> !url.contains("/accounts/create/"));
                page.navigate("http://firefly:8080/accounts/asset");
                page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName(accountName).setExact(true)).first().click();
                page.waitForURL(url -> url.contains("/accounts/show/"));
                String accountUrl = "http://firefly:8080" + URI.create(page.url()).getPath();
                phase = "withdrawal-create";
                page.navigate("http://firefly:8080/transactions/create/withdrawal");
                page.locator("#source_0[role=combobox]").waitFor();
                page.locator("#dest_0[role=combobox]").waitFor();
                String description = "Fixture expense " + nonce;
                page.locator("#description_0").fill(description);
                page.locator("#source_0").fill("");
                page.locator("#source_0").pressSequentially(accountName);
                String accountMenu = page.locator("#source_0").getAttribute("aria-controls");
                require(accountMenu != null && accountMenu.matches("ac-menu-[0-9]+"));
                page.locator("#" + accountMenu).getByText(accountName).first().click();
                require(page.locator("#source_0").inputValue().equals(accountName));
                phase = "withdrawal-amount";
                page.locator("#dest_0").pressSequentially("Fixture merchant " + nonce);
                page.locator("#amount_0").fill("12.34");
                page.locator("#date_0").fill(java.time.LocalDate.now(java.time.ZoneOffset.UTC) + "T12:00");
                for (String id : List.of("returnButton", "resetButton", "rulesButton", "webhooksButton")) page.locator("#" + id).uncheck();
                require(page.locator("#description_0").inputValue().equals(description)
                    && page.locator("#source_0").inputValue().equals(accountName)
                    && page.locator("#dest_0").inputValue().equals("Fixture merchant " + nonce)
                    && page.locator("#amount_0").inputValue().equals("12.34"));
                phase = "withdrawal-submit";
                page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Submit").setExact(true)).click();
                page.waitForURL(url -> !url.contains("/transactions/create/"));
                phase = "financial-readback";
                page.getByText(description, new Page.GetByTextOptions().setExact(true)).first().waitFor();
                String transactionUrl = "http://firefly:8080" + URI.create(page.url()).getPath();
                page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("transaction.png")));
                financialReadback(page, accountUrl, transactionUrl, nonce);
                page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("account.png")));
                JsonObject result = new JsonObject();
                result.addProperty("nativeLogin", true); result.addProperty("financialJourney", true);
                result.addProperty("accountUrl", accountUrl); result.addProperty("transactionUrl", transactionUrl);
                result.addProperty("expectedBalance", "87.66"); result.addProperty("currency", "EUR");
                result.addProperty("anonymousApiDenied", true); result.addProperty("fullStackAcceptance", false);
                System.out.println(result);
            } catch (Exception error) { diagnostic(page); throw error; }
        }
    }
}
