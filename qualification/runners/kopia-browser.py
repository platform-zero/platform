#!/usr/bin/python3
"""Historical Kopia server UI case, not an adapter for the canonical manual guest task."""
import sys
if sys.flags.optimize:
    raise SystemExit("optimized Python is refused")
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

# Historical case authority only; the manual appliance has no serving equivalent.
CASE_HOST = "backup.datamancy.net"
CASE_ORIGIN = "https://" + CASE_HOST

spec = importlib.util.spec_from_file_location("kopia_native", Path(__file__).with_name("kopia-native.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

# Selectors/routes derive from Kopia htmlui SnapshotDirectory and DirectoryItems, not a health endpoint.
JAVA_SOURCE = r'''
import com.google.gson.*;
import com.microsoft.playwright.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
class KopiaBrowserProof {
  static void require(boolean b) { if (!b) throw new IllegalStateException("Kopia browser semantic mismatch"); }
  public static void main(String[] args) throws Exception {
    JsonObject c=JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
    String origin=c.get("origin").getAsString(), oid=c.get("rootObjectId").getAsString();
    String url=origin+"/snapshots/dir/"+oid;
    try(Playwright pw=Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD","1")));
        Browser browser=pw.chromium().launch(new BrowserType.LaunchOptions().setExecutablePath(Path.of(c.get("chromium").getAsString()))
          .setHeadless(true).setArgs(List.of("--disable-dev-shm-usage", "--no-proxy-server", "--ignore-certificate-errors-spki-list="+c.get("spki").getAsString())))) {
      try(BrowserContext anonymous=browser.newContext()) {
        anonymous.route("**/*", r->{String u=r.request().url(); if(u.startsWith(origin+"/") && r.request().method().equals("GET")) r.resume(); else r.abort();});
        Page page=anonymous.newPage();page.setDefaultTimeout(60000);
        java.util.concurrent.atomic.AtomicBoolean denied=new java.util.concurrent.atomic.AtomicBoolean();
        page.onResponse(r->{if((r.url().equals(url)||r.url().equals(origin+"/api/v1/objects/"+oid)) && (r.status()==401||r.status()==403)) denied.set(true);});
        try { page.navigate(url); } catch(PlaywrightException rejected) { require(denied.get()); }
        page.waitForCondition(()->denied.get());
        require(denied.get());
      }
      try(BrowserContext context=browser.newContext(new Browser.NewContextOptions().setAcceptDownloads(true)
          .setHttpCredentials(c.get("username").getAsString(),c.get("password").getAsString()))) {
        context.route("**/*", r->{String u=r.request().url(); if(u.startsWith(origin+"/") && r.request().method().equals("GET")) r.resume(); else r.abort();});
        Page page=context.newPage();page.setDefaultTimeout(60000);
        Response opened=page.navigate(url);require(opened!=null && opened.status()==200);
        Locator manifest=page.locator("a").filter(new Locator.FilterOptions().setHasText(java.util.regex.Pattern.compile("^manifest\\.json$")));
        require(manifest.count()<=1);manifest.waitFor();require(manifest.count()==1);
        String href=manifest.getAttribute("href");require(href!=null && href.startsWith("/api/v1/objects/") && href.endsWith("?fname=manifest.json"));
        Download download=page.waitForDownload(()->manifest.click());
        Path file=download.path();require(Files.size(file)>0 && Files.size(file)<=1048576);
        String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        require(digest.equals(c.get("manifestSha256").getAsString()));
        page.screenshot(new Page.ScreenshotOptions().setPath(Path.of(c.get("screenshot").getAsString())));
        JsonObject result=new JsonObject();result.addProperty("manifestSha256",digest);result.addProperty("anonymousDenied",true);
        result.addProperty("rootObjectId",oid);System.out.println(result);
      }
    }
  }
}
'''


def artifact(path, expected, maximum=268435456):
    path = Path(path)
    info = path.lstat()
    if not path.is_absolute() or path.resolve() != path or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not 0 < info.st_size <= maximum:
        raise ValueError("unsafe browser tool")
    if not re.fullmatch(r"[a-f0-9]{64}", expected) or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("browser tool pin mismatch")
    return str(path)


def probe(request, execute=native.bounded_run):
    invocation = request["invocation"]
    phase = invocation["binding"]["phase"]
    required = {"browser-workflow", "browser-authorization-denial"} | (native.RESTORE_ASSERTIONS if phase == "RESTORE" else set())
    if request["schemaVersion"] != 1 or invocation["serviceId"] != "kopia" or invocation["surface"] != "WEB" or invocation["variant"] != "BROWSER" or phase not in ("INSTALL", "RESTORE") or set(invocation["requiredAssertions"]) != required:
        raise ValueError("foreign browser invocation")
    context = request["context"]
    browser = context["browser"]
    if context["approvedHost"] != CASE_HOST or request["url"] not in (CASE_ORIGIN, CASE_ORIGIN + "/"):
        raise ValueError("exact approved HTTPS host required")
    origin = CASE_ORIGIN
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", browser["spkiSha256Base64"]):
        raise ValueError("browser TLS pin required")
    receipt_bytes = native.private_file(context["receiptFile"])
    if hashlib.sha256(receipt_bytes).hexdigest() != context["receiptSha256"]:
        raise ValueError("receipt anchor mismatch")
    receipt = json.loads(receipt_bytes)
    if not re.fullmatch(r"[a-z0-9]{20,100}", receipt["rootObjectId"]) or not re.fullmatch(r"[a-f0-9]{32,64}", receipt["snapshotId"]) or not re.fullmatch(r"q-[a-f0-9]{12}", receipt["generation"]) or any(not re.fullmatch(r"[a-f0-9]{64}", receipt[key]) for key in ("manifestSha256", "bundleSha256")):
        raise ValueError("invalid snapshot root binding")
    if phase == "INSTALL" and receipt["generation"] != invocation["binding"]["generationId"]:
        raise ValueError("snapshot receipt is not from the install generation")
    oracle = {key: receipt[key] for key in ("snapshotId", "rootObjectId", "generation", "bundleSha256", "manifestSha256")}
    if (phase == "RESTORE" and request["sourceOracle"] != oracle) or (phase == "INSTALL" and request["sourceOracle"] is not None):
        raise ValueError("original browser snapshot oracle mismatch")
    tools = browser["classpath"]
    if not 1 <= len(tools) <= 16:
        raise ValueError("bounded pinned Java classpath required")
    classpath = os.pathsep.join(artifact(path, digest) for path, digest in tools.items())
    java = artifact(browser["java"], browser["javaSha256"])
    chrome = artifact(browser["chromium"], browser["chromiumSha256"], 536870912)
    credentials = json.loads(native.private_file(browser["credentialsFile"], 4096))
    if set(credentials) != {"username", "password"} or any(not isinstance(value, str) or not 1 <= len(value) <= 256 for value in credentials.values()):
        raise ValueError("scoped server UI credentials required")
    artifacts = native.private_dir(request["artifactDirectory"])
    with tempfile.TemporaryDirectory(prefix="kopia-browser-") as directory:
        root = Path(directory)
        source = root / "KopiaBrowserProof.java"
        native.save(source, JAVA_SOURCE.encode())
        screenshot = root / "snapshot.png"
        config = {"origin": origin, "rootObjectId": receipt["rootObjectId"], "manifestSha256": receipt["manifestSha256"],
                  "chromium": chrome, "spki": browser["spkiSha256Base64"], "screenshot": str(screenshot), **credentials}
        result = execute([java, "--class-path", classpath, str(source)], input=json.dumps(config).encode(),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, check=False,
                         env={"PATH": "/usr/bin:/bin", "HOME": directory, "LANG": "C.UTF-8", "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1"})
        if result.returncode or len(result.stdout) > 4096:
            raise ValueError("browser readback failed; no retry")
        observed = json.loads(result.stdout)
        if (observed != {"rootObjectId": receipt["rootObjectId"], "manifestSha256": receipt["manifestSha256"], "anonymousDenied": True}
                or observed["anonymousDenied"] is not True):
            raise ValueError("browser did not establish exact manifest and denial")
        audits = native.restore_admission(request, receipt, execute) if phase == "RESTORE" else []
        screenshot.chmod(0o600)
        image = native.private_file(screenshot, 16777216)
        if not image.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("missing real browser screenshot")
        evidence = json.dumps({"observation": observed, "restoreAudits": audits}, sort_keys=True).encode()
        native.save(artifacts / "kopia-browser.png", image)
        native.save(artifacts / "kopia-browser.json", evidence)
        return {"schemaVersion": 1, "invocationId": invocation["invocationId"], "assertions": dict.fromkeys(sorted(required), True),
                "artifacts": {"kopia-browser.png": hashlib.sha256(image).hexdigest(), "kopia-browser.json": hashlib.sha256(evidence).hexdigest()}, "oracle": oracle}


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--result", required=True)
    args = parser.parse_args()
    result = Path(args.result)
    native.private_dir(result.parent)
    native.save(result, json.dumps(probe(json.loads(native.private_file(args.request))), sort_keys=True).encode())


if __name__ == "__main__":
    main()
