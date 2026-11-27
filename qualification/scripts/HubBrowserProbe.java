import com.google.gson.*;
import com.microsoft.playwright.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/** Native Hub login and isolated single-user origin diagnostic; not independent acceptance. */
public class HubBrowserProbe {
    static String phase = "configuration";
    static void require(boolean value) { if (!value) throw new IllegalStateException("Hub assertion failed"); }
    static final String NOTEBOOK = """
        async ({user,file,mode}) => {
          const root='/user/'+user+'/';
          function authHeaders() {
            const cookie=document.cookie.split('; ').find(c=>/^(?:__Host-)?_xsrf=/.test(c));
            const headers={'Content-Type':'application/json'};
            if(cookie) headers['X-XSRFToken']=decodeURIComponent(cookie.slice(cookie.indexOf('=')+1));
            return headers;
          }
          async function api(method,path,body) {
            const headers=authHeaders();
            const response=await fetch(root+'api/'+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),redirect:'error'});
            if(!response.ok) throw Error('Native notebook request failed: '+response.status);
            return response.status===204?null:await response.json();
          }
          const code="print('"+user+":"+file+":'+str(sum(range(11))))";
          const expected=user+':'+file+':55\\n';
          if(mode==='create'||mode==='resume') {
            const absent=await fetch(root+'api/contents/'+file,{redirect:'error',headers:authHeaders()});
            if(absent.status!==404) throw Error('Fixture absence not established: '+absent.status);
            const nb={nbformat:4,nbformat_minor:5,metadata:{kernelspec:{name:'python3',language:'python',display_name:'Python 3'}},cells:[{id:'private-fixture',cell_type:'code',metadata:{},source:code,execution_count:null,outputs:[]}]};
            await api('PUT','contents/'+file,{type:'notebook',format:'json',content:nb});
            const session=await api('POST','sessions',{name:file,path:file,type:'notebook',kernel:{name:'python3'}});
            let socket;
            try {
              const executed=await new Promise((resolve,reject)=>{
                const timer=setTimeout(()=>reject(Error('Kernel deadline exceeded')),90000);
                const info=crypto.randomUUID(), execution=crypto.randomUUID(); let output='', count=0, idle=false, sent=false;
                function finish(){if(count>0&&idle){clearTimeout(timer);resolve({output,count});}}
                function send(type,id,content){socket.send(JSON.stringify({header:{msg_id:id,session:session.id,username:user,msg_type:type,version:'5.3',date:new Date().toISOString()},parent_header:{},metadata:{},content,channel:'shell',buffers:[]}));}
                socket=new WebSocket('wss://'+location.host+root+'api/kernels/'+session.kernel.id+'/channels?session_id='+session.id);
                socket.onerror=()=>{clearTimeout(timer);reject(Error('Native kernel WebSocket failed'));};
                socket.onopen=()=>send('kernel_info_request',info,{});
                socket.onmessage=event=>{
                  if(typeof event.data!=='string')return;
                  const message=JSON.parse(event.data), parent=message.parent_header.msg_id, type=message.header.msg_type, content=message.content;
                  if(parent===info&&type==='kernel_info_reply'&&!sent){sent=true;send('execute_request',execution,{code,silent:false,store_history:true,user_expressions:{},allow_stdin:false,stop_on_error:true});}
                  if(parent!==execution)return;
                  if(type==='stream'&&content.name==='stdout')output+=content.text;
                  if(output.length>4096){clearTimeout(timer);reject(Error('Kernel output exceeded bound'));}
                  if(type==='execute_reply'){
                    if(content.status!=='ok'){clearTimeout(timer);reject(Error('Kernel execution failed'));}
                    count=content.execution_count;finish();
                  }
                  if(type==='status'&&content.execution_state==='idle'){idle=true;finish();}
                };
              });
              if(executed.output!==expected)throw Error('Native output mismatch');
              nb.cells[0].execution_count=executed.count;
              nb.cells[0].outputs=[{output_type:'stream',name:'stdout',text:executed.output}];
              await api('PUT','contents/'+file,{type:'notebook',format:'json',content:nb});
            } finally {if(socket)socket.close();await api('DELETE','sessions/'+session.id);}
          }
          const saved=await api('GET','contents/'+file), cell=saved.content.cells[0];
          if(cell.source!==code||cell.execution_count<1||cell.outputs[0].text!==expected)throw Error('Persisted native execution differs');
          return {nativeSavedKernelOutput:true,createdNotebookThisRun:mode==='create'||mode==='resume'};
        }
        """;
    public static void main(String[] args) throws Exception {
        JsonObject input = JsonParser.parseString(new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        Path directory = Path.of(input.get("directory").getAsString());
        String address = input.get("address").getAsString(), user = input.get("user").getAsString();
        require(address.matches("[0-9.]+") && Set.of("alice", "bob").contains(user));
        try (Playwright playwright = Playwright.create(new Playwright.CreateOptions().setEnv(Map.of("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", "1"))); Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions()
                .setExecutablePath(Path.of("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome"))
                .setHeadless(true).setArgs(List.of("--no-sandbox", "--disable-dev-shm-usage", "--no-proxy-server",
                    "--ignore-certificate-errors-spki-list=" + input.get("pin").getAsString(),
                    "--host-resolver-rules=MAP hub " + address + ",MAP alice.hub " + address + ",MAP bob.hub " + address)))) {
            BrowserContext context = browser.newContext(); Page page = context.newPage(); page.setDefaultTimeout(180000);
            try {
                phase = "native-login"; page.navigate("https://hub:8443/hub/login");
                page.locator("#username_input").fill(user); page.locator("#password_input").fill(input.get("password").getAsString());
                page.locator("#login_submit").click();
                phase = "native-spawn-and-oauth";
                page.waitForURL(Pattern.compile("https://" + user + "\\.hub:8443/user/" + user + "/lab.*"));
                page.locator(".jp-LabShell").waitFor();
                require(page.url().startsWith("https://" + user + ".hub:8443/user/" + user + "/lab"));
                Files.writeString(directory.resolve("native-origin.txt"), page.url());
                if (input.has("file")) {
                    String file = input.get("file").getAsString(), mode = input.get("mode").getAsString();
                    require(file.matches("p0v3-[a-f0-9]{12}\\.ipynb") && Set.of("create", "resume", "verify").contains(mode));
                    if (mode.equals("create") || mode.equals("resume")) {
                        Path marker = Path.of(input.get("intent").getAsString() + (mode.equals("create") ? ".started" : ".resume-started"));
                        try (var stream = java.nio.channels.FileChannel.open(marker, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                            stream.write(java.nio.ByteBuffer.wrap("Notebook creation may have started; never replay\\n".getBytes())); stream.force(true);
                        }
                        try (var parent = java.nio.channels.FileChannel.open(marker.getParent(), StandardOpenOption.READ)) { parent.force(true); }
                    }
                    phase = "native-kernel-and-persistence";
                    Object result = page.evaluate(NOTEBOOK, Map.of("user", user, "file", file, "mode", mode));
                    Files.writeString(directory.resolve("notebook-proof.json"), new Gson().toJson(result));
                    page.navigate("https://" + user + ".hub:8443/user/" + user + "/lab/tree/" + file);
                    page.locator(".jp-OutputArea-output").filter(new Locator.FilterOptions().setHasText(user + ":" + file + ":55")).first().waitFor();
                }
                page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("native-lab.png")));
                boolean denied = false; int denialStatus = 0;
                var cookies = context.cookies();
                require(cookies.stream().anyMatch(cookie -> cookie.name.equals("__Host-jupyterhub-hub-login") && cookie.domain.equals("hub") && cookie.path.equals("/") && cookie.secure && cookie.httpOnly));
                require(cookies.stream().anyMatch(cookie -> cookie.name.equals("__Host-jupyterhub-user-" + user) && cookie.domain.equals(user + ".hub") && cookie.path.equals("/") && cookie.secure && cookie.httpOnly));
                if (input.has("otherFile")) {
                    phase = "cross-user-denial";
                    String other = user.equals("alice") ? "bob" : "alice", otherFile = input.get("otherFile").getAsString();
                    require(otherFile.matches("p0v3-[a-f0-9]{12}\\.ipynb"));
                    Response response = page.navigate("https://" + other + ".hub:8443/user/" + other + "/lab/tree/" + otherFile);
                    require(response != null); denialStatus = response.status();
                    String body = page.locator("body").innerText();
                    require((denialStatus == 403 && (body.contains("not allowed") || body.contains("do not have permission"))) ||
                        (denialStatus == 404 && page.url().startsWith("https://hub:8443/hub/user/" + other + "/") && body.contains("No access to resources or resources not found")));
                    require(!body.contains(other + ":" + otherFile + ":55"));
                    Files.writeString(directory.resolve("cross-user-denial.txt"), body);
                    page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("cross-user-denial.png")));
                    denied = true;
                }
                System.out.println("{\"nativeLoginAndIsolatedLabOrigin\":true,\"hostOnlyPrefixedCookies\":true,\"crossUserDenied\":" + denied + ",\"crossUserDenialStatus\":" + denialStatus + ",\"fullStackAcceptance\":false}");
            } catch (Exception error) {
                Files.writeString(directory.resolve("failure-body.txt"), page.locator("body").innerText());
                Files.writeString(directory.resolve("failure-url.txt"), page.url());
                page.screenshot(new Page.ScreenshotOptions().setPath(directory.resolve("failure.png")));
                System.err.println("Hub diagnostic failed at " + phase + ": " + error.getClass().getSimpleName());
                throw error;
            }
        }
    }
}
