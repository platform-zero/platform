import com.google.gson.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

/** Actual Jupyter REST + kernel WebSocket execution, not a simulated output or browser acceptance. */
public class NotebookKernelProbe {
    static final String CODE = "print(sum(range(11)))";
    static String phase = "configuration", base, token;
    static HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).proxy(ProxySelector.of(null)).build();
    static void require(boolean ok) { if (!ok) throw new IllegalStateException("Notebook assertion failed"); }
    static JsonObject object(String value) { return JsonParser.parseString(value).getAsJsonObject(); }
    static JsonObject api(String method, String path, JsonObject payload) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(60))
            .header("Authorization", "token " + token).header("Content-Type", "application/json")
            .method(method, payload == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(payload.toString())).build();
        var response = http.send(request, HttpResponse.BodyHandlers.ofString());
        require(response.body().length() <= 2097152);
        require(response.statusCode() >= 200 && response.statusCode() < 300);
        return response.body().isEmpty() ? new JsonObject() : object(response.body());
    }
    static JsonObject message(String type, String id, String session, JsonObject content) {
        JsonObject header = new JsonObject();
        header.addProperty("msg_id", id); header.addProperty("session", session); header.addProperty("username", "private-fixture");
        header.addProperty("msg_type", type); header.addProperty("version", "5.3"); header.addProperty("date", Instant.now().toString());
        JsonObject result = new JsonObject(); result.add("header", header); result.add("parent_header", new JsonObject());
        result.add("metadata", new JsonObject()); result.add("content", content); result.addProperty("channel", "shell");
        result.add("buffers", new JsonArray()); return result;
    }
    static JsonObject notebook(String output, int count) {
        JsonObject cell = new JsonObject(); cell.addProperty("id", "p0v3-fixture"); cell.addProperty("cell_type", "code");
        cell.add("metadata", new JsonObject()); cell.addProperty("source", CODE);
        cell.add("execution_count", count == 0 ? JsonNull.INSTANCE : new JsonPrimitive(count));
        JsonArray outputs = new JsonArray();
        if (count > 0) {
            JsonObject stream = new JsonObject(); stream.addProperty("output_type", "stream"); stream.addProperty("name", "stdout");
            stream.addProperty("text", output); outputs.add(stream);
        }
        cell.add("outputs", outputs); JsonArray cells = new JsonArray(); cells.add(cell);
        JsonObject nb = new JsonObject(); nb.add("cells", cells); nb.add("metadata", object("{\"kernelspec\":{\"name\":\"python3\",\"language\":\"python\",\"display_name\":\"Python 3\"}}"));
        nb.addProperty("nbformat", 4); nb.addProperty("nbformat_minor", 5);
        JsonObject model = new JsonObject(); model.addProperty("type", "notebook"); model.addProperty("format", "json"); model.add("content", nb);
        return model;
    }
    public static void main(String[] args) {
        try { run(); }
        catch (Exception error) {
            System.err.println("Private notebook probe failed at " + phase + ": " + error.getClass().getSimpleName());
            System.exit(1);
        }
    }
    static void run() throws Exception {
        JsonObject input = object(new String(System.in.readAllBytes(), StandardCharsets.UTF_8));
        String address = input.get("address").getAsString(), file = input.get("file").getAsString();
        require(address.matches("[0-9.]+") && InetAddress.getByName(address).isSiteLocalAddress());
        require(file.matches("p0v3-[a-f0-9]{12}\\.ipynb"));
        base = "http://" + address + ":8888"; token = input.get("token").getAsString();
        require(token.matches("[a-f0-9]{64}"));
        var denied = http.send(HttpRequest.newBuilder(URI.create(base + "/api/contents")).timeout(Duration.ofSeconds(10)).GET().build(), HttpResponse.BodyHandlers.discarding());
        require(Set.of(401, 403).contains(denied.statusCode()) || (denied.statusCode() == 302 && denied.headers().firstValue("location").orElse("").startsWith("/login")));
        api("GET", "/api/status", null);
        if (input.get("mode").getAsString().equals("execute")) {
            phase = "session-create";
            api("PUT", "/api/contents/" + file, notebook("", 0));
            JsonObject sessionRequest = new JsonObject(); sessionRequest.addProperty("name", file); sessionRequest.addProperty("path", file);
            sessionRequest.addProperty("type", "notebook"); sessionRequest.add("kernel", object("{\"name\":\"python3\"}"));
            JsonObject created = api("POST", "/api/sessions", sessionRequest);
            String kernel = created.getAsJsonObject("kernel").get("id").getAsString(), session = created.get("id").getAsString();
            require(kernel.matches("[a-f0-9-]{36}") && session.matches("[a-f0-9-]{36}"));
            WebSocket socket = null;
            try {
                phase = "kernel-execution";
                String infoId = UUID.randomUUID().toString(), executeId = UUID.randomUUID().toString();
                CompletableFuture<Void> ready = new CompletableFuture<>(), idle = new CompletableFuture<>();
                CompletableFuture<Integer> reply = new CompletableFuture<>();
                StringBuilder output = new StringBuilder();
                socket = http.newWebSocketBuilder().connectTimeout(Duration.ofSeconds(20)).header("Authorization", "token " + token)
                    .buildAsync(URI.create(base.replace("http:", "ws:") + "/api/kernels/" + kernel + "/channels?session_id=" + session), new WebSocket.Listener() {
                        StringBuilder fragments = new StringBuilder();
                        public void onOpen(WebSocket ws) { ws.request(1); }
                        public CompletionStage<?> onText(WebSocket ws, CharSequence data, boolean last) {
                            fragments.append(data); require(fragments.length() <= 1048576);
                            if (last) {
                                JsonObject m = object(fragments.toString()); fragments.setLength(0);
                                JsonObject parent = m.getAsJsonObject("parent_header"), content = m.getAsJsonObject("content");
                                String id = parent.has("msg_id") ? parent.get("msg_id").getAsString() : "";
                                String type = m.getAsJsonObject("header").get("msg_type").getAsString();
                                if (id.equals(infoId) && type.equals("kernel_info_reply")) ready.complete(null);
                                if (id.equals(executeId)) {
                                    if (type.equals("stream") && content.get("name").getAsString().equals("stdout")) output.append(content.get("text").getAsString());
                                    if (type.equals("execute_reply")) {
                                        if (content.get("status").getAsString().equals("ok")) reply.complete(content.get("execution_count").getAsInt());
                                        else reply.completeExceptionally(new IllegalStateException("Kernel execution error"));
                                    }
                                    if (type.equals("status") && content.get("execution_state").getAsString().equals("idle")) idle.complete(null);
                                }
                            }
                            ws.request(1); return null;
                        }
                        public void onError(WebSocket ws, Throwable error) { ready.completeExceptionally(error); reply.completeExceptionally(error); idle.completeExceptionally(error); }
                    }).get(30, TimeUnit.SECONDS);
                socket.sendText(message("kernel_info_request", infoId, session, new JsonObject()).toString(), true).join();
                ready.get(60, TimeUnit.SECONDS);
                JsonObject execution = object("{\"silent\":false,\"store_history\":true,\"user_expressions\":{},\"allow_stdin\":false,\"stop_on_error\":true}");
                execution.addProperty("code", CODE);
                socket.sendText(message("execute_request", executeId, session, execution).toString(), true).join();
                int count = reply.get(60, TimeUnit.SECONDS); idle.get(60, TimeUnit.SECONDS);
                require(output.toString().equals("55\n"));
                phase = "save-real-output";
                api("PUT", "/api/contents/" + file, notebook(output.toString(), count));
            } finally {
                if (socket != null) socket.abort();
                api("DELETE", "/api/sessions/" + session, null);
            }
        }
        phase = "saved-notebook-readback";
        JsonObject cell = api("GET", "/api/contents/" + file, null).getAsJsonObject("content").getAsJsonArray("cells").get(0).getAsJsonObject();
        require(cell.get("source").getAsString().equals(CODE));
        require(cell.get("execution_count").getAsInt() > 0);
        require(cell.getAsJsonArray("outputs").get(0).getAsJsonObject().get("text").getAsString().equals("55\n"));
        System.out.println("{\"unauthenticatedAccessDenied\":true,\"savedExecutionOutputVerified\":true,\"fullStackAcceptance\":false}");
    }
}
