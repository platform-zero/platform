package net.datamancy.platform

import kotlinx.serialization.json.*

/** Source-only P0SITE template. The packaged adapter output supplies the reviewed
 * policy shape, not a site, actors, credentials, or proof of a running service. */
internal object GuestIngressInputs {
    private const val config = "caddy.json"
    private const val authDial = "auth-gateway:4180"
    private const val financeDial = "firefly-native-api:8081"
    private const val subject = "X-Webservices-SSO-Subject"
    private const val groups = "Remote-Groups"
    private const val internalToken = "{{p0:hex:bookstack-internal}}"

    fun forSelection(fragments: List<GraphFragment>): Map<String, String> {
        val caddy = fragments.singleOrNull { it.product == "caddy" }
        if (caddy == null) {
            require(fragments.none { it.product == "caddy" }) { "Duplicate Caddy fragments" }
            return emptyMap()
        }
        require(caddy.id == "private-caddy" && caddy.revision == 3 &&
            caddy.inputs.singleOrNull { it.name == config } ==
            FragmentInput(config, "caddy", FragmentInputPurpose.RUNTIME, listOf("caddy"))) {
            "Only private-caddy r3 declares this guest ingress input"
        }
        val ingress = caddy.processes.single()
        require(ingress.id == "caddy" && !ingress.oneShot && ingress.artifact == "caddy" &&
            ingress.entrypoint == "/usr/bin/caddy" && ingress.command == listOf("run", "--config", "/run/secrets/$config") &&
            RuntimeFile(config, "/run/secrets/$config") in ingress.files) {
            "Guest ingress must start with its selected site config, not an independent resume source"
        }
        CanonicalGuestCompiler.validateClosure(fragments)
        val (manifest, source) = CanonicalGraphCaddyfile.guestPolicyTemplate()
        val refs = manifest.fragments.toSet()
        val selected = fragments.associateBy { it.product }
        fun requirePeer(owner: String, id: String, network: String, port: Int, tls: Boolean) {
            val fragment = selected[owner]
            val peer = fragment?.processes?.singleOrNull { it.id == id }
            require(fragment != null && CanonicalSharedFragmentRef(fragment.id, fragment.revision) in refs &&
                peer != null && !peer.oneShot && network.endsWith("-web") && network in fragment.webNetworks &&
                network in peer.networks && (peer.readinessHttpPort == port || tls && port == 8443 ||
                    id == "opensearch" && port == 9200 || id == "ntfy" && port == 8080 &&
                    peer.command == listOf("serve", "--config=/run/secrets/ntfy.yml") &&
                    RuntimeFile("ntfy-config.yml", "/run/secrets/ntfy.yml") in peer.files)) {
                "Guest ingress has no selected $owner daemon for $id:$port on $network"
            }
        }

        val reference = requireNotNull(manifest.integratedReference)
        val declarations = reference.modules.flatMap { module -> module.privateRoutes.map { module.id to it } }
        val labels = declarations.map { it.second.label }
        require(labels.distinct().size == labels.size && labels.containsAll(reference.routes.map { it.label }))
        val active = declarations.filter { (owner, route) -> when {
            route.policy == "REDIRECT" -> owner in selected && "portal" in selected
            route.policy in setOf("CONTROL", "FOLDED") -> true // retained explicit denial, no upstream
            else -> owner in selected
        } }
        val byHost = active.groupBy { it.second.host }.mapValues { (_, routes) ->
            val (owner, first) = routes.first()
            require(routes.all { (product, route) ->
                owner == product && route.copy(label = first.label, aliasOf = first.aliasOf) == first
            }) { "Conflicting guest ingress aliases at ${first.host}" }
            if (first.process != null) requirePeer(owner, first.process, requireNotNull(first.network),
                requireNotNull(first.port), first.tlsName != null)
            first
        }
        if (byHost.values.any { it.special == "finance" }) {
            requirePeer("firefly-iii", "firefly-native-api", "firefly-web", 8081, false)
        }

        val apps = source.obj("apps")
        val http = apps.obj("http")
        val server = http.obj("servers").values.single().jsonObject
        require(server.getValue("listen") == strings(":443") && source.obj("admin").getValue("listen") ==
            JsonPrimitive("127.0.0.1:2019"))
        val originalHosts = mutableSetOf<String>()
        val routes = server.getValue("routes").jsonArray.mapNotNull { original ->
            val shape = original.jsonObject
            val name = shape.getValue("match").jsonArray.single().jsonObject.getValue("host").jsonArray.single().jsonPrimitive.content
            require(originalHosts.add(name))
            val declaration = byHost[name] ?: return@mapNotNull null
            val route = GuestIngressWiring.guestEndpoint(declaration)
            val dial = route.process?.let { "$it:${route.port}" }
            val issuerHost = host(name).takeIf { dial == "keycloak:8443" }
            val base = rebase(shape, issuerHost).jsonObject
            val guestShape = if (route != declaration) {
                requirePeer("searxng", requireNotNull(route.process), requireNotNull(route.network), requireNotNull(route.port), true)
                searchServingRoute(base, declaration, route)
            } else base
            val replacement = when (route.special) {
                // There is no host controller, broker socket, or operator callback.
                // Do not deny the auth gateway or any selected application.
                "controller", "agent-api", "onboarding" -> {
                    require(dial == null && route.policy == "CONTROL")
                    listOf(respond(503))
                }
                "qbittorrent-native" -> {
                    require(route.policy == "NATIVE")
                    qbittorrent(requireNotNull(dial))
                }
                "bookstack-api" -> {
                    require(route.policy == "NATIVE")
                    bookstack(requireNotNull(dial))
                }
                "ntfy" -> {
                    require(route.policy == "GROUP")
                    ntfy(requireNotNull(dial), requireNotNull(route.groups), host(name))
                }
                "ntfy-native" -> {
                    require(route.policy == "NATIVE")
                    // The native token/Basic paths still authorize at ntfy itself.
                    listOf(rule(null, requestHeaders(obj("delete" to strings("Cookie"))))) + guestShape.handlers()
                }
                else -> null
            }
            val result = if (replacement != null) guestShape.with("handle", JsonArray(listOf(subroute(replacement))))
                else guestShape
            val upstreams = descendants(result).filter { it["handler"] == JsonPrimitive("reverse_proxy") }
                .flatMap { it.getValue("upstreams").jsonArray.asSequence() }
                .map { it.jsonObject.getValue("dial").jsonPrimitive.content }.toSet()
            val permitted = listOfNotNull(dial, authDial.takeIf { route.policy in setOf("AUTH", "GROUP") },
                financeDial.takeIf { route.special == "finance" }).toSet()
            require(upstreams == permitted) { "Adapted upstreams differ from the selected peer policy for $name" }
            result
        }
        require(originalHosts == declarations.map { it.second.host }.toSet()) { "Adapter hosts differ from the canonical module-owned policy" }
        val tls = rebase(apps.obj("tls")).jsonObject
        val automation = tls.obj("automation")
        val (issuedLocally, mounted) = automation.getValue("policies").jsonArray.map { it.jsonObject }
            .partition { it["issuers"] == JsonArray(listOf(obj("module" to JsonPrimitive("internal")))) }
        val activeHosts = byHost.keys.map(::host).map(::JsonPrimitive).toSet()
        val mountedHosts = JsonArray(mounted.single().getValue("subjects").jsonArray.filter { it in activeHosts })
        val local = issuedLocally.single()
        val internalHosts = local.getValue("subjects").jsonArray.filter { it in activeHosts }
        require((mountedHosts + internalHosts).toSet() == activeHosts)
        val wiki = selected["wikijs"]?.let { f ->
            val endpoint = f.processes.single { it.id == "wikijs" }
            require(GuestWiki.selected(f) && !endpoint.oneShot && "wikijs-web" in f.webNetworks &&
                "wikijs-web" in endpoint.networks && "wikijs-web" in f.providerNetworks["caddy"].orEmpty() &&
                endpoint.readinessHttpPort == 3000 && endpoint.readinessHttpPath == "/healthz")
            // The setup wizard runs only inside a separate bootstrap namespace. Also deny its write route at ingress.
            val tlsTransport = obj("protocol" to JsonPrimitive("http"), "tls" to obj("server_name" to JsonPrimitive("wikijs"),
                "ca" to obj("provider" to JsonPrimitive("file"), "pem_files" to strings("/run/secrets/wikijs-ca.pem"))))
            val serving = proxy("wikijs:3443", obj("set" to obj("Host" to strings(GuestWiki.host)))).with("transport", tlsTransport)
            rule(obj("host" to strings(GuestWiki.host)), subroute(listOf(
                rule(obj("path" to strings("/finalize")), response(403)), rule(null, strip(), serving))))
                .with("terminal", JsonPrimitive(true))
        }
        val policies = rebase(server.getValue("tls_connection_policies")).jsonArray.filter { p ->
            val sni = p.jsonObject["match"]?.jsonObject?.getValue("sni")?.jsonArray
            sni == null || sni.single() in mountedHosts
        }
        val tags = policies.flatMap { it.jsonObject["certificate_selection"]?.jsonObject?.getValue("any_tag")?.jsonArray.orEmpty() }.toSet()
        val certs = tls.obj("certificates")
        val leaves = certs.getValue("load_files").jsonArray.filter { it.jsonObject.getValue("tags").jsonArray.single() in tags }
        val localHosts = internalHosts + listOfNotNull(wiki?.let { JsonPrimitive(GuestWiki.host) })
        val guestTls = tls.with("certificates", certs.with("load_files", JsonArray(leaves))).with("automation",
            automation.with("policies", JsonArray(listOf(local.with("subjects", JsonArray(localHosts))))))
        // The mounted leaves must match their SANs: never fall back to issuance for them.
        val autoHttps = server.obj("automatic_https").with("skip_certificates", mountedHosts)
        val guestServer = rebase(JsonObject(server - "routes")).jsonObject
            .with("tls_connection_policies", JsonArray(policies))
            .with("routes", JsonArray(routes + listOfNotNull(wiki) + respond(404))).with("automatic_https", autoHttps)
        // Namespace-only 443 and loopback admin. Publication is not part of this input.
        val guestHttp = http.with("servers", obj("srv0" to guestServer))
        val pki = obj("certificate_authorities" to obj("local" to obj("install_trust" to JsonPrimitive(false))))
        val guest = source.with("apps", apps.with("http", guestHttp).with("tls", guestTls).with("pki", pki))
        val text = guest.toString() + "\n"
        require("datamancy.net" !in text && "/run/p0-control" !in text && "android-test-runner" !in text)
        return mapOf(config to text)
    }

    /** Explicit roster alternatives: keep every TLS/proxy/subject guard and every other host intact. */
    fun ntfyRoster(base: String): String = scopedRoster(base, "ntfy.p0.home.arpa", "admins|operators", "ntfy_permitted", "ntfyweb")

    fun grafanaRoster(base: String): String = scopedRoster(base, "grafana.p0.home.arpa", "admins|operators", "permitted", "grafana-web")

    fun erpRoster(base: String): String = scopedRoster(base, "erp.p0.home.arpa", "admins|operators", "permitted", "erp-web")

    fun filesRoster(base: String): String = scopedRoster(base, "files.p0.home.arpa", "admins|operators|users", "permitted", "files-web")

    internal const val hubProof = "{{p0:hex:hub-roster-edge-proof}}"

    fun hubRoster(base: String): String = scopedRoster(base, "notebooks.p0.home.arpa", "admins|operators|developers",
        "permitted", "notebooks-web") { group ->
        val plain = group.handlers()
        val upstream = plain.single().getValue("handle").jsonArray.single().jsonObject
        require(upstream["handler"] == JsonPrimitive("reverse_proxy") && "headers" !in upstream &&
            upstream["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive("hub:8443")))) && "transport" in upstream)
        val stamped = upstream.with("headers", obj("request" to obj("set" to obj("X-Trusted-Proxy-Secret" to strings(hubProof)))))
        val post = rule(obj("method" to strings("POST"), "path" to strings("/hub/login")), stamped)
            .with("terminal", JsonPrimitive(true))
        group.with("handle", JsonArray(listOf(subroute(listOf(post) + plain))))
    }.also { require(it.split(hubProof).size == 2) { "Expected exactly one Hub login proxy stamp" } }

    private fun scopedRoster(base: String, host: String, ordinary: String, matcher: String, group: String,
        scope: ((JsonObject) -> JsonObject)? = null): String {
        val original = Json.parseToJsonElement(base).jsonObject
        require(descendants(original).none { it["header_regexp"]?.jsonObject?.get(groups)?.toString()?.contains(group) == true })
        val apps = original.obj("apps"); val http = apps.obj("http"); val servers = http.obj("servers")
        val server = servers.obj("srv0"); val routes = server.getValue("routes").jsonArray
        val files = routes.single { it.jsonObject["match"] == JsonArray(listOf(obj("host" to strings(host)))) }
        val pattern = CanonicalGraphCaddyfile.groupPattern(ordinary)
        val old = obj(groups to regexp(matcher, pattern), subject to regexp(matcher, CanonicalGraphCaddyfile.subjectPattern))
        require(descendants(files).count { it["header_regexp"] == old } == 1)
        val alternative = old.with(groups, regexp(matcher, pattern.replace("($ordinary)", "($ordinary|$group)")))
        fun change(v: JsonElement): JsonElement = when (v) {
            is JsonObject -> {
                val next = JsonObject(v.mapValues { (k, x) -> if (k == "header_regexp" && x == old) alternative else change(x) })
                if (scope != null && v["match"] == JsonArray(listOf(obj("header_regexp" to old)))) scope(next) else next
            }
            is JsonArray -> JsonArray(v.map(::change))
            else -> v
        }
        val next = server.with("routes", JsonArray(routes.map { if (it === files) change(it) else it }))
        return original.with("apps", apps.with("http", http.with("servers", servers.with("srv0", next)))).toString() + "\n"
    }

    private fun searchServingRoute(base: JsonObject, source: CanonicalIngressRoute, route: CanonicalIngressRoute): JsonObject {
        // Change exactly the final proxy. Never replace the surrounding header strip,
        // forward_auth, subject/group matcher, 403 fallback, or browser-facing certificate.
        val original = proxy("${source.process}:${source.port}")
        require(descendants(base).count { it == original } == 1 && route.special == "websearch")
        val tls = obj("server_name" to JsonPrimitive(requireNotNull(route.tlsName)), "ca" to obj(
            "provider" to JsonPrimitive("file"), "pem_files" to strings("/run/secrets/${requireNotNull(route.caInput)}")))
        val serving = proxy("${route.process}:${route.port}", request = obj("set" to obj("Host" to strings(host(route.host)))))
            .with("transport", obj("protocol" to JsonPrimitive("http"), "tls" to tls))
        fun replace(value: JsonElement): JsonElement = when (value) {
            original -> serving
            is JsonObject -> JsonObject(value.mapValues { replace(it.value) })
            is JsonArray -> JsonArray(value.map(::replace))
            else -> value
        }
        return replace(base).jsonObject
    }

    private fun qbittorrent(dial: String): List<JsonObject> {
        val account = obj("username" to JsonPrimitive("{{p0:policy:owner-login}}"),
            "password" to JsonPrimitive("{{p0:bcrypt:qbt-native}}"))
        val basic = obj("accounts" to JsonArray(listOf(account)),
            "hash" to obj("algorithm" to JsonPrimitive("bcrypt")), "hash_cache" to obj())
        val authenticate = handler("authentication", "providers" to obj("http_basic" to basic))
        // qBittorrent 5.3 also accepts Basic auth. Consume the edge credential here so
        // upstream requests still need the native form login and its revocable session.
        return listOf(rule(obj("path" to strings("/api/v2/*")), strip(), authenticate,
            proxy(dial, request = obj("delete" to strings("Authorization")))), respond(404))
    }

    private fun bookstack(dial: String): List<JsonObject> {
        val path = obj("path" to strings("/api", "/api/*"))
        val granted = path.with("header", obj("X-Internal-Token" to strings(internalToken)))
        val credential = "Token p0v3-{{p0:hex32:bookstack-api-id}}:{{p0:hex:bookstack-api-secret}}"
        return listOf(rule(granted, strip("X-Internal-Token", "Authorization"),
            proxy(dial, request = obj("set" to obj("Authorization" to strings(credential))))),
            rule(path, response(403)), respond(404))
    }

    private fun ntfy(dial: String, permittedGroups: String, ntfyHost: String): List<JsonObject> {
        val entry = obj("method" to strings("GET"), "path" to strings("/"),
            "not" to JsonArray(listOf(obj("header" to obj("Authorization" to strings("*"))))))
        val start = "https://${host("keycloak-auth.datamancy.net")}/oauth2/start?rd=" +
            java.net.URLEncoder.encode("https://$ntfyHost/", Charsets.UTF_8)
        fun copyHeader(from: String, to: String): List<JsonObject> {
            val placeholder = "{http.reverse_proxy.header.$from}"
            return listOf(rule(null, requestHeaders(obj("delete" to strings(to)))),
                rule(obj("not" to JsonArray(listOf(obj("vars" to obj(placeholder to strings("")))))),
                    requestHeaders(obj("set" to obj(to to strings(placeholder))))))
        }
        fun authResponse(status: List<Int>, routes: List<JsonObject>) = obj(
            "match" to obj("status_code" to JsonArray(status.map(::JsonPrimitive))), "routes" to JsonArray(routes))
        val gate = proxy(authDial, request = obj("delete" to strings("Authorization"), "set" to obj(
            "X-Forwarded-Method" to strings("{http.request.method}"), "X-Forwarded-Uri" to strings("{http.request.uri}"))))
            .with("rewrite", obj("method" to JsonPrimitive("GET"), "uri" to JsonPrimitive("/oauth2/auth")))
            .with("handle_response", JsonArray(listOf(
                authResponse(listOf(2), listOf(rule(null, handler("vars"))) +
                    copyHeader("X-Auth-Request-Groups", groups) + copyHeader("X-Auth-Request-User", subject)),
                authResponse(listOf(401, 403), listOf(rule(entry, response(302, obj("Location" to strings(start)))), respond(401))))))
        val permitted = obj("header_regexp" to obj(groups to regexp("ntfy_permitted", CanonicalGraphCaddyfile.groupPattern(permittedGroups)),
            subject to regexp("ntfy_permitted", CanonicalGraphCaddyfile.subjectPattern)))
        val poll = obj("method" to strings("GET"),
            "path_regexp" to regexp("ntfy_poll", CanonicalGraphCaddyfile.ntfyPollPath),
            "header_regexp" to obj("Authorization" to regexp("ntfy_poll", CanonicalGraphCaddyfile.ntfyPollAuthorization)))
        val security = handler("headers", "response" to obj("set" to obj(
            "Referrer-Policy" to strings("no-referrer"), "Cache-Control" to strings("no-store"),
            "X-Content-Type-Options" to strings("nosniff"),
            "Content-Security-Policy" to strings("default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"))))
        fun asset(path: String, type: String, body: String) = rule(obj("method" to strings("GET"), "path" to strings(path)),
            response(200, obj("Content-Type" to strings(type)), body))
        return listOf(rule(null, strip(), security),
            rule(obj("query" to obj("auth" to strings("*"))), response(403)),
            rule(obj("query" to obj("authorization" to strings("*"))), response(403)),
            rule(obj("header" to obj("Upgrade" to strings("*"))), response(403)),
            rule(null, gate), rule(permitted, subroute(listOf(
                rule(null, strip("Cookie")),
                asset("/", "text/html; charset=utf-8", CanonicalFreshNtfySource.browserPage),
                asset("/p0-ntfy-client.js", "text/javascript; charset=utf-8", CanonicalFreshNtfySource.browserScript),
                rule(poll, proxy(dial, request = obj("set" to obj("X-Poll" to strings("1"))))), respond(403)))),
            respond(403))
    }

    private fun host(name: String) = CanonicalGraphCaddyfile.guestHost(name)
    // Only rebase the byte-verified adapter tree; never rewrite arbitrary site values.
    private fun rebase(value: JsonElement, issuerHost: String? = null): JsonElement = when (value) {
        is JsonObject -> {
            val fields = value.mapValues { rebase(it.value, issuerHost) }.toMutableMap()
            if (issuerHost != null && fields["handler"] == JsonPrimitive("reverse_proxy")) {
                require(fields["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive("keycloak:8443")))))
                // Preserve the issuer's HTTP authority for Keycloak's origin check. The
                // separate HTTPS transport still verifies the private upstream as keycloak.
                val headers = fields["headers"]?.jsonObject ?: obj()
                val request = headers["request"]?.jsonObject ?: obj()
                val set = request["set"]?.jsonObject ?: obj()
                require(set.keys.none { it.equals("Host", ignoreCase = true) })
                fields["headers"] = headers.with("request", request.with("set", set.with("Host", strings(issuerHost))))
            }
            val trustedFiles = fields["root_ca_pem_files"]
            if (trustedFiles == null) JsonObject(fields) else {
                require("ca" !in fields && "insecure_skip_verify" !in fields)
                JsonObject(fields - "root_ca_pem_files" + ("ca" to obj("provider" to JsonPrimitive("file"),
                    "pem_files" to trustedFiles)))
            }
        }
        is JsonArray -> JsonArray(value.map { rebase(it, issuerHost) })
        is JsonPrimitive -> if (value.isString) JsonPrimitive(value.content.replace("datamancy.net", GuestIdentitySiteInputs.ZONE)) else value
    }
    private fun descendants(value: JsonElement): Sequence<JsonObject> = when (value) {
        is JsonObject -> sequenceOf(value) + value.values.asSequence().flatMap(::descendants)
        is JsonArray -> value.asSequence().flatMap(::descendants)
        else -> emptySequence()
    }
    private fun JsonObject.obj(key: String) = getValue(key).jsonObject
    private fun JsonObject.with(key: String, value: JsonElement) = JsonObject(this + (key to value))
    private fun obj(vararg fields: Pair<String, JsonElement>) = JsonObject(mapOf(*fields))
    private fun strings(vararg values: String) = JsonArray(values.map(::JsonPrimitive))
    private fun handler(name: String, vararg fields: Pair<String, JsonElement>) = obj("handler" to JsonPrimitive(name), *fields)
    private fun regexp(name: String, value: String) = obj("name" to JsonPrimitive(name), "pattern" to JsonPrimitive(value))
    private fun rule(match: JsonObject?, vararg handle: JsonObject): JsonObject {
        val route = obj("handle" to JsonArray(handle.toList()))
        return if (match == null) route else route.with("match", JsonArray(listOf(match)))
    }
    private fun subroute(routes: List<JsonObject>) = handler("subroute", "routes" to JsonArray(routes))
    private fun JsonObject.handlers() = getValue("handle").jsonArray.single().jsonObject.getValue("routes").jsonArray.map { it.jsonObject }
    private fun response(code: Int, headers: JsonObject = obj(), body: String? = null): JsonObject {
        val common = handler("static_response", "status_code" to JsonPrimitive(code))
        val withHeaders = if (headers.isEmpty()) common else common.with("headers", headers)
        return if (body == null) withHeaders else withHeaders.with("body", JsonPrimitive(body))
    }
    private fun respond(code: Int) = rule(null, response(code))
    private fun requestHeaders(request: JsonObject) = handler("headers", "request" to request)
    private fun strip(vararg extra: String) = requestHeaders(obj("delete" to
        strings(*(CanonicalGraphCaddyfile.strippedIdentityHeaders + extra).toTypedArray())))
    private fun proxy(dial: String, request: JsonObject): JsonObject = proxy(dial).with("headers", obj("request" to request))
    private fun proxy(dial: String) = handler("reverse_proxy", "upstreams" to JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))))
}
