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

    fun forSelection(fragments: List<GraphFragment>, auth: GuestAuthGraph.Plan? = null,
                     grafanaTokens: Boolean = false, financeTokens: Boolean = false): Map<String, String> {
        require(!financeTokens || (((!grafanaTokens && auth?.mode == GuestAuthGraph.Mode.direct) || auth?.workplace == true) &&
            fragments.any { it.product == "firefly-iii" && it.revision == 5 }))
        require(!grafanaTokens || ((auth?.mode == GuestAuthGraph.Mode.direct || auth?.workplace == true) && auth.report.routeLabels["grafana"] == "native"))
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
        val attachments = GuestNetworks.validateClosure(fragments)
        val (manifest, source) = CanonicalGraphCaddyfile.guestPolicyTemplate()
        val refs = manifest.fragments.toSet()
        val selected = fragments.associateBy { it.product }
        fun requirePeer(owner: String, id: String, network: String, port: Int, tls: Boolean) {
            val fragment = selected[owner]
            val peer = fragment?.processes?.singleOrNull { it.id == id }
            require(fragment != null && GuestIngressWiring.ingressRef(fragment) in refs &&
                peer != null && !peer.oneShot && network.endsWith("-web") && network in fragment.webNetworks &&
                network in peer.networks && (peer.readinessHttpPort == port || tls && port == 8443 ||
                    id == "opensearch" && port == 9200 || id == "ntfy" && port == 8080 &&
                    peer.command == listOf("serve", "--config=/run/secrets/ntfy.yml") &&
                    RuntimeFile("ntfy-config.yml", "/run/secrets/ntfy.yml") in peer.files)) {
                "Guest ingress has no selected $owner daemon for $id:$port on $network"
            }
        }

        val reference = requireNotNull(manifest.integratedReference)
        val declarations = reference.modules.flatMap { module -> module.privateRoutes.map { module.id to (auth?.endpoint(it) ?: it) } }
        val labels = declarations.map { it.second.label }
        require(labels.distinct().size == labels.size && labels.containsAll(reference.routes.map { it.label }))
        val gates = auth?.gates.orEmpty()
        val hosts = declarations.map { it.second.host }.toSet()
        require(gates.distinctBy { it.owner }.size == gates.size)
        for (gate in gates) {
            gate.verify(fragments, requireNotNull(auth))
            require(gate.owner !in labels && gate.route.host !in hosts && gate.route.network in ingress.networks)
            val network = requireNotNull(gate.route.network)
            val daemon = requireNotNull(gate.route.process)
            require(GuestEndpoint(gate.owner, daemon, network) in caddy.existingEndpoints.orEmpty())
            val peers = fragments.flatMap { it.processes }.filter { network in it.networks || network in attachments[it.id].orEmpty() }
            require(peers.map { it.id }.toSet() == setOf(ingress.id, daemon)) { "Unexpected guest gate peer" }
        }
        auth?.verifyLabels(declarations + gates.map { it.owner to it.route })
        val active = declarations.filter { (owner, route) -> when {
            auth != null -> owner in selected && auth.permits(route)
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
        if (byHost.values.any { it.special in setOf("finance", "finance-direct") }) {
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
            val authority = dial?.takeIf { it in setOf("keycloak:8443", "groupware:8443", "onlyoffice-front:8443", "social:8443") }?.let { it to host(name) }
            val base = rebase(shape, authority).jsonObject
            val guestShape = if (route != declaration) {
                requirePeer("searxng", requireNotNull(route.process), requireNotNull(route.network), requireNotNull(route.port), true)
                searchServingRoute(base, declaration, route)
            } else when {
                route.special in setOf("finance", "finance-importer") -> {
                    val generated = auth?.mode == GuestAuthGraph.Mode.sso
                    val ledger = route.special == "finance"
                    val serving = if (ledger) financeBrowserRequests(base, generated) else base
                    if (generated) financeLogout(serving, ledger) else serving
                }
                host(name) == "donetick.p0.home.arpa" -> {
                    require(route.policy == "GROUP" && dial == "donetick:2021")
                    choreBrowserSession(base)
                }
                else -> base
            }
            val replacement = when (route.special) {
                // There is no host controller, broker socket, or operator callback.
                // Do not deny the auth gateway or any selected application.
                "controller", "agent-api", "onboarding" -> {
                    require(dial == null && route.policy == "CONTROL")
                    listOf(respond(503))
                }
                "finance-direct", "finance-importer-direct" -> {
                    require((auth?.mode == GuestAuthGraph.Mode.direct || auth?.workplace == true) && route.policy == "APP" && dial == "${route.label}:8080")
                    val ledger = route.special == "finance-direct"
                    val deny = if (ledger) listOf("/register", "/register/*", "/password/*", "/forgot-password", "/reset-password*",
                        "/oauth/clients*", "/oauth/personal-access-tokens*", "/api/v1/cron*") else emptyList()
                    buildList {
                        if (ledger && financeTokens) {
                            // Stock personal-token management uses a local browser session and Laravel CSRF.
                            // Keep client registration, importer credentials and every other OAuth path unchanged.
                            val personal = "/oauth/personal-access-tokens"
                            val web = proxy(requireNotNull(dial))
                            val clean = strip("Authorization", "X-HTTP-Method-Override")
                            add(rule(obj("path" to strings(personal), "method" to strings("GET")), clean, web))
                            val sameOrigin = obj("Origin" to strings("https://firefly.${GuestIdentitySiteInputs.ZONE}"))
                            add(rule(obj("path" to strings(personal), "method" to strings("POST"), "header" to sameOrigin), clean, web))
                            add(rule(obj("path_regexp" to regexp("personal_delete", "^$personal/[A-Za-z0-9-]{1,128}$"),
                                "method" to strings("DELETE"), "header" to sameOrigin), clean, web))
                        }
                        add(rule(obj("path" to strings(*(deny + listOf("/sso/*", "/oauth2/*")).toTypedArray())), response(403)))
                        if (ledger) add(rule(financeNativeMatch(orderedPreferences = true), strip("Cookie"), proxy(financeDial)))
                        add(rule(null, strip("Authorization"), proxy(requireNotNull(dial))))
                    }
                }
                "media-oidc" -> {
                    require(auth?.mode == GuestAuthGraph.Mode.sso && route.policy == "APP" && dial == "jellyfin:8096")
                    // Quick Connect's own initiate/poll/redeem endpoints remain native. The
                    // startup wizard and the two password sign-in APIs do not exist at this edge.
                    listOf(rule(obj("path_regexp" to regexp("media_native", "(?i)^/(?:startup(?:/|$)|users/(?:authenticatebyname|[^/]+/authenticate|forgotpassword)(?:/|$))")), response(403)),
                        rule(null, strip(), proxy(requireNotNull(dial))))
                }
                "social-oidc" -> {
                    require(auth?.mode == GuestAuthGraph.Mode.sso && route.policy == "APP" && dial == "social:8443")
                    val serving = descendants(base).single { it["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))) }
                    require(serving.obj("transport").obj("tls").getValue("server_name") == JsonPrimitive("social"))
                    listOf(rule(obj("method" to strings("POST"), "path_regexp" to regexp("nativeSocial", "(?i)^/auth/sign_in/?$")), response(403)),
                        rule(obj("path" to strings("/auth/password*", "/auth/sign_up*")), response(403)), rule(null, strip(), serving))
                }
                "home-oidc" -> {
                    require(auth?.mode == GuestAuthGraph.Mode.sso && route.policy == "APP" && dial == "homeassistant:8123")
                    // Owner creation is offline only. Stock Companion uses the provider's
                    // device confirmation flow before Core issues the app's own session.
                    listOf(rule(obj("path" to strings("/api/onboarding/users", "/api/onboarding/users/")), response(403)),
                        rule(null, strip(), proxy(requireNotNull(dial))))
                }
                "grafana-oidc" -> {
                    require(auth?.mode == GuestAuthGraph.Mode.sso && route.policy == "APP" && dial == "grafana:3000")
                    listOf(rule(obj("method" to strings("POST"), "path" to strings("/login", "/login/")), response(403)),
                        rule(null, strip("Authorization"), proxy(requireNotNull(dial))))
                }
                "grafana-direct" -> {
                    require((auth?.mode == GuestAuthGraph.Mode.direct || auth?.workplace == true) && route.policy == "APP" && dial == "grafana:3000")
                    val fallback = rule(null, strip("Authorization"), proxy(requireNotNull(dial)))
                    if (!grafanaTokens) listOf(fallback) else {
                        // Only Grafana authenticates these tokens. Do not forward a browser cookie,
                        // Basic credential, or identity headers on the native API route.
                        fun api(verb: String, vararg paths: String) = rule(obj("method" to strings(verb),
                            "path" to strings(*paths), "header_regexp" to obj("Authorization" to
                                regexp("dashboard_token", "^Bearer glsa_[A-Za-z0-9_-]{20,256}$"))),
                            strip("Cookie", "X-HTTP-Method-Override"), proxy("grafana:3000"))
                        listOf(api("GET", "/api/search", "/api/dashboards/uid/*"),
                            api("POST", "/api/dashboards/db", "/api/ds/query"), fallback)
                    }
                }
                "hub-direct", "hub-oidc" -> {
                    require(auth?.mode == (if (route.special == "hub-oidc") GuestAuthGraph.Mode.sso else GuestAuthGraph.Mode.direct) && route.policy == "APP" && dial == "hub:8443")
                    val serving = descendants(base).filter { it["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))) }.distinct().single()
                    require(serving.obj("transport").obj("tls").getValue("server_name") == JsonPrimitive("hub"))
                    buildList {
                        if (route.special == "hub-oidc") add(rule(obj("method" to strings("POST"), "path" to strings("/hub/login", "/hub/login/")), response(403)))
                        add(rule(null, strip(), serving))
                    }
                }
                "seafile-direct", "seafile-oidc" -> {
                    require(route.policy == "APP" && dial == "seafile-files:8443" && auth?.mode == (if (route.special == "seafile-oidc") GuestAuthGraph.Mode.sso else GuestAuthGraph.Mode.direct))
                    val serving = descendants(base).filter { it["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))) }.distinct().single()
                    require(serving.obj("transport").obj("tls").getValue("server_name") == JsonPrimitive("seafile-files"))
                    buildList {
                        if (route.special == "seafile-oidc") {
                            add(rule(obj("method" to strings("POST"),"path" to strings("/accounts/login", "/accounts/login/", "/api2/auth-token", "/api2/auth-token/")),response(403)))
                        }
                        add(rule(null, strip(), serving))
                    }
                }
                "erpnext-direct" -> {
                    require(route.policy == "APP" && dial == "erp:8443" && auth?.mode == GuestAuthGraph.Mode.direct)
                    // Keep the reviewed ERP frontend and its verified private TLS transport.
                    val serving = descendants(base).single { it["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))) }
                    require(serving.obj("transport").obj("tls").getValue("server_name") == JsonPrimitive("erp"))
                    listOf(rule(null, strip(), serving))
                }
                "sogo-oidc" -> {
                    require(auth?.mode == GuestAuthGraph.Mode.sso && route.policy == "APP" && dial == "groupware:8443")
                    requirePeer("sogo", GuestGroupwareAuth.adapter, GuestGroupwareAuth.front, 4182, false)
                    val serving = descendants(base).filter { it["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))) }.distinct().single()
                    require(serving.obj("transport").obj("tls").getValue("server_name") == JsonPrimitive("groupware"))
                    val entry = obj("method" to strings("GET"), "path" to strings("/", "/SOGo", "/SOGo/"))
                    val page = "<!doctype html><html lang=en><meta charset=utf-8><title>Private groupware</title>" +
                        "<h1>Private groupware</h1><a href=\"${GuestGroupwareAuth.start}\">Sign in with Keycloak</a></html>"
                    listOf(rule(obj("path" to strings(GuestGroupwareAuth.start, GuestGroupwareAuth.callback)), strip("Authorization"), proxy(GuestGroupwareAuth.dial)),
                        rule(obj("path" to strings("/SOGo/connect*", "/p0/groupware/*")),response(403)),
                        rule(entry,handler("static_response","status_code" to JsonPrimitive(200),"body" to JsonPrimitive(page),
                            "headers" to obj("Content-Type" to strings("text/html; charset=utf-8"),"Cache-Control" to strings("no-store"),
                                "Content-Security-Policy" to strings("default-src 'none'; frame-ancestors 'none'; base-uri 'none'")))),
                        rule(null,strip("Authorization"),serving))
                }
                "qbittorrent-oidc" -> {
                    require(auth?.mode == GuestAuthGraph.Mode.sso && route.policy == "APP" && dial == "qbittorrent:8080")
                    requirePeer("qbittorrent", GuestTransferAuth.adapter, GuestTransferAuth.frontNetwork, 4182, false)
                    val entry = obj("method" to strings("GET"), "path" to strings("/"), "not" to JsonArray(listOf(
                        obj("header_regexp" to obj("Cookie" to regexp("qbt_sid", "(?:^|;[ ]*)QBT_SID[^=;]*="))))))
                    val page = "<!doctype html><html lang=en><meta charset=utf-8><title>Private transfer</title>" +
                        "<h1>Private transfer</h1><a href=\"${GuestTransferAuth.start}\">Sign in with Keycloak</a></html>"
                    listOf(rule(obj("path" to strings(GuestTransferAuth.start, GuestTransferAuth.callback)), strip("Authorization"), proxy(GuestTransferAuth.dial)),
                        rule(obj("path" to strings("/api/v2/auth/login*", "/p0/qbt/*")), response(403)),
                        rule(entry, handler("static_response", "status_code" to JsonPrimitive(200), "body" to JsonPrimitive(page),
                            "headers" to obj("Content-Type" to strings("text/html; charset=utf-8"), "Cache-Control" to strings("no-store"),
                                "Content-Security-Policy" to strings("default-src 'none'; frame-ancestors 'none'; base-uri 'none'")))),
                        rule(null, strip("Authorization"), proxy(requireNotNull(dial))))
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
                financeDial.takeIf { route.special in setOf("finance", "finance-direct") },
                GuestTransferAuth.dial.takeIf { route.special == "qbittorrent-oidc" },
                GuestGroupwareAuth.dial.takeIf { route.special == "sogo-oidc" }).toSet()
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
                (if (GuestWikiV3.projected(f)) endpoint.readinessHttpPort == null && endpoint.readiness.isNotEmpty()
                else endpoint.readinessHttpPort == 3000 && endpoint.readinessHttpPath == "/healthz"))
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
        val decisions = if (GuestCrowdsecAuth.enabled(fragments)) {
            require("keycloak" in selected && "keycloak-auth-gateway" in selected && "guard-data" !in ingress.networks)
            val template = server.getValue("routes").jsonArray.single { it.jsonObject["match"] ==
                JsonArray(listOf(obj("host" to strings("prometheus.datamancy.net")))) }
            operatorConsole(rebase(template).jsonObject, GuestCrowdsecAuth.host, GuestCrowdsecAuth.socket, "CrowdSec")
        } else null
        val kopia = if (auth?.report?.journeys?.get("v3/kopia/r1") == "scoped_operator_sso") {
            require(auth.mode == GuestAuthGraph.Mode.sso && "keycloak" in selected && "keycloak-auth-gateway" in selected)
            val template = server.getValue("routes").jsonArray.single { it.jsonObject["match"] ==
                JsonArray(listOf(obj("host" to strings("prometheus.datamancy.net")))) }
            operatorConsole(rebase(template).jsonObject, "kopia.p0.home.arpa", "/run/p0-kopia-op/operator.sock", "Kopia")
        } else null
        val gatedRoutes = gates.map { gate ->
            val template = server.getValue("routes").jsonArray.single { it.jsonObject["match"] ==
                JsonArray(listOf(obj("host" to strings("prometheus.datamancy.net")))) }
            gatedService(rebase(template).jsonObject, gate.route)
        }
        val localHosts = internalHosts + gates.map { JsonPrimitive(host(it.route.host)) } + listOfNotNull(wiki?.let { JsonPrimitive(GuestWiki.host) },
            decisions?.let { JsonPrimitive(GuestCrowdsecAuth.host) }, kopia?.let { JsonPrimitive("kopia.p0.home.arpa") })
        require(localHosts.distinct().size == localHosts.size && localHosts.none { it in mountedHosts })
        val guestTls = tls.with("certificates", certs.with("load_files", JsonArray(leaves))).with("automation",
            automation.with("policies", JsonArray(listOf(local.with("subjects", JsonArray(localHosts))))))
        // The mounted leaves must match their SANs: never fall back to issuance for them.
        val autoHttps = server.obj("automatic_https").with("skip_certificates", mountedHosts)
        val guestServer = rebase(JsonObject(server - "routes")).jsonObject
            .with("tls_connection_policies", JsonArray(policies))
            .with("routes", JsonArray(routes + listOfNotNull(wiki, decisions, kopia) + gatedRoutes + respond(404))).with("automatic_https", autoHttps)
        // Namespace-only 443 and loopback admin. Publication is not part of this input.
        val guestHttp = http.with("servers", obj("srv0" to guestServer))
        val pki = obj("certificate_authorities" to obj("local" to obj("install_trust" to JsonPrimitive(false))))
        val guest = source.with("apps", apps.with("http", guestHttp).with("tls", guestTls).with("pki", pki))
        val text = guest.toString() + "\n"
        require("datamancy.net" !in text && "/run/p0-control" !in text && "android-test-runner" !in text)
        return mapOf(config to text)
    }

    // Keep the pinned header scrubber, challenge, group and subject checks byte-for-byte.
    private fun gatedService(template: JsonObject, route: CanonicalIngressRoute): JsonObject {
        val old = proxy("prometheus:9090")
        val permitted = regexp("permitted", CanonicalGraphCaddyfile.groupPattern("admins|operators"))
        require(descendants(template).count { it == old } == 1 && descendants(template).count {
            it[groups] == permitted && it[subject] == regexp("permitted", CanonicalGraphCaddyfile.subjectPattern)
        } == 1)
        val dial = "${route.process}:${route.port}"
        fun replace(x: JsonElement): JsonElement = when (x) {
            old -> proxy(dial, obj("delete" to strings("Cookie", "Authorization"), "set" to obj("Host" to strings(host(route.host)))))
            is JsonObject -> JsonObject(x.mapValues { replace(it.value) })
            is JsonArray -> JsonArray(x.map(::replace))
            else -> x
        }
        val result = replace(template).jsonObject.with("match", JsonArray(listOf(obj("host" to strings(host(route.host))))))
        require(descendants(result).filter { it["handler"] == JsonPrimitive("reverse_proxy") }
            .flatMap { it.getValue("upstreams").jsonArray.asSequence() }
            .map { it.jsonObject.getValue("dial").jsonPrimitive.content }.toSet() == setOf(authDial, dial))
        return result
    }

    // Reuse the pinned r10 gateway header strip, OIDC challenge and subject check. Only
    // the final, authorized proxy gets the socket; no route reaches a backend management API.
    private fun operatorConsole(template: JsonObject, host: String, socket: String, product: String): JsonObject {
        val oldGroups = regexp("permitted", CanonicalGraphCaddyfile.groupPattern("admins|operators"))
        val old = proxy("prometheus:9090")
        require(descendants(template).count { it == old } == 1 &&
            descendants(template).count { it[groups] == oldGroups && it[subject] == regexp("permitted", CanonicalGraphCaddyfile.subjectPattern) } == 1)
        fun replace(x: JsonElement): JsonElement = when (x) {
            old -> proxy("unix/$socket", obj("delete" to strings("Cookie", "Authorization"),
                "set" to obj("Host" to strings(host))))
            oldGroups -> regexp("permitted", CanonicalGraphCaddyfile.groupPattern("operators"))
            // A real denial document (not Chromium's opaque network error page).
            handler("static_response", "status_code" to JsonPrimitive(403)) -> response(403,
                obj("Content-Type" to strings("text/plain; charset=utf-8"), "Cache-Control" to strings("no-store")),
                "$product operator membership required.\n")
            is JsonObject -> JsonObject(x.mapValues { replace(it.value) })
            is JsonArray -> JsonArray(x.map(::replace))
            else -> x
        }
        return replace(template).jsonObject.with("match", JsonArray(listOf(obj("host" to strings(host)))))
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

    /** DoneTick's web client uses two independent sessions. Both gateway hops see the
     * gateway cookie, never the application's JWT. Only after the original subject/group
     * decision may a stock API request deliver its own bearer to DoneTick for validation. */
    private fun choreBrowserSession(base: JsonObject): JsonObject {
        val stripAuth = requestHeaders(obj("delete" to strings("Authorization")))
        val gateway = proxy(authDial).getValue("upstreams")
        val api = obj("path" to strings("/api/v1/*"), "header_regexp" to obj("Authorization" to
            regexp("chore_session", "^Bearer [A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")))
        require(descendants(base).count { it == stripAuth } == 1 &&
            descendants(base).count { it["upstreams"] == gateway } == 2 &&
            descendants(base).count { it == proxy("donetick:2021") } == 1)
        fun adjust(v: JsonElement): JsonElement = when {
            v == stripAuth -> subroute(listOf(rule(obj("not" to JsonArray(listOf(api))), stripAuth)))
            v is JsonObject && v["upstreams"] == gateway -> {
                val headers = v.obj("headers"); val request = headers.obj("request")
                require("delete" !in request && "Authorization" !in request.obj("set"))
                // The gateway's login redirect proxy is nested in handle_response on its auth check.
                // Scrub each outbound hop, including that nested proxy, not just the first one.
                JsonObject(v.mapValues { adjust(it.value) }).with("headers",
                    headers.with("request", request.with("delete", strings("Authorization"))))
            }
            v is JsonObject -> JsonObject(v.mapValues { adjust(it.value) })
            v is JsonArray -> JsonArray(v.map(::adjust))
            else -> v
        }
        return adjust(base).jsonObject
    }

    // Firefly 6.7.9 uses its Passport session + CSRF header from the stock JS UI.
    // Classify transport only: fall through to the *existing* browser SSO proxy (which
    // binds the subject); Firefly's own ApiSubjectBoundary, CSRF and resource ACLs apply.
    // The token endpoint, explicit Authorization, and unlisted operations stay native.
    private fun financeBrowserRequests(base: JsonObject, orderedPreferences: Boolean): JsonObject {
        val native = obj("path" to strings("/oauth/token", "/api/v1/*"))
        val match = JsonArray(listOf(native))
        val branch = descendants(base).single { it["match"] == match }
        require(descendants(branch).filter { "dial" in it }.single()["dial"] == JsonPrimitive(financeDial))
        fun change(v: JsonElement): JsonElement = when {
            v === branch -> branch.with("match", JsonArray(listOf(financeNativeMatch(orderedPreferences))))
            v is JsonObject -> JsonObject(v.mapValues { change(it.value) })
            v is JsonArray -> JsonArray(v.map(::change))
            else -> v
        }
        return change(base).jsonObject
    }

    // The proxy clears its own cookies, but its default redirect policy accepts only
    // same-host returns. Keep that policy: fix Location on the two pinned sign-out
    // responses only, never from a request/header and never on an ordinary callback.
    private fun financeLogout(base: JsonObject, ledger: Boolean): JsonObject {
        val site = "https://firefly.${GuestIdentitySiteInputs.ZONE}"
        val next = if (ledger) "https://firefly-importer.${GuestIdentitySiteInputs.ZONE}/sso/finish-logout" else
            "${GuestIdentitySiteInputs.ISSUER}/protocol/openid-connect/logout?client_id=firefly-sso&post_logout_redirect_uri=" +
                java.net.URLEncoder.encode("$site/sso/logged-out", Charsets.UTF_8)
        val paths = if (ledger) strings("/sso/logout", "/oauth2/sign_out") else strings("/sso/finish-logout")
        val logout = descendants(base).single { it["match"] == JsonArray(listOf(obj("path" to paths))) }
        val proxy = descendants(logout).single { it["handler"] == JsonPrimitive("reverse_proxy") }
        require(proxy.obj("headers").obj("request").obj("set")["X-Auth-Request-Redirect"] == strings(next) &&
            "response" !in proxy.obj("headers") && descendants(logout).any { it["uri"] == JsonPrimitive("/oauth2/sign_out") })
        val location = obj("replace" to obj("Location" to JsonArray(listOf(obj("search_regexp" to JsonPrimitive("^.+$"),
            "replace" to JsonPrimitive(next))))))
        fun adjust(v: JsonElement): JsonElement = when {
            v === proxy -> proxy.with("headers", proxy.obj("headers").with("response", location))
            v is JsonObject -> JsonObject(v.mapValues { adjust(it.value) })
            v is JsonArray -> JsonArray(v.map(::adjust))
            else -> v
        }
        return adjust(base).jsonObject
    }

    private fun financeNativeMatch(orderedPreferences: Boolean): JsonObject {
        // The pinned UI requests the ordered subset missing from its per-page cache.
        // Preserve the schema-1 policy; neither generated mode permits a wildcard preference or bearer pass-through.
        val prefs = listOf("viewRange", "anonymous", "darkMode", "locale", "language", "convert_to_primary")
        val preferenceReads = if (!orderedPreferences) listOf(prefs.joinToString(",")) else
            (1 until (1 shl prefs.size)).map { mask -> prefs.filterIndexed { i, _ -> mask and (1 shl i) != 0 }.joinToString(",") }
        val reads = listOf("accounts", "transactions", "currencies", "budgets", "piggy-banks", "subscriptions",
            "link-types", "autocomplete/accounts", "autocomplete/transactions", "preferences/lastActivity",
            "preferences/listPageSize", "preferences/transaction_journal_optional_fields") + preferenceReads.map { "preferences-list/$it" }
        fun browser(method: String, paths: List<String>, csrf: String): JsonObject {
            val headers = obj("Authorization" to JsonNull, "X-HTTP-Method-Override" to JsonNull,
                csrf to strings("*"))
            return obj("method" to strings(method), "path" to strings(*paths.map { "/api/v1/$it" }.toTypedArray()),
                "header" to if (method == "POST") headers.with("Origin", strings("https://firefly.${GuestIdentitySiteInputs.ZONE}")) else headers)
        }
        val except = listOf(browser("GET", reads, "X-XSRF-TOKEN"), browser("GET", listOf("autocomplete/accounts", "autocomplete/transactions"), "X-CSRF-TOKEN"),
            browser("POST", listOf("transactions"), "X-XSRF-TOKEN"))
        return obj("path" to strings("/oauth/token", "/api/v1/*"), "not" to JsonArray(except))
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
    private fun rebase(value: JsonElement, authority: Pair<String, String>? = null): JsonElement = when (value) {
        is JsonObject -> {
            val fields = value.mapValues { rebase(it.value, authority) }.toMutableMap()
            if (authority != null && fields["handler"] == JsonPrimitive("reverse_proxy")) {
                val (dial, httpHost) = authority
                require(fields["upstreams"] == JsonArray(listOf(obj("dial" to JsonPrimitive(dial)))))
                // Preserve the public HTTP authority for the application's Host/origin check.
                // TLS still authenticates the selected private peer by its own name and CA.
                val headers = fields["headers"]?.jsonObject ?: obj()
                val request = headers["request"]?.jsonObject ?: obj()
                val set = request["set"]?.jsonObject ?: obj()
                require(set.keys.none { it.equals("Host", ignoreCase = true) })
                fields["headers"] = headers.with("request", request.with("set", set.with("Host", strings(httpHost))))
            }
            val trustedFiles = fields["root_ca_pem_files"]
            if (trustedFiles == null) JsonObject(fields) else {
                require("ca" !in fields && "insecure_skip_verify" !in fields)
                JsonObject(fields - "root_ca_pem_files" + ("ca" to obj("provider" to JsonPrimitive("file"),
                    "pem_files" to trustedFiles)))
            }
        }
        is JsonArray -> JsonArray(value.map { rebase(it, authority) })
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
