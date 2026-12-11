package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class GuestIngressInputsTest {
    private fun full(): List<GraphFragment> {
        val paths = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
            .jsonObject.getValue("fragments").jsonArray
        return paths.map { path ->
            val resource = "/fragments/${path.jsonPrimitive.content}/fragment.yaml"
            requireNotNull(javaClass.getResourceAsStream(resource)).use { GraphFragment.lint(it.readAllBytes()) }
        }
    }

    private val inputs by lazy { GuestIngressInputs.forSelection(full()) }
    private val text by lazy { inputs.getValue("caddy.json") }
    private val tree by lazy { Json.parseToJsonElement(text).jsonObject }
    private val apps get() = tree.obj("apps")
    private val server get() = apps.obj("http").obj("servers").values.single().jsonObject
    private val routes get() = server.getValue("routes").jsonArray.map { it.jsonObject }
    private val siteRoutes get() = routes.filter { "match" in it }.associateBy {
        it.getValue("match").jsonArray.single().jsonObject.getValue("host").jsonArray.single().jsonPrimitive.content
    }
    private fun site(host: String) = siteRoutes.getValue("$host.${GuestIdentitySiteInputs.ZONE}")
    private fun dialed(route: JsonObject) = nodes(route).mapNotNull { it["dial"]?.jsonPrimitive?.content }.toSet()

    @Test fun completeGraphKeepsModulePoliciesAndPrivateTls() {
        val (manifest, _) = CanonicalGraphCaddyfile.guestPolicyTemplate()
        val declared = requireNotNull(manifest.integratedReference).modules
            .filterNot { it.id in setOf("huly", "portal", "bookstack", "alertmanager", "ntfy", "alloy", "loki") }.flatMap { it.privateRoutes }
            .filterNot { it.special == "apex-redirect" }
        assertEquals(setOf("caddy.json"), inputs.keys)
        assertEquals(declared.map { CanonicalGraphCaddyfile.guestHost(it.host) }.toSet() + GuestWiki.host, siteRoutes.keys)
        assertEquals(36, siteRoutes.size)
        for (name in listOf("alerts", "ntfy", "ntfy-native")) assertFalse("$name.${GuestIdentitySiteInputs.ZONE}" in siteRoutes)
        assertEquals(setOf(":443"), server.getValue("listen").jsonArray.map { it.jsonPrimitive.content }.toSet())
        assertTrue(server.obj("automatic_https").getValue("disable_redirects").jsonPrimitive.boolean)
        assertEquals("127.0.0.1:2019", tree.obj("admin").getValue("listen").jsonPrimitive.content)
        assertEquals(setOf(404), statuses(routes.last()))
        for (r in declared.filter { it.process != null }.map(GuestIngressWiring::guestEndpoint)) {
            val actual = siteRoutes.getValue(CanonicalGraphCaddyfile.guestHost(r.host))
            assertContains(dialed(actual), "${r.process}:${r.port}")
            if (r.policy in setOf("GROUP", "AUTH")) assertContains(dialed(actual), "auth-gateway:4180")
            val ca = r.caInput ?: continue
            val tls = nodes(actual).mapNotNull { it["tls"]?.jsonObject }.toList()
            assertTrue(tls.isNotEmpty())
            assertTrue(tls.all { t -> t.obj("ca")["provider"] == JsonPrimitive("file") &&
                t.obj("ca")["pem_files"] == JsonArray(listOf(JsonPrimitive("/run/secrets/$ca"))) &&
                t["server_name"] == JsonPrimitive(r.tlsName) && "insecure_skip_verify" !in t })
        }
        val leafFiles = apps.obj("tls").obj("certificates").getValue("load_files").jsonArray.toString()
        for (prefix in listOf("identity", "office", "files", "groupware", "finance-ingress")) {
            assertContains(leafFiles, "/run/secrets/$prefix-web.pem")
            assertContains(leafFiles, "/run/secrets/$prefix-web-key.pem")
        }
        val local = apps.obj("tls").obj("automation").getValue("policies").jsonArray.single().jsonObject
        assertEquals(JsonPrimitive("internal"), local.getValue("issuers").jsonArray.single().jsonObject["module"])
        val mounted = server.obj("automatic_https").getValue("skip_certificates").jsonArray.toSet()
        assertEquals(setOf("auth", "office", "files", "groupware", "firefly")
            .map { JsonPrimitive("$it.${GuestIdentitySiteInputs.ZONE}") }.toSet(), mounted)
        assertEquals(siteRoutes.keys, (mounted + local.getValue("subjects").jsonArray).map { it.jsonPrimitive.content }.toSet())
        val explicitSni = server.getValue("tls_connection_policies").jsonArray.flatMap { policy ->
            policy.jsonObject["match"]?.jsonObject?.getValue("sni")?.jsonArray.orEmpty()
        }.toSet()
        assertEquals(mounted, explicitSni)
        assertEquals(JsonPrimitive(false), apps.obj("pki").obj("certificate_authorities").obj("local")["install_trust"])
        assertContains(site("search").toString(), "/run/secrets/opensearch-reader-key.pem")
        assertContains(dialed(site("firefly")), "firefly-native-api:8081")
        assertEquals(setOf("synapse:8008"), dialed(site("api.matrix")))
        assertContains(site("api.matrix").toString(), "/_synapse/admin/*")
        assertEquals(setOf("wikijs:3443"), dialed(site("wiki")))
        assertContains(site("wiki").toString(), "/run/secrets/wikijs-ca.pem")
        assertContains(site("wiki").toString(), "\"server_name\":\"wikijs\"")
        assertContains(site("wiki").toString(), "/finalize")
        assertTrue(listOf("portal", "homepage", "www", "bookstack", "api.bookstack", "work").none { "$it.${GuestIdentitySiteInputs.ZONE}" in siteRoutes })
        for ((host, status) in mapOf("control" to 503, "api" to 503, "onboarding" to 503, "mail" to 404, "kopia" to 503)) {
            assertTrue(dialed(site(host)).isEmpty())
            assertEquals(setOf(status), statuses(site(host)))
        }
        for (old in listOf("datamancy.net", "/run/p0-control", "android-test-runner", "BEGIN PRIVATE KEY", "insecure_skip_verify"))
            assertFalse(old in text, "Unexpected historical or unsafe input: $old")
    }

    @Test fun searchUsesServingTlsBehindOriginalGroupGateNotHealthOnlyPort() {
        val route = site("websearch")
        assertEquals(setOf("auth-gateway:4180", "searxng-web:8443"), dialed(route))
        val p = nodes(route).single { it["upstreams"] != null && dialed(it) == setOf("searxng-web:8443") }
        assertEquals(JsonPrimitive("search"), p.obj("transport").obj("tls")["server_name"])
        assertEquals(JsonArray(listOf(JsonPrimitive("/run/secrets/searxng-ca.pem"))),
            p.obj("transport").obj("tls").obj("ca")["pem_files"])
        assertEquals(JsonArray(listOf(JsonPrimitive("websearch.p0.home.arpa"))), p.obj("headers").obj("request").obj("set")["Host"])
        assertTrue(403 in statuses(route)); assertContains(route.toString(), "Remote-Groups")
        val frontend = full().single { it.product == "searxng" }.processes.single { it.id == "searxng-web" }
        assertEquals(8080, frontend.readinessHttpPort); assertEquals("/healthz", frontend.readinessHttpPath)
    }

    @Test fun keycloakSelectionDoesNotNeedTheUnselectedFinancePeer() {
        val products = setOf("caddy", "keycloak", "postgres", "opensearch", "keycloak-auth-gateway", "valkey")
        val selection = full().filter { it.product in products }
        assertEquals(products, selection.map { it.product }.toSet())
        val guest = Json.parseToJsonElement(GuestIngressInputs.forSelection(GuestIngressWiring.project(selection))
            .getValue("caddy.json")).jsonObject
        val routes = guest.obj("apps").obj("http").obj("servers").values.single().jsonObject
            .getValue("routes").jsonArray
        val issuer = routes.map { it.jsonObject }.single { route ->
            route["match"]?.jsonArray?.singleOrNull()?.jsonObject?.get("host") ==
                JsonArray(listOf(JsonPrimitive("auth.${GuestIdentitySiteInputs.ZONE}")))
        }
        assertEquals(setOf("keycloak:8443"), dialed(issuer))
        assertFalse("firefly" in guest.toString())
    }

    @Test fun keycloakProxyKeepsPublicHttpAuthorityAndPrivateTlsIdentity() {
        val proxy = nodes(site("auth")).single { it["handler"] == JsonPrimitive("reverse_proxy") }
        assertEquals(setOf("keycloak:8443"), dialed(proxy))
        assertEquals(JsonArray(listOf(JsonPrimitive("auth.${GuestIdentitySiteInputs.ZONE}"))),
            proxy.obj("headers").obj("request").obj("set")["Host"])
        val tls = proxy.obj("transport").obj("tls")
        assertEquals(JsonPrimitive("keycloak"), tls["server_name"])
        assertEquals(JsonArray(listOf(JsonPrimitive("/run/secrets/identity-ca.pem"))), tls.obj("ca")["pem_files"])
        assertFalse("insecure_skip_verify" in tls)
    }

    @Test fun groupwareAndDocumentEditorReceivePublicHostOverAuthenticatedPrivateTransport() {
        for ((label, peer, ca) in listOf(Triple("groupware", "groupware", "sogo-ca.pem"),
                Triple("office", "onlyoffice-front", "onlyoffice-ca.pem"), Triple("social", "social", "mastodon-ca.pem"))) {
            val proxy = nodes(site(label)).single { it["handler"] == JsonPrimitive("reverse_proxy") }
            assertEquals(setOf("$peer:8443"), dialed(proxy))
            assertEquals(JsonArray(listOf(JsonPrimitive("$label.${GuestIdentitySiteInputs.ZONE}"))),
                proxy.obj("headers").obj("request").obj("set")["Host"])
            val tls = proxy.obj("transport").obj("tls")
            assertEquals(JsonPrimitive(peer), tls["server_name"])
            assertEquals(JsonArray(listOf(JsonPrimitive("/run/secrets/$ca"))), tls.obj("ca")["pem_files"])
            assertFalse("insecure_skip_verify" in tls)
        }
    }

    @Test fun choreApiKeepsItsOwnSessionOnlyBehindTheGroupGate() {
        val route = site("donetick")
        val proxies = nodes(route).filter { it["handler"] == JsonPrimitive("reverse_proxy") }.toList()
        val gateways = proxies.filter { dialed(it) == setOf("auth-gateway:4180") }
        assertEquals(2, gateways.size)
        gateways.forEach { assertEquals(JsonArray(listOf(JsonPrimitive("Authorization"))),
            it.obj("headers").obj("request")["delete"]) }
        val app = proxies.single { dialed(it) == setOf("donetick:2021") }
        val allowed = nodes(route).single { node -> (node["match"] as? JsonArray)?.singleOrNull()
            ?.jsonObject?.get("header_regexp")?.jsonObject?.containsKey("Remote-Groups") == true }
        assertContains(allowed.toString(), "X-Webservices-SSO-Subject")
        assertContains(allowed.toString(), "users|operators|admins")
        assertTrue(app in nodes(allowed)); assertTrue(403 in statuses(route))
        val api = nodes(route).single { it["header_regexp"]?.jsonObject?.containsKey("Authorization") == true }
        assertEquals(JsonArray(listOf(JsonPrimitive("/api/v1/*"))), api["path"])
        val guard = nodes(route).single { it["not"] == JsonArray(listOf(api)) }
        val strip = nodes(route).single { it["match"] == JsonArray(listOf(guard)) }
        assertEquals(JsonArray(listOf(JsonPrimitive("Authorization"))),
            strip.getValue("handle").jsonArray.single().jsonObject.obj("request")["delete"])
        assertEquals(setOf("donetick:2021"), dialed(site("donetick-native")))
        assertFalse("chore_session" in site("donetick-native").toString())
    }

    @Test fun financeUiUsesSubjectBoundProxyWithoutChangingNativeOrTokenHandlers() {
        val domain = "firefly.${GuestIdentitySiteInputs.ZONE}"
        val base = CanonicalGraphCaddyfile.guestPolicyTemplate().second
        val path = Json.parseToJsonElement("[\"/oauth/token\",\"/api/v1/*\"]")
        fun branch(tree: JsonElement) = nodes(tree).single { node ->
            (node["match"] as? JsonArray)?.singleOrNull()?.jsonObject?.get("path") == path
        }
        val original = branch(base); val route = site("firefly"); val actual = branch(route)
        assertEquals(original.getValue("handle"), actual.getValue("handle")) // same identity strip and native relay
        val matcher = actual.getValue("match").jsonArray.single().jsonObject
        assertEquals(setOf("path", "not"), matcher.keys)
        val except = matcher.getValue("not").jsonArray.map { it.jsonObject }
        fun paths(m: JsonObject) = m.getValue("path").jsonArray.map { it.jsonPrimitive.content }
        assertEquals(3, except.size)
        for (m in except) {
            assertEquals(JsonNull, m.obj("header")["Authorization"])
            assertEquals(JsonNull, m.obj("header")["X-HTTP-Method-Override"])
            assertTrue(paths(m).all { it.startsWith("/api/v1/") && '*' !in it && "cron" !in it })
        }
        val write = except.single { it.getValue("method").jsonArray.single().jsonPrimitive.content == "POST" }
        assertEquals(listOf("/api/v1/transactions"), paths(write))
        assertEquals("https://$domain", write.obj("header").getValue("Origin").jsonArray.single().jsonPrimitive.content)
        assertContains(write.obj("header"), "X-XSRF-TOKEN")
        val reads = except.filter { it.getValue("method").jsonArray.single().jsonPrimitive.content == "GET" }
        assertContains(paths(reads.single { "X-XSRF-TOKEN" in it.obj("header") }), "/api/v1/preferences/lastActivity")
        assertEquals(setOf("/api/v1/autocomplete/accounts", "/api/v1/autocomplete/transactions"),
            paths(reads.single { "X-CSRF-TOKEN" in it.obj("header") }).toSet())
        assertEquals(setOf("firefly-native-api:8081", "firefly-sso:4180"), dialed(route))
    }

    @Test fun nativeGrantsAreNarrowTemplatesAndNotActorFixtures() {
        val qbit = nodes(site("qbittorrent-native")).single { it["handler"] == JsonPrimitive("authentication") }
            .obj("providers").obj("http_basic")
        val account = qbit.getValue("accounts").jsonArray.single().jsonObject
        assertEquals(JsonPrimitive("{{p0:policy:owner-login}}"), account.getValue("username"))
        assertEquals(JsonPrimitive("{{p0:bcrypt:qbt-native}}"), account.getValue("password"))
        assertContains(site("qbittorrent-native").toString(), "/api/v2/*")
        assertEquals(setOf("qbittorrent:8080"), dialed(site("qbittorrent-native")))

        assertFalse("bookstack-internal" in text)
    }

    @Test fun archivedBookStackStillGetsItsScopedGrantWhenExplicitlySelected() {
        val ref = "v3/bookstack/r4"
        val books = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
        val maria = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/v3/mariadb/r2/fragment.yaml")))
        val old = GuestIngressInputs.forSelection(full().filterNot { it.product == "mariadb" } + maria + books).getValue("caddy.json")
        val book = nodes(Json.parseToJsonElement(old)).single { (it["match"] as? JsonArray)?.firstOrNull()?.jsonObject?.get("host") ==
            JsonArray(listOf(JsonPrimitive("api.bookstack.${GuestIdentitySiteInputs.ZONE}"))) }
        val gate = nodes(book).single { it["path"] != null && it["header"] != null }
        assertEquals(listOf("/api", "/api/*"), gate.getValue("path").jsonArray.map { it.jsonPrimitive.content })
        assertContains(gate.obj("header").toString(), "{{p0:hex:bookstack-internal}}")
        assertTrue(nodes(book).any { n -> n["delete"]?.jsonArray?.map { it.jsonPrimitive.content }
            ?.containsAll(listOf("X-Internal-Token", "Authorization", "Remote_User", "Remote-Groups")) == true })
        val upstream = nodes(book).single { it["handler"] == JsonPrimitive("reverse_proxy") }
        assertContains(upstream.obj("headers").obj("request").obj("set").toString(),
            "Token p0v3-{{p0:hex32:bookstack-api-id}}:{{p0:hex:bookstack-api-secret}}")
        assertEquals(setOf(403, 404), statuses(book))
        assertEquals(setOf("bookstack:8080"), dialed(book))
    }

    @Test fun ntfySeparatesPrincipalGateFromNativeAuthorization() {
        val legacy = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/v3/ntfy/r3/fragment.yaml")))
        val cfg = GuestIngressInputs.forSelection(full() + legacy).getValue("caddy.json")
        val legacyRoutes = Json.parseToJsonElement(cfg).jsonObject.obj("apps").obj("http").obj("servers").values.single().jsonObject.getValue("routes").jsonArray
        fun legacySite(host: String) = legacyRoutes.map { it.jsonObject }.single { it["match"]?.jsonArray?.single()?.jsonObject?.get("host") == JsonArray(listOf(JsonPrimitive("$host.${GuestIdentitySiteInputs.ZONE}"))) }
        val browser = legacySite("ntfy")
        val gate = nodes(browser).single { it["rewrite"]?.jsonObject?.get("uri") == JsonPrimitive("/oauth2/auth") }
        assertContains(gate.obj("headers").obj("request").getValue("delete").jsonArray, JsonPrimitive("Authorization"))
        assertContains(gate.toString(), "X-Auth-Request-User")
        assertContains(gate.toString(), "X-Auth-Request-Groups")
        assertContains(gate.toString(), "/oauth2/start?rd=https%3A%2F%2Fntfy.")
        assertContains(browser.toString(), "\"query\":{\"auth\":[\"*\"]}")
        assertContains(browser.toString(), "\"query\":{\"authorization\":[\"*\"]}")
        assertContains(browser.toString(), "\"Upgrade\":[\"*\"]")
        assertTrue(nodes(browser).any { it["pattern"] == JsonPrimitive(CanonicalGraphCaddyfile.subjectPattern) })
        assertTrue(nodes(browser).any { it["pattern"] == JsonPrimitive(CanonicalGraphCaddyfile.ntfyPollAuthorization) })
        assertTrue(nodes(browser).any { it["pattern"] == JsonPrimitive(CanonicalGraphCaddyfile.ntfyPollPath) })
        assertTrue(nodes(browser).any { it["delete"]?.jsonArray?.contains(JsonPrimitive("Cookie")) == true })
        assertTrue(nodes(browser).any { it["body"] == JsonPrimitive(CanonicalFreshNtfySource.browserScript) })
        val nativePoll = nodes(browser).single { it["handler"] == JsonPrimitive("reverse_proxy") && dialed(it) == setOf("ntfy:8080") }
        assertEquals("{\"X-Poll\":[\"1\"]}", nativePoll.obj("headers").obj("request").obj("set").toString())
        assertEquals(setOf("ntfy:8080"), dialed(legacySite("ntfy-native")))
        assertEquals(setOf(401), statuses(legacySite("ntfy-native")))
    }

    @Test fun absentIngressIsEmptyButIncompatibleOrIncompleteIngressIsRefused() {
        val fragments = full()
        val ingress = fragments.single { it.product == "caddy" }
        assertEquals(emptyMap(), GuestIngressInputs.forSelection(fragments - ingress))
        assertFailsWith<IllegalArgumentException> { GuestIngressInputs.forSelection(fragments + ingress) }
        assertFailsWith<IllegalArgumentException> { GuestIngressInputs.forSelection(fragments - ingress + ingress.copy(revision = 2)) }
        assertFailsWith<IllegalArgumentException> { GuestIngressInputs.forSelection(fragments.map { if (it.product == "qbittorrent") it.copy(webNetworks = emptyList()) else it }) }
    }

    private fun JsonObject.obj(key: String) = getValue(key).jsonObject
    private fun statuses(value: JsonElement) = nodes(value).mapNotNull { it["status_code"]?.let { code ->
        (code as? JsonPrimitive)?.intOrNull
    } }.toSet()
    private fun nodes(value: JsonElement): Sequence<JsonObject> = when (value) {
        is JsonObject -> sequenceOf(value) + value.values.asSequence().flatMap(::nodes)
        is JsonArray -> value.asSequence().flatMap(::nodes)
        else -> emptySequence()
    }
}
