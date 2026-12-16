package net.datamancy.platform

import kotlin.test.*
import kotlinx.serialization.json.*

class GuestAuthGraphTest {
    private val load = { ref: String -> requireNotNull(javaClass.getResourceAsStream("/fragments/$ref/fragment.yaml")).use { GraphFragment.lint(it.readAllBytes()) } }
    private fun plan(mode: String, vararg roots: String) = requireNotNull(GuestAuthGraph.resolve(2, mode, roots.toList(), load))
    private fun routeText(plan: GuestAuthGraph.Plan): String {
        val boot = plan.definitions.values.filterNot { it.product == "kopia" }
        val wired = GuestIngressWiring.project(GuestOwnerMail.wire(GuestSocialSiteInputs.wire(boot)), plan)
        CanonicalGuestCompiler.validateClosure(wired)
        return GuestIngressInputs.forSelection(wired, plan).getValue("caddy.json")
    }
    @Test fun fullStackIncludesNonJourneyServicesWithoutGivingThemUserEntrances() {
        val canonical = Json.parseToJsonElement(java.nio.file.Files.readString(java.nio.file.Path.of("release/p0-canonical-full.json"))).jsonObject
        val refs = canonical.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }
        val full = requireNotNull(GuestAuthGraph.resolve(2, "sso", refs, true, load))
        assertEquals(refs.toSet() - "v3/jupyter-notebook/r1", full.definitions.keys)
        assertEquals("via:jupyterhub", full.report.journeys["v3/jupyter-notebook/r1"])
        assertFalse("v3/openbao/r1" in full.report.journeys)
        assertFalse("openbao" in full.report.routeLabels)
        for (ref in full.report.roots) {
            val scoped = plan("sso", ref)
            for ((label, tier) in scoped.report.routeLabels) assertEquals(tier, full.report.routeLabels[label], label)
        }
        for ((mode, fragments) in listOf("direct" to refs, "sso" to refs.drop(1))) {
            assertFailsWith<IllegalArgumentException> { GuestAuthGraph.resolve(2, mode, fragments, true, load) }
        }
    }
    @Test fun donetickOperatorScopeChangesOnlyBootstrapAndRequiresAnExplicitMode() {
        val base = GuestChoreAuth.ssoInputs(DonetickRuntime.guestSiteInputs(GuestChoreAuth.origin), separateLead = true)
        val environment = "donetick-actor-enroll.env"
        val peers = listOf("donetick-outsider-signup.json", "donetick-app-nonmember-signup.json", GuestChoreAuth.leadSignup)
        val delta = GuestChoreAuth.operatorBootstrap(base)
        assertEquals(setOf(GuestChoreAuth.leadSignup, environment), delta.keys)
        peers.forEach { assertEquals("[]\n", (base + delta)[it]) }
        assertEquals(base.getValue(environment) + "P0_CHORE_ROSTER=owner-only-v1\n", delta[environment])
        assertFailsWith<IllegalArgumentException> { GuestChoreAuth.operatorBootstrap(base + delta) }
        for (name in peers + "donetick-owner-signup.json") {
            assertFailsWith<IllegalArgumentException> { GuestChoreAuth.operatorBootstrap(base + (name to "{}\n")) }
        }
        assertFailsWith<IllegalArgumentException> {
            GuestChoreAuth.operatorBootstrap(base + (environment to "P0_CHORE_ROSTER=four-private-circles-v1\n"))
        }
        assertFalse("owner-only-v1" in DonetickRuntime.guestActorEnrollmentSource())
        assertContains(DonetickRuntime.guestActorEnrollmentSource(separateLead = true), "four-private-circles-v1|owner-only-v1)")
    }
    @Test fun mediaOperatorBootstrapKeepsNativeSeedAndDeclinesFixtureMedia() {
        val plan = GuestMediaAuth.project(load("v3/jellyfin/r1"), GuestAuthGraph.Mode.sso, separateCases = true)
        val initializer = plan.processes.single { it.id == "jellyfin-media-init" }
        val profile = "jellyfin-full-case-profile"
        assertEquals(listOf("jellyfin", initializer.id), plan.inputs.single { it.name == profile }.consumers)
        assertContains(initializer.files.map { it.file }, profile)
        val command = initializer.command.last()
        val owner = command.substringAfter("media-owner-v1.0)").substringBefore(";;")
        assertContains(owner, "--mode SeedSystem")
        assertFalse("lavfi" in owner || "/media/" in owner || "Field Clock" in owner)
        assertContains(command.substringAfter("media-full-v1.0)").substringBefore(";;"), "Field Clock")
        val people = buildJsonObject {
            put("owner", GuestIdentitySiteInputs.OWNER_SUBJECT)
            for (client in listOf("web","phone")) for (role in listOf("viewer","visitor")) {
                put("$client-$role", "{{p0:uuid:media-$client-$role-sub}}")
            }
        }.toString() + "\n"
        val base = mapOf(profile to "media-full-v1.0\n", GuestMediaAuth.subjects to
            buildJsonObject { put("owner", GuestIdentitySiteInputs.OWNER_SUBJECT) }.toString() + "\n")
        val delta = GuestMediaAuth.operatorBootstrap(base)
        assertEquals(mapOf(profile to "media-owner-v1.0\n"), delta)
        assertFailsWith<IllegalArgumentException> { GuestMediaAuth.operatorBootstrap(base + delta) }
        assertFailsWith<IllegalArgumentException> { GuestMediaAuth.operatorBootstrap(base + (GuestMediaAuth.subjects to people)) }
    }
    @Test fun rejectInvalidPolicyBeforeLoadingAnyGraph() {
        val roots = listOf("v3/crowdsec/r1")
        for (mode in listOf(null, "both", "SSO", "keycloak_gate")) assertFailsWith<IllegalArgumentException> {
            GuestAuthGraph.resolve(2, mode, roots) { error("unexpected graph load") }
        }
        assertNull(GuestAuthGraph.resolve(1, null, roots) { error("unexpected graph load") })
        assertFailsWith<IllegalArgumentException> { GuestAuthGraph.resolve(1, "sso", roots, load) }
        for ((mode,ref) in listOf("direct" to "v3/keycloak/r3", "direct" to "v3/prometheus/r3", "direct" to "v3/node-exporter/r2",
            "direct" to "v3/searxng/r1", "sso" to "v3/keycloak-auth-gateway/r1",
            "sso" to "v3/wikijs/r999", "direct" to "v3/openbao/r1")) {
            val err = assertFailsWith<IllegalArgumentException> { GuestAuthGraph.resolve(2,mode,roots + ref) { error("unexpected graph load") } }
            assertContains(err.message.orEmpty(), ref)
        }
    }
    @Test fun composeDirectWebAndTaskWithoutAnIssuerOrOppositeEntry() {
        val roots = arrayOf("v3/kopia/r1", "v3/homeassistant/r1", "v2/forgejo/r5", "v3/planka/r2")
        val p = plan("direct", *roots)
        assertEquals(p.json(), plan("direct", *roots.reversedArray()).json())
        assertEquals(roots.toSet() + setOf("v3/caddy/r3", "v2/postgres/r1"), p.definitions.keys)
        assertEquals(mapOf("caddy" to listOf("NET_BIND_SERVICE")), p.report.capabilities)
        val edge = p.definitions.getValue("v3/caddy/r3")
        assertTrue(edge.inputs.all { it.owner == "caddy" }); assertTrue(edge.processes.single().networkAliases.isEmpty())
        for (phase in listOf(edge.install,edge.restore)) assertTrue(phase.dependencies.getValue("caddy").isEmpty())
        val text = routeText(p); for (h in listOf("home-native", "forgejo", "planka")) assertContains(text, "$h.p0.home.arpa")
        for (h in listOf("\"home.p0.home.arpa\"", "auth.p0.home.arpa", "auth-gateway:4180", "opensearch:9200")) assertFalse(h in text,h)
    }
    @Test fun plankaKeepsNativeMembershipAndRemovesPasswordEntryOnlyInSso() {
        val ref = "v3/planka/r2"
        val direct = plan("direct",ref); val sso = plan("sso",ref)
        assertEquals("native",direct.report.routeLabels["planka"])
        assertEquals("application_sso",sso.report.routeLabels["planka"])
        val native = direct.definitions.getValue(ref); val board = sso.definitions.getValue(ref)
        assertTrue(native.processes.any { it.id == "planka-enroll" }); assertFalse(GuestBoardAuth.wired(native))
        assertFalse(board.processes.any { it.id == "planka-enroll" }); assertTrue(GuestBoardAuth.wired(board))
        assertEquals(listOf("planka-init"),board.inputs.single { it.name == GuestBoardAuth.bindings }.consumers)
        val runtime = board.processes.single { it.id == "planka" }
        assertTrue(runtime.files.any { it.target == "/app/api/controllers/access-tokens/create.js" })
        assertFalse(runtime.files.any { it.file == GuestBoardAuth.bindings })
        assertEquals(listOf(GuestBoardAuth.origin + GuestBoardAuth.callback),GuestBoardAuth.client()["redirectUris"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertContains(routeText(sso),"planka:1337")
    }
    @Test fun qbittorrentSelectsNativeApiOrBoundSessionBridgeButNeverBoth() {
        val ref = "v3/qbittorrent/r1"
        val direct = plan("direct",ref); val sso = plan("sso",ref)
        assertEquals(mapOf("qbittorrent-native" to "native"),direct.report.routeLabels)
        assertEquals("application_sso",sso.report.routeLabels["qbittorrent"])
        assertFalse("qbittorrent-native" in sso.report.routeLabels)
        assertFalse(GuestTransferAuth.wired(direct.definitions[ref]))
        val module = sso.definitions.getValue(ref)
        val adapter = module.processes.single { it.id == GuestTransferAuth.adapter }
        assertEquals(65532,adapter.userId); assertEquals(2,adapter.networks.size)
        assertTrue(adapter.volumes.isEmpty() && adapter.capabilities.isEmpty())
        val routes = routeText(sso)
        assertContains(routes,GuestTransferAuth.dial); assertContains(routes,GuestTransferAuth.callback)
        assertFalse("qbittorrent-native.p0.home.arpa" in routes)
    }
    @Test fun kopiaOperatorIsSocketOnlyAndDirectHasNoWebEntrance() {
        val ref = "v3/kopia/r1"
        val direct = plan("direct", ref); val sso = plan("sso", ref)
        assertEquals(setOf(ref), direct.definitions.keys); assertTrue(direct.report.routeLabels.isEmpty())
        assertEquals("scoped_operator_sso", sso.report.journeys[ref])
        val routes = routeText(sso)
        assertContains(routes,"kopia.p0.home.arpa"); assertContains(routes,"unix//run/p0-kopia-op/operator.sock")
        assertFalse("prometheus:9090" in routes); assertFalse("/run/podman" in routes)
    }
    @Test fun ssoParentAndGateReuseOneProviderClosure() {
        val p = plan("sso", "v3/node-exporter/r2", "v3/prometheus/r3", "v3/searxng/r1", "v3/wikijs/r1")
        assertEquals("via:prometheus", p.report.journeys["v3/node-exporter/r2"])
        assertEquals("keycloak_gate",p.report.journeys["v3/prometheus/r3"]);assertEquals("application_sso",p.report.journeys["v3/wikijs/r1"])
        val text = routeText(p); for(h in listOf("wiki", "prometheus", "websearch", "auth", "keycloak-auth")) assertContains(text, "$h.p0.home.arpa")
        assertFalse("decisions.p0.home.arpa" in text); assertFalse("opensearch:9200" in text)
        // Private verification mail is a provider, not a selected SOGo mail journey.
        assertFalse("v3/sogo/r2" in p.definitions); assertFalse("v3/mailserver/r1" in p.report.journeys)
    }
    @Test fun grafanaChoosesOneLoginWithoutGrantingPublicMetricsRoutes() {
        val ref = "v3/grafana/r3"; val direct = plan("direct",ref); val sso = plan("sso",ref)
        assertEquals(setOf(ref,"v3/caddy/r3","v3/prometheus/r3","v3/node-exporter/r2","v2/postgres/r1"),direct.definitions.keys)
        assertEquals(mapOf("grafana" to "native"),direct.report.routeLabels)
        assertFalse("auth-gateway:" in routeText(direct)); assertFalse(GuestGrafanaAuth.wired(direct.definitions[ref]))
        assertEquals("application_sso",sso.report.routeLabels["grafana"]); assertFalse("prometheus" in sso.report.routeLabels)
        assertContains(routeText(sso),"grafana:3000")
        val fs = sso.definitions.values.toList(); val env = GuestGrafanaAuth.inputs(fs).getValue(GuestGrafanaAuth.env)
        for (setting in listOf("GF_AUTH_GENERIC_OAUTH_USE_PKCE=true", "GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true",
                "GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true", "GF_AUTH_OAUTH_ALLOW_INSECURE_EMAIL_LOOKUP=false", "GF_AUTH_BASIC_ENABLED=false"))
            assertContains(env.lines(),setting)
        assertEquals(listOf(GuestGrafanaAuth.origin + GuestGrafanaAuth.callback), GuestGrafanaAuth.client().getValue("redirectUris").jsonArray.map { it.jsonPrimitive.content })
    }
    @Test fun homeSsoKeepsCoreInChargeOfTheClientSession() {
        val ref = "v3/homeassistant/r1"; val direct = plan("direct",ref); val sso = plan("sso",ref)
        assertEquals(setOf(ref,"v3/caddy/r3","v2/postgres/r1"),direct.definitions.keys)
        assertEquals(mapOf("home-native" to "native"),direct.report.routeLabels)
        assertFalse(GuestHomeAuth.wired(direct.definitions[ref]))
        assertTrue(GuestHomeAuth.wired(sso.definitions[ref]))
        assertEquals("application_sso",sso.report.routeLabels["homeassistant"])
        assertFalse("home-native" in sso.report.routeLabels)
        val routes = routeText(sso)
        assertContains(routes,"/api/onboarding/users"); assertContains(routes,"homeassistant:8123")
        assertFalse("/auth/oidc/device" in routes); assertFalse("/auth/oidc/finish" in routes)
        val yaml = GuestLocalSiteInputs.forSelection(sso.definitions.values.toList()).getValue("homeassistant-configuration.yaml")
        for (setting in listOf("auth_providers: []", "require_existing_user: true", "automatic_user_linking: false",
                "disable_rfc7636: false", "tls_verify: true")) assertContains(yaml,setting)
        assertEquals(listOf(GuestHomeAuth.origin+GuestHomeAuth.callback), GuestHomeAuth.client().getValue("redirectUris").jsonArray.map { it.jsonPrimitive.content })
    }
    @Test fun jellyfinDirectInstallsOnlyPrivateMediaAndIngress() {
        val ref = "v3/jellyfin/r1"; val p = plan("direct",ref)
        assertEquals(setOf(ref,"v3/caddy/r3"),p.definitions.keys)
        assertEquals(mapOf("jellyfin" to "native"),p.report.routeLabels)
        val routes = routeText(p)
        assertContains(routes,"jellyfin.p0.home.arpa"); assertContains(routes,"jellyfin:8096")
        assertFalse("auth-gateway:" in routes); assertFalse("auth.p0.home.arpa" in routes)
        val sso = plan("sso", ref)
        assertEquals("application_sso",sso.report.routeLabels["jellyfin"])
        assertTrue(GuestMediaAuth.wired(sso.definitions[ref])); assertFalse(GuestMediaAuth.wired(p.definitions[ref]))
        assertContains(routeText(sso),"authenticatebyname")
        assertEquals(listOf(GuestMediaAuth.origin+GuestMediaAuth.callback), GuestMediaAuth.client().getValue("redirectUris").jsonArray.map { it.jsonPrimitive.content })
    }
    @Test fun documentsInheritFilesRatherThanRegisteringAnOfficeClient() {
        for (mode in listOf("direct","sso")) {
            val p = plan(mode,"v3/onlyoffice/r1")
            assertEquals("via:seafile",p.report.journeys["v3/onlyoffice/r1"])
            val routes = routeText(p)
            for (name in listOf("files.p0.home.arpa","office.p0.home.arpa","seafile-files:8443","onlyoffice-front:8443")) assertContains(routes,name)
            assertFalse("files-native.p0.home.arpa" in routes)
            if (mode == "direct") assertFalse("auth-gateway:" in routes)
            else assertContains(routes,"/api2/auth-token/")
        }
    }
    @Test fun mastodonUsesTheNativeSessionAndOneIssuedSubject() {
        val ref = "v3/mastodon/r5"
        val direct = plan("direct",ref); val sso = plan("sso",ref)
        assertEquals("native",direct.report.journeys[ref]); assertEquals("application_sso",sso.report.journeys[ref])
        assertFalse(GuestSocialAuth.wired(direct.definitions[ref])); assertTrue(GuestSocialAuth.wired(sso.definitions[ref]))
        assertFalse("auth-gateway:" in routeText(direct))
        val edge = routeText(sso); assertContains(edge,"social:8443"); assertContains(edge,"/auth/sign_in")
        assertEquals(listOf(GuestSocialAuth.origin+GuestSocialAuth.callback), GuestSocialAuth.client().getValue("redirectUris").jsonArray.map { it.jsonPrimitive.content })
    }
    @Test fun notebookIsAnAssignedHubWorkerNotAStandaloneRoute() {
        val note = "v3/jupyter-notebook/r1"; val hub = "v3/jupyterhub/r1"
        for (mode in listOf("direct","sso")) {
            val p = plan(mode,note)
            assertEquals("via:jupyterhub",p.report.journeys[note]); assertFalse(note in p.definitions)
            assertEquals(setOf("alice","bob"),p.definitions.getValue(hub).processes.filter { it.artifact == "jupyter-notebook" }.map { it.id }.toSet())
            assertEquals(mode == "sso",GuestHubRoster.oidc(p.definitions[hub]))
            val routes = routeText(p); assertContains(routes,"notebooks.p0.home.arpa"); assertContains(routes,"hub:8443")
            assertFalse("notebook:8888" in routes)
            if (mode == "direct") assertFalse("auth-gateway:" in routes)
        }
    }
    @Test fun operatorHubHasOneBoundWorkerAndNoLabPrincipals() {
        val base = JupyterHubRuntime.guestSiteInputs("notebooks.p0.home.arpa", separateNotebook = true) { "a".repeat(64) }
        val template = GuestHubRoster.operatorTemplates(base)
        val user = GuestHubRoster.operatorNotebook
        val path = "jupyterhub-hub-settings.json"
        val settings = Json.parseToJsonElement(template.getValue(path)).jsonObject
        val notebook = settings.getValue("servers").jsonObject
        assertEquals(setOf(user),notebook.keys)
        assertEquals(Json.parseToJsonElement(base.getValue(path)).jsonObject.getValue("servers").jsonObject.getValue("notelab"), notebook.getValue(user))
        val binding = settings.getValue("hubOidc").jsonObject
        assertEquals(GuestIdentitySiteInputs.OWNER_SUBJECT, binding.getValue("subjects").jsonObject.getValue(user).jsonPrimitive.content)
        assertTrue(settings.getValue("passwords").jsonObject.isEmpty())
        val worker = template.getValue("jupyterhub-notelab.env")
        for (part in listOf("JUPYTERHUB_USER=$user", "/users/$user/", "/user/$user/",
            "jupyterhub-user-$user", "servers!server=$user/", "servers!user=$user")) assertContains(worker,part)
        for (part in listOf("JUPYTERHUB_USER=notelab", "/users/notelab/", "/user/notelab/", "!user=notelab", "!server=notelab/")) assertFalse(part in worker)
        assertFailsWith<IllegalArgumentException> { GuestHubRoster.operatorTemplates(base + template) }
        val config = GuestHubRoster.oidcInputs(base,separateNotebook = true).getValue("jupyterhub-hub-config.py")
        assertEquals(2, Regex("worker_hosts\\[self.user.name]").findAll(config).count())
        assertContains(config,"if self.user.name not in self.assignments or self.name:")
        assertContains(config,"'strict_aud':True")
    }
    @Test fun nativeDeskKeepsThePrivateTlsFrontendWithoutTheIssuer() {
        val ref = "v3/erpnext/r1"
        val p = plan("direct",ref)
        assertEquals(setOf(ref,"v3/caddy/r3","v3/mariadb/r3","v3/valkey/r2"),p.definitions.keys)
        assertEquals(mapOf("erpnext" to "native"),p.report.routeLabels)
        val routes = routeText(p)
        for (s in listOf("erp.p0.home.arpa","erp:8443","/run/secrets/erp-ca.pem")) assertContains(routes,s)
        for (s in listOf("auth-gateway:4180","auth.p0.home.arpa","backend:8000")) assertFalse(s in routes,s)
    }
    @Test fun directChoresExposeOnlyTheNativeOrigin() {
        val ref = "v3/donetick/r3"
        val p = plan("direct",ref)
        assertEquals(setOf(ref,"v3/caddy/r3","v2/postgres/r1"),p.definitions.keys)
        assertEquals(mapOf("donetick-native" to "native"),p.report.routeLabels)
        val routes = routeText(p); assertContains(routes,"donetick-native.p0.home.arpa")
        assertFalse("donetick.p0.home.arpa" in routes); assertFalse("auth-gateway:" in routes)
        val s = plan("sso", ref)
        assertEquals("gated_application_sso",s.report.routeLabels["donetick"])
        assertFalse("donetick-native" in s.report.routeLabels)
        assertContains(routeText(s),"auth-gateway:4180")
        val fs = s.definitions.values.toList()
        val inputs = GuestLocalSiteInputs.forSelection(fs)
        assertContains(inputs.getValue("donetick-selfhosted.yaml"),"disable_password_auth: true")
        assertFalse("oidc-donetick" in inputs.getValue("donetick-actor-enroll.yaml"))
        assertContains(inputs.getValue("donetick-owner-signup.json"),GuestIdentitySiteInputs.OWNER_SUBJECT)
        assertContains(GuestIdentitySiteInputs.forSelection(fs).getValue("identity-realm.json"),GuestChoreAuth.origin+"/auth/oauth2")
    }
    @Test fun nativeMatrixKeepsDelegationButHasNoKeycloakPasswordFallback() {
        val ref = "v3/element/r2"
        val direct = plan("direct",ref); val sso = plan("sso",ref)
        assertEquals(setOf(ref,"v3/matrix-authentication-service/r3","v3/caddy/r3","v2/postgres/r1","v3/synapse/r1"),direct.definitions.keys)
        val local = direct.definitions.values.toList(); val upstream = sso.definitions.values.toList()
        val mas = local.single(GuestElementAuth::native)
        assertFalse(mas.processes.any { "identity-web" in it.networks || it.files.any { f -> f.file == "identity-ca.pem" } })
        assertFalse(listOf(mas.install,mas.restore).any { p -> p.dependencies.values.any { "keycloak" in it } })
        val config = GuestFederationSiteInputs.forSelection(local).getValue("mas.yaml")
        for (s in listOf("password_login_enabled: true","password_registration_enabled: false","kind: synapse","client_auth_method: none")) assertContains(config,s)
        for (s in listOf("upstream_oauth2:","client_id: matrix-mas","oidc-mas","https://auth.p0.home.arpa/realms")) assertFalse(s in config)
        val federated = GuestFederationSiteInputs.forSelection(upstream).getValue("mas.yaml")
        assertContains(federated,"passwords:\n  enabled: false"); assertContains(federated,"client_id: matrix-mas")
        assertFalse("identity-ca.pem" in GuestReleaseInputs.forFragment("v3/matrix-authentication-service/r3",mas).getValue("mas-runtime.env"))
        assertEquals("native",direct.report.journeys[ref]); assertEquals("application_sso",sso.report.journeys[ref])
        assertEquals(setOf("element","chat","matrix-auth","matrix","api.matrix"),direct.report.routeLabels.keys)
    }
    @Test fun directParentResolvesWithoutApplyingJourneyPolicyToPrivateProviders() {
        for ((mode, entry) in listOf("direct" to "native", "sso" to "application_sso")) {
            val p = plan(mode,"v3/mailserver/r1")
            assertEquals("via:sogo",p.report.journeys["v3/mailserver/r1"])
            assertEquals(entry,p.report.journeys["v3/sogo/r2"])
            assertContains(routeText(p),"groupware.p0.home.arpa")
            assertFalse(p.report.routeLabels.keys.any { it in setOf("mailserver", "imap", "smtp", "mail") })
        }
    }
}
