package net.datamancy.platform

import kotlin.test.*
import kotlinx.serialization.json.*

class GuestOpenBaoAuthTest {
    private val load = { ref: String -> requireNotNull(javaClass.getResourceAsStream("/fragments/$ref/fragment.yaml")).use { GraphFragment.lint(it.readAllBytes()) } }
    private val roots = listOf(GuestOpenBaoAuth.ref)

    @Test fun privateGuestHasNativeUIAndIssuerButNoRouteOrBootstrap() {
        for (profile in listOf("human", "parity")) {
            val plan = requireNotNull(GuestAuthGraph.resolve(2, "sso", roots, false, profile, load))
            val wired = GuestIngressWiring.project(GuestOwnerMail.wire(plan.definitions.values.toList()), plan)
            GuestNetworks.validateClosure(wired)
            val bao = wired.single { it.product == "openbao" }
            val original = load(roots.single())
            assertEquals(original.install, bao.install); assertEquals(original.restore, bao.restore)
            assertEquals(original.processes.single().command, bao.processes.single().command)
            assertTrue("identity-web" in bao.processes.single().networks)
            assertTrue(bao.processes.single().files.any { it.file == "identity-ca.pem" })
            assertEquals(setOf("keycloak", "keycloak-auth"), plan.report.routeLabels.keys)
            assertFalse("bao" in GuestIngressInputs.forSelection(wired, plan).getValue("caddy.json"))
            val pki = CanonicalGuestPki.plan(plan.definitions.mapValues { (_, f) -> wired.single { it.product == f.product } })
            assertEquals(listOf("bao"), pki.identities.single { it.id == "bao" }.dns)
            assertContains(pki.identities.single { it.id == "keycloak" }.dns, "auth.p0.home.arpa")
            assertEquals(listOf("ca:keycloak"), pki.outputs.single { it.name == "identity-ca.pem" }.refs)
            val files = GuestSiteRender.plan(wired, auth = plan).associate { it.name to it.text }
            val config = files.getValue("bao.hcl")
            assertContains(config, "ui = true"); assertFalse("seal \"" in config)
            val delivery = GuestOpenBaoAuth.clients(GuestOwnerMail.templates(files), profile)
            val roster = GuestOpenBaoAuth.roster(delivery)
            val mail = Json.parseToJsonElement(roster.getValue("mail-users.json")).jsonObject.keys
            assertEquals(setOf("mailbox", "sender", "baoalice", "baobob"), mail)
            assertContains(files.getValue("mail-bootstrap.py"), "set(users) != {'mailbox', 'sender', 'baoalice', 'baobob'}")
            assertFalse("baoalice" in MailRuntime.siteBootstrapScript(ownerMailCapable = true))
            val realm = Json.parseToJsonElement(roster.getValue("identity-realm.json")).jsonObject
            val users = realm.getValue("users").jsonArray.drop(1).map { it.jsonObject }
            val actors = users.filter { "serviceAccountClientId" !in it }
            val machines = users - actors.toSet()
            assertEquals(if (profile == "human") 0 else 2, machines.size)
            assertTrue(machines.all { "credentials" !in it && "clientRoles" !in it && it.getValue("groups").jsonArray.isEmpty() })
            assertEquals(listOf("baoalice", "baobob"), actors.map { it.getValue("username").jsonPrimitive.content })
            assertTrue(actors.all { it.getValue("groups").jsonArray.isEmpty() && "clientRoles" !in it && "CONFIGURE_TOTP" in it.toString() })
            val cs = realm.getValue("clients").jsonArray.map { it.jsonObject }.filter { it.getValue("clientId").jsonPrimitive.content.startsWith("keykeeper-") }
            assertEquals(if (profile == "human") 1 else 3, cs.size)
            assertEquals(cs.size, cs.map { it["secret"] }.distinct().size)
            val human = cs.first()
            assertEquals(listOf(NativeBaoCandidate.UI_CALLBACK, NativeBaoCandidate.CLI_CALLBACK), human.getValue("redirectUris").jsonArray.map { it.jsonPrimitive.content })
            assertEquals(JsonPrimitive("S256"), human.getValue("attributes").jsonObject["pkce.code.challenge.method"])
            assertTrue(cs.all { it["publicClient"] == JsonPrimitive(false) && it["directAccessGrantsEnabled"] == JsonPrimitive(false) && "group-membership" !in it.toString() })
            assertTrue(cs.drop(1).all { it["serviceAccountsEnabled"] == JsonPrimitive(true) && it["standardFlowEnabled"] == JsonPrimitive(false) && it.getValue("redirectUris").jsonArray.isEmpty() })
        }
    }

    @Test fun integratedKeepsTheOriginalCatalogAndRoutes() {
        val canonical = Json.parseToJsonElement(java.io.File("release/p0-canonical-full.json").readText()).jsonObject
        val refs = canonical.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }
        val baseline = requireNotNull(GuestAuthGraph.resolve(2,"sso",refs,true,load))
        val plan = requireNotNull(GuestAuthGraph.resolve(2,"sso",refs,true,"human",load))
        val combined = MailRuntime.siteBootstrapScript(true, sogoSsoRoster = true, fullStack = true, baoRoster = true)
        assertContains(combined, "'callphonenonmember', 'baoalice', 'baobob'}")
        assertEquals(baseline.report.routeLabels,plan.report.routeLabels)
        assertEquals(baseline.report.journeys,plan.report.journeys - GuestOpenBaoAuth.ref)
        assertEquals(baseline.definitions - GuestOpenBaoAuth.ref,plan.definitions - GuestOpenBaoAuth.ref)
    }

    @Test fun selectedCompilerClosuresReachArchiveGateWithoutMedia() {
        val root = kotlin.io.path.createTempDirectory("bao-selection-").toFile()
        try {
            val file = root.resolve("selection.json")
            val output = root.resolve("bundle")
            val refs = Json.parseToJsonElement(java.io.File("release/p0-canonical-full.json").readText()).jsonObject.getValue("fragments")
            for (full in listOf(false, true)) for (profile in listOf("human", "parity")) {
                file.writeText(buildJsonObject {
                    put("schemaVersion", 2); put("authMode", "sso"); put("fullStack", full)
                    put("fragments", if (full) refs else JsonArray(roots.map(::JsonPrimitive)))
                    put("disposableOpenBao", profile)
                }.toString())
                val blocked = assertFailsWith<IllegalArgumentException> {
                    CanonicalGuestCompiler.compile(file.toPath(), root.toPath(), output.toPath(), "unavailable")
                }
                assertContains(blocked.message.orEmpty(), "Missing OCI archives")
                assertContains(blocked.message.orEmpty(), "openbao.oci")
                assertFalse(output.exists())
            }
        } finally { root.deleteRecursively() }
    }

    @Test fun explicitOnly() {
        for (choice in listOf(null,"live","")) assertFails { GuestAuthGraph.resolve(2, "sso", roots, false, choice, load) }
        assertFails { GuestAuthGraph.resolve(2, "direct", roots, false, "human", load) }
        assertFails { GuestAuthGraph.resolve(2, "sso", roots + "v3/keycloak/r3", false, "human", load) }
    }
}
