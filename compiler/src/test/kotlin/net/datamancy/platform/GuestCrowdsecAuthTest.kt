package net.datamancy.platform

import kotlin.test.*

class GuestCrowdsecAuthTest {
    private val ref = "v3/crowdsec/r1"
    private fun plan(mode: String) = requireNotNull(GuestAuthGraph.resolve(2, mode, listOf(ref)) { path ->
        requireNotNull(javaClass.getResourceAsStream("/fragments/$path/fragment.yaml")).use { GraphFragment.lint(it.readAllBytes()) }
    })

    @Test fun localAgentNeedsNoProbeCredential() {
        for (mode in listOf("direct", "sso")) {
            val init = plan(mode).definitions.getValue(ref).processes.single { it.id == "crowdsec-guard-init" }
            val script = init.command.last()
            assertContains(script, "machines add p0-local-agent --auto")
            assertFalse(listOf("bouncers add", "bouncer-key", "private-probe", "private-fixture").any(script::contains))
        }
    }

    @Test fun directIsAnIndependentPrivateCliGraph() {
        val p = plan("direct"); assertEquals(listOf("v2/postgres/r1", ref), p.report.fragments)
        val f = p.definitions.getValue(ref)
        assertTrue(f.providers.isEmpty()); assertTrue(f.providerNetworks.isEmpty())
        assertEquals(setOf("crowdsec-guard-init", "guard"), f.install.processes.toSet())
        assertEquals(listOf("guard"), f.restore.processes)
        GuestNetworks.validateClosure(listOf(f))
        assertTrue(GuestIngressInputs.forSelection(listOf(f), p).isEmpty())
    }

    @Test fun ssoUsesTheScopedWorkerNotLapiIngress() {
        val p = plan("sso")
        assertTrue(p.report.fragments.containsAll(listOf("v3/keycloak/r3", "v3/keycloak-auth-gateway/r1", "v3/caddy/r3")))
        val wired = GuestIngressWiring.project(GuestOwnerMail.wire(p.definitions.values.toList()), p)
        val guard = wired.single { it.product == "crowdsec" }
        val worker = guard.processes.single { it.id == GuestCrowdsecAuth.console }
        assertTrue(worker.files.none { it.file.endsWith("key.pem") }); assertEquals(listOf("guard-data"), worker.networks)
        assertEquals(listOf("guard"), guard.install.dependencies[worker.id]); assertEquals(listOf("guard"), guard.restore.dependencies[worker.id])
        val topology = GuestNetworks.validateClosure(wired)
        assertFalse("guard-data" in topology["caddy"].orEmpty())
        val routes = GuestIngressInputs.forSelection(wired, p).getValue("caddy.json")
        assertContains(routes, GuestCrowdsecAuth.host); assertContains(routes, "unix/${GuestCrowdsecAuth.socket}")
        assertFalse("guard:8443" in routes); assertFalse("prometheus:9090" in routes)
    }
}
