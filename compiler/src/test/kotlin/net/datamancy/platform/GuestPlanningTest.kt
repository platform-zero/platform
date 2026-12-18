package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

class GuestPlanningTest {
    private fun plan(product: String) = GuestPlanning.resolve(Files.readString(
        Path.of("qualification/journeys/$product/stack-sso.json")))

    @Test fun reviewedBindingsRequireExactRevisionsAndPreserveIdentity() {
        val ref = "v3/homeassistant/r1"
        val raw = plan("homeassistant").boot.single { it.product == "homeassistant" }
        val binding = GuestApplication(ref, "home") { f, _, _ -> f }
        val registry = GuestApplications(listOf(binding))
        registry.validate(mapOf(ref to "home", "v3/plain/r1" to "unchanged"))
        assertFailsWith<IllegalArgumentException> { GuestApplications(listOf(binding, binding)) }
        for (wrong in listOf(emptyMap(), mapOf(ref to "other"), mapOf("v3/homeassistant/r2" to "home"))) {
            assertFailsWith<IllegalArgumentException> { registry.validate(wrong) }
        }
        val bad = GuestApplications(listOf(binding.copy(project = { f, _, _ -> f.copy(product = "other") })))
        assertFailsWith<IllegalArgumentException> { bad.project(ref, raw, GuestAuthGraph.Mode.sso, false) }
        assertFailsWith<IllegalArgumentException> { registry.project(ref, raw.copy(revision = 2), GuestAuthGraph.Mode.sso, false) }
    }

    @Test fun bootstrapAccessIsNotImpliedByDeploymentOrAnExplicitNetworkEdge() {
        val boot = plan("planka").boot
        val board = boot.single { it.product == "planka" }
        val extra = board.processes.map { if (it.id == "planka") it.copy(networks = it.networks + "db-admin") else it }
        assertFailsWith<IllegalArgumentException> { GuestNetworks.validateClosure(boot - board + board.copy(processes = extra)) }
        val job = board.processes.first { "db-admin" in it.networks }
        val cold = board.restore.copy(processes = board.restore.processes + job.id)
        assertFailsWith<IllegalArgumentException> { GuestNetworks.validateClosure(boot - board + board.copy(restore = cold)) }
        assertFailsWith<IllegalArgumentException> { GuestBootstrapLinks.validate(boot, mapOf("planka" to setOf("db-admin"))) }
    }

    @Test fun applicationsCannotShareACallback() {
        val client = GuestHomeAuth.client()
        val other = kotlinx.serialization.json.JsonObject(GuestBoardAuth.client() +
            ("redirectUris" to client.getValue("redirectUris")))
        assertFailsWith<IllegalArgumentException> {
            GuestRealm.checkCallbacks(kotlinx.serialization.json.JsonArray(listOf(client, other)))
        }
    }

    @Test fun databaseAdaptersCannotChangeProviderOrSiblingInputs() {
        val home = plan("homeassistant").boot.single { it.product == "homeassistant" }
        val original = mutableMapOf("recorder-db-admin.env" to "provider", "planka-runtime.env" to "peer")
        val files = GuestDatabaseFiles(home, GuestHomeAuth.database, original, "", "", "", "")
        for (name in original.keys) {
            assertFailsWith<IllegalArgumentException> { files.read(name) }
            assertFailsWith<IllegalArgumentException> { files.update(name) { "changed" } }
        }
        assertFailsWith<IllegalArgumentException> { files.add("other.env", "intruder") }
        assertEquals(mapOf("recorder-db-admin.env" to "provider", "planka-runtime.env" to "peer"), original)
    }

    @Test fun interfaceAndRestartRequestsCannotIntroduceNewLinksOrUnitDirectives() {
        val p = RuntimeProcess("app", "localhost/fixture@sha256:" + "1".repeat(64), "2".repeat(64), 1000,
            networks = listOf("private"), readiness = listOf("/bin/true"))
        fun policy(request: GuestUnitRequest) = GuestUnitPolicy(listOf(p), mapOf(p.id to request))
        assertFailsWith<IllegalArgumentException> { policy(GuestUnitRequest(interfaces = mapOf("other" to "ice0"))) }
        assertFailsWith<IllegalArgumentException> { policy(GuestUnitRequest(interfaces = mapOf("private" to "ice0\nExec=x"))) }
        assertFailsWith<IllegalArgumentException> { policy(GuestUnitRequest(restartStatus = 0)) }
        val valid = GuestUnitRequest(interfaces = mapOf("private" to "new0"), restartStatus = 42)
        val spec = GuestDeployment(name = "vm", volumes = emptyList(), processes = listOf(p), networks = p.networks)
        val unit = RuntimeQuadlets.renderGuest(GuestUnitPlan(spec, mapOf(p.id to valid))).files.getValue("p0v3-vm-app.container")
        assertContains(unit, "Network=p0v3-vm-net-private.network:interface_name=new0\n")
        assertContains(unit, "RestartForceExitStatus=42\n")
    }
}
