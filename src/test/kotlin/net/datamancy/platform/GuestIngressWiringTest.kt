package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class GuestIngressWiringTest {
    private fun sources(): Map<String, GraphFragment> = Json.parseToJsonElement(
        Files.readString(Path.of("release/p0-canonical-full.json"))).jsonObject.getValue("fragments").jsonArray
        .map { it.jsonPrimitive.content }.associateWith { ref ->
            checkNotNull(javaClass.getResourceAsStream("/fragments/$ref/fragment.yaml")).use {
                GraphFragment.lint(it.readAllBytes())
            }
        }

    @Test fun `full guest projection owns declared upstream edges and no extra data networks`() {
        val source = sources().values.toList()
        val graph = GuestIngressWiring.project(source)
        val caddy = graph.single { it.product == "caddy" }.processes.single()
        val routes = GuestIngressWiring.selectedManifest(graph)!!.integratedReference!!.modules.flatMap { module ->
            module.privateRoutes.map { module.id to it }
        }
        val attached = CanonicalGuestCompiler.validateClosure(graph.filterNot { it.product == "kopia" })
        val native = routes.filter { it.second.process != null }
        assertTrue(native.size >= 32)
        assertTrue(native.none { it.first in setOf("alertmanager", "ntfy", "alloy", "loki") })
        assertEquals(setOf("grafana", "prometheus"), native.map { it.first }.intersect(setOf("grafana", "prometheus")))
        assertTrue("wikijs-web" in attached.getValue("caddy"))
        assertEquals(source.single { it.product == "caddy" }.networks.toSet() + native.map { it.second.network!! },
            caddy.networks.toSet())
        for ((owner, route) in native) {
            val peer = graph.single { it.product == owner }.processes.single { it.id == route.process }
            assertTrue(route.network in peer.networks && route.network in caddy.networks && !peer.oneShot)
        }
        assertEquals(setOf("guard-data"), (attached.getValue("caddy") + caddy.networks)
            .filterNot { it.endsWith("-web") || it == "ingress-control" }.toSet()) // existing CrowdSec peer
        assertTrue(routes.none { it.second.special in GuestIngressWiring.unselectedControls ||
            it.first in setOf("keykeeper", "openbao", "kopia") })
        assertTrue(routes.any { it.second.special == "auth-gateway" })
        assertEquals(source.single { it.product == "openbao" }, graph.single { it.product == "openbao" })
        for ((original, projected) in source.zip(graph)) {
            for (phase in listOf(FragmentPhase.INSTALL, FragmentPhase.RESTORE)) {
                val before = original.phase(phase)
                val expected = if (original.product == "firefly-iii") before.copy(dependencies = before.dependencies +
                    ("firefly-sso" to listOf("firefly", "keycloak", "caddy"))) else before
                assertEquals(expected, projected.phase(phase))
            }
        }
        assertEquals(source.flatMap { it.processes }.map { it.id }, graph.flatMap { it.processes }.map { it.id })
        assertEquals(graph, GuestIngressWiring.project(graph))
    }

    @Test fun `TLS mounts resolve exact CA targets and cross UID copies are caddy only`() {
        val source = sources()
        val projected = GuestIngressWiring.project(source.values.toList())
        val caddy = projected.single { it.product == "caddy" }.processes.single()
        val files = caddy.files.toSet()
        val mounts = mapOf(
            "jupyterhub-ca.pem" to "hub-ca.pem", "onlyoffice-office-ca.pem" to "onlyoffice-ca.pem",
            "identity-ca.pem" to "identity-ca.pem", "seafile-ca.pem" to "seafile-ca.pem",
            "sogo-ca.pem" to "sogo-ca.pem", "erp-ca.pem" to "erp-ca.pem",
            "opensearch-ca.pem" to "opensearch-ca.pem", "mastodon-ca.pem" to "mastodon-ca.pem",
            "searxng-ca.pem" to "searxng-ca.pem", "wikijs-ca.pem" to "wikijs-ca.pem"
        )
        assertEquals(mounts.map { (input, target) -> RuntimeFile(input, "/run/secrets/$target") }.toSet(),
            files.filter { it.file.endsWith("-ca.pem") }.toSet())
        val plan = CanonicalGuestPki.plan(source.keys.zip(projected).toMap())
        val outputs = plan.outputs.associateBy { it.name }
        for (front in CanonicalPrivateIngressTrust.frontLeaves.filter { f -> projected.any { it.product == f.product } }) {
            val owner = projected.single { it.product == front.product }
            val mountsForHost = front.guestFiles(owner, caddy)
            assertTrue(files.containsAll(mountsForHost))
            val leaf = outputs.getValue(mountsForHost.first().file).refs.single().substringAfter(':')
            assertTrue(GuestIngressWiring.guestHost(front.hostname) in plan.identities.single { it.id == leaf }.dns)
        }
        for ((base, uid) in mapOf("sogo" to 994, "finance-ingress" to 33)) {
            for (suffix in listOf("web.pem", "web-key.pem")) {
                val original = outputs.getValue("$base-$suffix")
                val scoped = outputs.getValue("$base-caddy-$suffix")
                assertEquals(original.refs, scoped.refs)
                assertEquals("1000:1000", scoped.reader) // site-pki publishes non-root readers at 0400
                assertFalse(caddy.files.any { it.file == original.name })
            }
            assertEquals("$uid:$uid", outputs.getValue("$base-web-key.pem").reader)
        }
    }

    @Test fun `partial identity plus search has only issuer DNS and its selected trust`() {
        val source = sources().values.toList()
        val partial = source.filter { it.product in setOf("postgres", "keycloak", "opensearch", "caddy") }
        val projected = GuestIngressWiring.project(partial)
        CanonicalGuestCompiler.validateClosure(projected)
        val caddy = projected.single { it.product == "caddy" }.processes.single()
        assertEquals(setOf("ingress-control", "identity-web", "opensearch-web"), caddy.networks.toSet())
        assertEquals(listOf(RuntimeNetworkAlias("identity-web", "auth.p0.home.arpa")), caddy.networkAliases)
        assertEquals(setOf("identity-ca.pem", "opensearch-ca.pem"),
            caddy.files.map { it.file }.filter { it.endsWith("-ca.pem") }.toSet())
        val noCaddy = source.filterNot { it.product == "caddy" }
        assertEquals(noCaddy, GuestIngressWiring.project(noCaddy))
        assertNull(GuestIngressWiring.selectedManifest(noCaddy))
        val full = GuestIngressWiring.project(source)
        val names = full.single { it.product == "caddy" }.processes.single().networkAliases.toSet()
        assertEquals(setOf(RuntimeNetworkAlias("identity-web", "auth.p0.home.arpa"),
            RuntimeNetworkAlias("seafile-web", "office.p0.home.arpa"),
            RuntimeNetworkAlias("onlyoffice-web", "files.p0.home.arpa"),
            RuntimeNetworkAlias("firefly-importer-web", "firefly.p0.home.arpa"),
            RuntimeNetworkAlias("synapse-web", "matrix.p0.home.arpa"),
            RuntimeNetworkAlias("synapse-web", "matrix-rtc.p0.home.arpa")), names)
        // Selecting Synapse alone must not add the MatrixRTC authorizer's private aliases.
        val withoutRtc = GuestIngressWiring.project(source.filterNot { it.product == "livekit" })
        val remainingNames = withoutRtc.single { it.product == "caddy" }.processes.single().networkAliases
        assertEquals(names.filterNot { it.network == "synapse-web" }.toSet(), remainingNames.toSet())
        assertTrue(full.single { it.product == "seafile" }.processes.single { it.id == "seafile-backend" }
            .networks.contains("seafile-web"))
    }

    @Test fun `issuer readiness and network options preserve private authenticated lookup`() {
        val source = sources().values.toList()
        val graph = GuestIngressWiring.project(source)
        val caddy = graph.single { it.product == "caddy" }.processes.single()
        val original = source.single { it.product == "caddy" }.processes.single()
        assertEquals(listOf("/bin/sh", "-ec"), caddy.readiness.take(2))
        val probe = caddy.readiness.last()
        assertTrue(original.readiness.joinToString(" ") in probe)
        assertTrue("--cacert /run/secrets/identity-ca.pem" in probe)
        assertTrue("${GuestIdentitySiteInputs.ISSUER}/.well-known/openid-configuration" in probe)
        assertTrue("\"issuer\":\"${GuestIdentitySiteInputs.ISSUER}\"" in probe)
        assertTrue("p0-status=200" in probe)

        val runtime = RuntimeProcess(caddy.id, "caddy", "0".repeat(64),
            caddy.userId, caddy.groupId, entrypoint = caddy.entrypoint, command = caddy.command,
            files = caddy.files, readiness = caddy.readiness, networks = caddy.networks,
            networkAliases = caddy.networkAliases)
        val aliases = requireNotNull(RuntimeQuadlets.guestNetworkAliases(runtime))
        assertEquals(caddy.networks.toSet(), aliases.keys)
        for ((network, names) in aliases) {
            assertEquals(listOf("caddy") + caddy.networkAliases.filter { it.network == network }.map { it.host }, names)
        }
        assertEquals(listOf("identity-web"), aliases.filterValues { "auth.p0.home.arpa" in it }.keys.toList())
        assertNull(RuntimeQuadlets.guestNetworkAliases(runtime.copy(networkAliases = emptyList())))
        assertFailsWith<IllegalArgumentException> {
            RuntimeQuadlets.guestNetworkAliases(runtime.copy(networkAliases = runtime.networkAliases +
                RuntimeNetworkAlias("not-attached", "auth.p0.home.arpa")))
        }

        for (id in listOf("auth-gateway", "firefly-sso", "firefly-importer-sso")) {
            assertEquals(source.flatMap { it.processes }.single { it.id == id },
                graph.flatMap { it.processes }.single { it.id == id })
        }
    }

    @Test fun `rejects undeclared web peers and unexported upstream trust`() {
        val source = sources().values.toList()
        val search = source.single { it.product == "opensearch" }
        assertFailsWith<IllegalArgumentException> {
            GuestIngressWiring.project(source - search + search.copy(webNetworks = emptyList()))
        }
        assertFailsWith<IllegalArgumentException> {
            GuestIngressWiring.project(source - search + search.copy(exportedInputs = search.exportedInputs - "opensearch-ca.pem"))
        }
    }
}
