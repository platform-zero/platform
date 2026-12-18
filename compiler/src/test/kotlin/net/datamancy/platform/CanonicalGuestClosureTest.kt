package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CanonicalGuestClosureTest {
    private fun RuntimeQuadlets.renderGuest(spec: GuestDeployment): GuestQuadlets {
        val requests = spec.processes.mapNotNull { p ->
            (HomeAssistantRuntime.unitRequest(p) ?: GuestRtcAuth.unitRequest(p))?.let { p.id to it }
        }
        return renderGuest(GuestUnitPlan(spec, requests.toMap()))
    }

    private fun fragments(): List<GraphFragment> {
        val release = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        return release.jsonObject.getValue("fragments").jsonArray.map { ref ->
            checkNotNull(javaClass.getResourceAsStream("/fragments/${ref.jsonPrimitive.content}/fragment.yaml"))
                .use { GraphFragment.lint(it.readAllBytes()) }
        }
    }

    @Test fun `full closure uses real endpoint IDs and shared network declarations`() {
        val all = fragments()
        val kopia = all.single { it.product == "kopia" }
        assertEquals("kopia-repository", kopia.volumes.single().id)
        val boot = all - kopia
        val attachment = GuestNetworks.validateClosure(boot)
        assertContains(attachment.getValue("seafile-files"), "office-data")
        assertContains(attachment.getValue("caddy"), "wikijs-web")
        assertFalse(attachment.values.any { "portal-web" in it })
        assertContains(attachment.getValue("mail"), "mail-data")
        assertContains(attachment.getValue("social"), "mastodon-web")
        assertFalse("mastodon-rss-feature" in attachment)
        assertFalse("kopia" in attachment)

        val order = DependencyOrder.resolve(boot.flatMap { it.install.dependencies.entries }.associate { it.toPair() })
        val enroll = order.indexOf("mastodon-rss-account-bootstrap")
        assertTrue(order.indexOf("mastodon-rss-feature") in 0 until enroll)
        assertTrue(order.indexOf("social") in 0 until enroll)
        assertTrue(order.indexOf("mastodon-rss-publisher") > enroll)
        val rss = boot.single { it.product == "mastodon-rss-publisher" }
        assertEquals(listOf("mastodon-rss-publisher"), rss.restore.processes)
    }

    @Test fun `disposable MAS peer attaches only the two original daemons`() {
        val boot = fragments().filterNot { it.product == "kopia" }
        fun effectiveNetworks(graph: List<GraphFragment>): Map<String, Set<String>> {
            val inherited = GuestNetworks.validateClosure(graph)
            return graph.flatMap { it.processes }.associate { p ->
                p.id to (p.networks + inherited[p.id].orEmpty()).toSet()
            }
        }
        val default = effectiveNetworks(boot)
        assertTrue(default.values.none { GuestMasPeer.net in it })
        val peer = GuestMasPeer.wire(boot)
        val attached = effectiveNetworks(peer)
        assertEquals(setOf("mas", "synapse"), attached.filterValues { GuestMasPeer.net in it }.keys)
        assertEquals(default, attached.mapValues { (_, networks) -> networks - GuestMasPeer.net })
        val mas = peer.single { it.product == "matrix-authentication-service" }
        assertFalse(GuestMasPeer.net in mas.webNetworks)
        assertFailsWith<IllegalArgumentException> { GuestMasPeer.wire(peer) }
        assertFailsWith<NoSuchElementException> { GuestMasPeer.wire(boot.filterNot { it.product == "synapse" }) }
    }

    @Test fun `finance frontend gets the acquired Caddy executable capability only on the selected guest command`() {
        val all = fragments(); val release = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json"))).jsonObject
        val caps = release.getValue("imageFileCapabilities").jsonObject
        val frontend = all.single { it.product == "firefly-iii" }.processes.single { it.id == "firefly-native-api" }
        val caddy = all.single { it.product == "caddy" }.processes.single { it.id == "caddy" }; assertEquals(caddy.artifact, frontend.artifact)
        val digest = "sha256:" + "0".repeat(64); val image = AcquiredImage(caddy.artifact, "oci-archive", "caddy.oci",
            "localhost/caddy@$digest", "1".repeat(64), emptyList(), digest, "amd64", "linux")
        fun bind(p: FragmentProcess) = p.bind(image, emptyList()).copy(networks = listOf("net"), networkAliases = emptyList(),
            volumes = emptyList(), capabilities = caps.getValue(p.id).jsonArray.map { it.jsonPrimitive.content })
        val process = bind(frontend)
        fun spec(p: RuntimeProcess) = GuestDeployment(name = "vm", volumes = emptyList(), processes = listOf(bind(caddy), p))
        val unit = RuntimeQuadlets.renderGuest(spec(process)).files.getValue("p0v3-vm-firefly-native-api.container")
        assertContains(unit, "AddCapability=NET_BIND_SERVICE\n"); assertContains(unit, "DropCapability=all\n"); assertContains(unit, "NoNewPrivileges=true\n")
        for (changed in listOf(process.copy(imageId = "2".repeat(64)), process.copy(id = "other"), process.copy(entrypoint = "/bin/sh"),
                process.copy(command = listOf("version")), process.copy(capabilities = listOf("NET_ADMIN")))) {
            assertFailsWith<IllegalArgumentException> { GuestValidation.validateGuest(spec(changed)) }
        }
    }

    @Test fun `HA proxy trust belongs only to Caddy on the two-process guest link`() {
        val ha = RuntimeProcess("homeassistant", "localhost/fixture@sha256:" + "1".repeat(64), "2".repeat(64),
            1000, networks = listOf("home-web"), readiness = listOf("/bin/true"))
        val edge = ha.copy(id = "caddy", networks = listOf("edge", "home-web"))
        fun render(vararg processes: RuntimeProcess) = RuntimeQuadlets.renderGuest(GuestDeployment(name = "vm",
            volumes = emptyList(), processes = processes.toList(), networks = listOf("edge", "home-web"))).files
        val units = render(ha, edge)
        assertEquals("[Network]\nNetworkName=p0v3-vm-net-home-web\nInternal=true\nSubnet=172.30.250.0/29\n", units["p0v3-vm-net-home-web.network"])
        val ipBinding = units.values.flatMap { it.lines() }.filter { ":ip=" in it }
        assertEquals(listOf("Network=p0v3-vm-net-home-web.network:ip=172.30.250.6"), ipBinding)
        assertContains(units.getValue("p0v3-vm-caddy.container"), ipBinding.single())
        assertFailsWith<IllegalArgumentException> { render(ha, edge, ha.copy(id = "unrelated")) }
        assertFailsWith<IllegalArgumentException> { render(ha, edge.copy(networks = listOf("edge"))) }
        val home = HomeAssistantRuntime.guestSiteInputs().getValue("homeassistant-configuration.yaml")
        assertEquals("    - 172.30.250.6", home.substringAfter("  trusted_proxies:\n").lineSequence().takeWhile { it.startsWith(" ") }.single())
        assertContains(home, "  use_x_forwarded_for: true\n"); assertContains(home, "automation: !include automations.yaml\n")
    }

    @Test fun `HA guest honors only the native restart status with a bounded start rate`() {
        val app = RuntimeProcess("homeassistant", "localhost/ha@sha256:" + "1".repeat(64), "2".repeat(64),
            1000, networks = listOf("backend"), readiness = listOf("/bin/true"),
            entrypoint = "/usr/local/bin/python3", command = listOf("-m", "homeassistant", "--config", "/config"))
        fun unit(p: RuntimeProcess) = RuntimeQuadlets.renderGuest(GuestDeployment(name = "vm",
            volumes = emptyList(), processes = listOf(p), networks = listOf("backend"))).files.getValue("p0v3-vm-${p.id}.container")
        val normal = unit(app)
        assertContains(normal, "Restart=no\n")
        assertContains(normal, "RestartForceExitStatus=100\nRestartSec=3s\n")
        assertContains(normal, "StartLimitIntervalSec=30min\nStartLimitBurst=3\n")
        for (other in listOf(app.copy(command = listOf("/run/secrets/recovery-guard.py")), app.copy(id = "unrelated"))) {
            assertContains(unit(other), "Restart=no\n")
            assertFalse(unit(other).contains("RestartForceExitStatus="))
            assertFalse(unit(other).contains("StartLimitBurst="))
        }
    }

    @Test fun `shared Valkey orders only foreign network jobs after its unchanged native probe`() {
        val image = "localhost/fixture@sha256:" + "1".repeat(64)
        val cache = RuntimeProcess("valkey", image, "2".repeat(64), 999, networks = listOf("cache", "shared"),
            readiness = listOf("/bin/sh", "-ec", "test native-ping = PONG"))
        val gateway = cache.copy(id = "auth-gateway", networks = listOf("cache", "edge"), dependencies = listOf("valkey"))
        val other = cache.copy(id = "unrelated", networks = listOf("storage"))
        fun render(v: RuntimeProcess, g: RuntimeProcess) = RuntimeQuadlets.renderGuest(GuestDeployment(
            name = "vm", volumes = emptyList(), processes = listOf(other, g, v),
            networks = listOf("storage", "shared", "edge", "cache")))
        val alone = render(cache, gateway.copy(dependencies = emptyList()))
        val full = render(cache, gateway)
        val key = "p0v3-vm-valkey.container"
        val unit = full.files.getValue(key)
        val before = unit.lineSequence().filter { it.startsWith("Before=") }.toList()
        assertEquals(listOf("Before=p0v3-vm-net-edge-network.service", "Before=p0v3-vm-net-storage-network.service"), before)
        assertEquals(alone.files.getValue(key), unit.lines().filterNot { it.startsWith("Before=") }.joinToString("\n"))
        assertEquals(alone.files.getValue("p0v3-vm-unrelated.container"), full.files.getValue("p0v3-vm-unrelated.container"))
        assertContains(full.files.getValue("p0v3-vm-auth-gateway.container"), "Requires=p0v3-vm-valkey.service\n")
        // A future hard prerequisite could need a deferred network: do not emit a cycle.
        assertFailsWith<IllegalArgumentException> { render(cache.copy(dependencies = listOf("unrelated")), gateway) }
    }

    @Test fun `wide shared guest bounds starts without changing initializer identity or adding hard edges`() {
        val nets = (0 until 32).map { "lan-$it" }
        val cache = RuntimeProcess("valkey", "localhost/fixture@sha256:" + "1".repeat(64), "2".repeat(64),
            999, networks = nets.take(2), readiness = listOf("/bin/true"))
        val init = cache.copy(id = "small-init", networks = nets.takeLast(1), oneShot = true, readiness = emptyList())
        val gateway = cache.copy(id = "auth-gateway", dependencies = listOf("valkey", "small-init"))
        fun render(networks: List<String>) = RuntimeQuadlets.renderGuest(GuestDeployment(name = "vm",
            volumes = emptyList(), processes = listOf(gateway.copy(networks = networks.sorted()), init, cache),
            networks = networks))
        val small = render(nets.take(2) + nets.last())
        val wide = render(nets)
        val tag = "\n# Guest start window (order only)\n[Unit]\n"
        assertEquals(small.initializers, wide.initializers)
        assertEquals(wide, render(nets.reversed()))
        assertEquals(small.files.getValue("p0v3-vm-small-init.container"), wide.files.getValue("p0v3-vm-small-init.container").substringBefore(tag))
        val keys = nets.take(2).sorted().map { "p0v3-vm-net-$it.network" } + "p0v3-vm-valkey.container" +
            nets.drop(2).sorted().map { "p0v3-vm-net-$it.network" } + listOf("p0v3-vm-small-init.container", "p0v3-vm-auth-gateway.container")
        assertEquals(keys.toSet(), wide.files.keys)
        for ((i, key) in keys.withIndex()) {
            val unit = wide.files.getValue(key)
            if (i < 4) assertFalse(tag in unit) else {
                val prior = keys[i-4].replace(".network", "-network.service").replace(".container", ".service")
                assertEquals("After=$prior\n", unit.substringAfter(tag))
            }
        }
    }

    @Test fun `wide start lane retains but does not repeat a native dependency`() {
        val nets = (0 until 32).map { "lan-$it" }
        val proc = RuntimeProcess("valkey", "localhost/fixture@sha256:" + "1".repeat(64), "2".repeat(64),
            999, networks = nets, readiness = listOf("/bin/true"))
        val gateway = proc.copy(id = "auth-gateway", dependencies = listOf("valkey"))
        val workers = listOf("b", "c", "d").map { proc.copy(id = "worker-$it") }
        val last = proc.copy(id = "worker-e", dependencies = listOf("auth-gateway"))
        val rendered = RuntimeQuadlets.renderGuest(GuestDeployment(name = "vm", volumes = emptyList(),
            processes = listOf(proc, gateway, last) + workers, networks = nets))
        val unit = rendered.files.getValue("p0v3-vm-worker-e.container")
        assertEquals(1, unit.lines().count { it == "After=p0v3-vm-auth-gateway.service" })
        assertEquals(1, unit.lines().count { it == "Requires=p0v3-vm-auth-gateway.service" })
    }

    @Test fun `guest PKI is selected from the graph and never guesses private key readers`() {
        val all = fragments()
        val pg = all.single { it.product == "postgres" }
        val refs = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json"))).jsonObject
            .getValue("fragments").jsonArray.map { it.jsonPrimitive.content }
        val plan = CanonicalGuestPki.plan(refs.zip(all).toMap()); val files = plan.outputs.associateBy { it.name }
        assertEquals(all.flatMap { it.inputs }.map { it.name }.filter { it.endsWith(".pem") }.toSet(), files.keys)
        assertEquals(59, files.values.count { it.purpose == FragmentInputPurpose.RUNTIME })
        assertEquals(files.getValue("postgres-ca.pem").refs, files.getValue("firefly-db-ca.pem").refs)
        assertEquals(files.getValue("mastodon-ca.pem").refs, files.getValue("mastodon-rss-ca.pem").refs)
        assertEquals(listOf("postgres-key.pem", "postgres.pem"), CanonicalGuestPki.plan(mapOf("v2/postgres/r1" to pg)).outputs.map { it.name })
        assertTrue(CanonicalGuestPki.plan(emptyMap()).rows().isEmpty())
        val server = pg.processes.single { it.id == "postgres" }
        val other = server.copy(id = "other", userId = 1234)
        assertFailsWith<IllegalArgumentException> {
            CanonicalGuestPki.plan(mapOf("v2/postgres/r1" to pg.copy(processes = pg.processes + other, inputs = pg.inputs.map {
                if (server.id in it.consumers) it.copy(consumers = it.consumers + other.id) else it
            })))
        }
    }

    @Test fun `wiki runtime may truncate only the derived navigation tree`() {
        val wiki = fragments().single { it.product == "wikijs" }
        val finalize = wiki.processes.single { it.id == "wikijs-db-finalize" }.command.joinToString("\n")
        assertEquals(listOf("GRANT TRUNCATE ON TABLE public.\"pageTree\" TO wikijs;"),
            finalize.lineSequence().filter { it.contains("TRUNCATE", ignoreCase = true) }.map(String::trim).toList())
        assertContains(finalize, "ALTER ROLE wikijs_migrate NOLOGIN;")
    }

    @Test fun `shared bus rejects unrelated reuse and an attachment rejects a foreign endpoint`() {
        val boot = fragments().filterNot { it.product == "kopia" }
        val wiki = boot.single { it.product == "wikijs" }
        val networkError = assertFailsWith<IllegalArgumentException> {
            GuestNetworks.validateClosure(boot - wiki + wiki.copy(networks = wiki.networks + "metrics-private"))
        }
        assertContains(networkError.message.orEmpty(), "Undeclared peer of shared network metrics-private")
        val endpointError = assertFailsWith<IllegalArgumentException> {
            GuestNetworks.validateClosure(boot - wiki + wiki.copy(providerProcesses =
                wiki.providerProcesses + ("keycloak" to listOf("social"))))
        }
        assertContains(endpointError.message.orEmpty(), "process IDs not supplied by keycloak")
    }
}
