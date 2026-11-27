package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Offline only: no subprocess, sockets, sudo, systemd or Podman. */
class PortableCapacityAdmissionTest {
    private val graph = "/var/lib/cedar/graph"
    private val run = "/run/cedar/store"
    private val cid = "1".repeat(64)
    private val fingerprint = "2".repeat(64)
    private val spec = PrivateDeploymentSpec(name = "q-123456abcdef-v2", volumes = emptyList(),
        processes = listOf(RuntimeProcess("web", "localhost/example", "3".repeat(64), userId = 1234)))
    private val owner = RuntimeCapacityCensus.Member(spec, fingerprint)
    private val row = "$cid\tp0v3-live-${spec.name}-web\trunning\t${spec.name}\t$fingerprint\n"
    private val inventoryPrefixes = listOf(listOf("info"), listOf("ps", "-a"), listOf("ps", "-aq"),
        listOf("pod", "ps"), listOf("volume", "ls"), listOf("network", "ls"), listOf("secret", "ls"))

    private fun fixture(call: MutableList<List<String>> = mutableListOf(), snapshot: String = "", ids: String = "",
        volumes: String = "", graphRoot: String = graph, bridge: String = ""): RuntimeCommands = RuntimeCommands { args ->
        require(RuntimeStore.CANONICAL_V2.portableReadbackAllowed(args))
        call += args
        val text = when (args.take(2)) {
            listOf("info", "--format") -> """{"store":{"graphRoot":"$graphRoot","runRoot":"$run"},"host":{"freeLocks":null}}"""
            listOf("ps", "-a") -> snapshot
            listOf("ps", "-aq") -> ids
            listOf("volume", "ls") -> volumes
            listOf("network", "ls") -> bridge
            listOf("network", "inspect") ->
                """[{"name":"podman","driver":"bridge","subnets":[{"subnet":"10.204.0.0/24"}]}]"""
            listOf("secret", "ls"), listOf("pod", "ps") -> ""
            else -> error("Unselected fixture command")
        }
        RuntimeCommandResult(0, text)
    }

    @Test fun `cold verify and capture reserve distinct scratch copy counts over the physical disk floor`() {
        assertEquals(2560L, PortableCapacityAdmission.recoveryScratchMiB(1024, 2))
        assertEquals(4608L, PortableCapacityAdmission.recoveryScratchMiB(1024, 4))
        assertFails { PortableCapacityAdmission.recoveryScratchMiB(1024, 1) }
        assertFails { PortableCapacityAdmission.recoveryScratchMiB(0, 4) }
        PortableCapacityAdmission.requireRecoveryWork(GenerationResources(1024, 4608, 1))
        assertFails { PortableCapacityAdmission.requireRecoveryWork(GenerationResources(1024, 4608, 0)) }
        assertFails { PortableCapacityAdmission.requireRecoveryWork(GenerationResources(0, 4608, 1)) }
        assertFails { PortableCapacityAdmission.requireRecoveryWork(GenerationResources(1024, 0, 1)) }
    }

    @Test fun `selected restored reservation can own imported volumes without a daemon CID`() {
        val restored = owner.copy(spec = spec.copy(volumes = listOf(RuntimeVolume("state", 1234))))
        val volume = "p0v3-live-${spec.name}-volume-state\n"
        assertEquals(RuntimeLockBudget.ISOLATED_OBJECT_LIMIT - 1,
            PortableCapacityAdmission.censusStore(graph, run, fixture(volumes = volume), listOf(restored)) {
                error("Imported resources are not a daemon acknowledgement")
            })
        assertFails { PortableCapacityAdmission.censusStore(graph, run, fixture(volumes = volume), listOf(owner)) {} }
    }

    @Test fun `empty registry still queries every selected store inventory`() {
        val calls = mutableListOf<List<String>>()
        assertEquals(RuntimeLockBudget.ISOLATED_OBJECT_LIMIT,
            PortableCapacityAdmission.censusStore(graph, run, fixture(calls), emptyList()) { error("No CID") })
        assertEquals(inventoryPrefixes, calls.mapIndexed { i, args -> args.take(inventoryPrefixes[i].size) })
        assertEquals(RuntimeLockBudget.ISOLATED_OBJECT_LIMIT,
            PortableCapacityAdmission.censusStore(graph, run, fixture(bridge = "podman\n"), emptyList()) { error("No CID") })
        assertFails { PortableCapacityAdmission.censusStore(graph, run, fixture(snapshot = row, ids = "$cid\n"), emptyList()) {} }
        assertFails { PortableCapacityAdmission.censusStore(graph, run, fixture(volumes = "foreign\n"), emptyList()) {} }
        assertFails { PortableCapacityAdmission.censusStore(graph, run, fixture(graphRoot = "/untargeted/graph"), emptyList()) {} }
        assertFails { PortableCapacityAdmission.censusStore(graph, run, fixture(bridge = "foreign\n"), emptyList()) {} }
    }

    @Test fun `census requires complete IDs full owner labels and retained original callback`() {
        val seen = mutableListOf<String>()
        assertEquals(RuntimeLockBudget.ISOLATED_OBJECT_LIMIT - 1,
            PortableCapacityAdmission.censusStore(graph, run, fixture(snapshot = row, ids = "$cid\n"), listOf(owner)) { seen += it.cid })
        assertEquals(listOf(cid), seen)
        for (bad in listOf(fixture(snapshot = row), fixture(ids = "$cid\n"),
            fixture(snapshot = row, ids = "$cid\n$cid\n"),
            fixture(snapshot = row.replace(fingerprint, "9".repeat(64)), ids = "$cid\n"),
            fixture(snapshot = row.replace("running", "unknown"), ids = "$cid\n"))) {
            assertFails { PortableCapacityAdmission.censusStore(graph, run, bad, listOf(owner)) { error("Unexpected CID") } }
        }
        assertFails { PortableCapacityAdmission.censusStore(graph, run, fixture(snapshot = row, ids = "$cid\n"), listOf(owner)) {
            error("Mismatched original CID acknowledgement")
        } }
    }

    @Test fun `readback grammar admits pinned images but no alternate roots or effects`() {
        val store = RuntimeStore.CANONICAL_V2
        val image = listOf("image", "inspect", "registry.test/private/image@sha256:$cid")
        assertTrue(store.portableReadbackAllowed(image))
        assertFalse(RuntimeStore.LEGACY.portableReadbackAllowed(image))
        for (args in listOf(image + "--root=/other", listOf("image", "inspect", "--help"),
            listOf("container", "inspect", "other/store"), listOf("container", "stop", cid),
            listOf("ps", "--remote=true"), listOf("info", "--format", "{{ .Env }}"))) {
            assertFalse(store.portableReadbackAllowed(args))
        }
    }

    @Test fun `readiness only accepts canonical numeric private IPv4`() {
        for (ip in listOf("10.1.2.3", "172.16.0.2", "172.31.19.3", "192.168.2.50"))
            assertTrue(RuntimeQuadletReadiness.privateIpv4(ip))
        for (ip in listOf("10.0.0.010", "10.0.0.256", "10.1", "10.0.0.1 ", "cedar.test", "127.0.0.1",
            "::1", "8.8.8.8", "172.32.0.2", "169.254.2.7")) assertFalse(RuntimeQuadletReadiness.privateIpv4(ip))
    }

    @Test fun `different generator map order preserves exact normalized pre-image command`() {
        val image = "localhost/image"
        val common = listOf("/usr/bin/podman", "--remote=false", "run", "--rm=false")
        val a = common + listOf("--pull", "never", "--network-alias", "web", image, "--pull")
        val b = common + listOf("--network-alias", "web", "--pull", "never", image, "--pull")
        assertEquals(RuntimeQuadletGeneratedStart.stablePortableStart(a, image), RuntimeQuadletGeneratedStart.stablePortableStart(b, image))
        assertFails { RuntimeQuadletGeneratedStart.stablePortableStart(b.take(6) + listOf("--pull", "never") + b.drop(6), image) }
    }
}
