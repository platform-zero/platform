package net.datamancy.platform

import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*
import net.datamancy.platform.PrivateNetworkRetirement.Domain
import net.datamancy.platform.PrivateNetworkRetirement.Outcome

class PrivateNetworkRetirementTest {
    private val retirement = PrivateNetworkRetirement
    private fun sha(ch: Char) = ch.toString().repeat(64)
    private fun network(role: String, id: Char) = PrivateNetworkRetirement.Network(role, sha(id),
        "p0v3-live-q-aaaaaaaaaaaa-v1-$role", sha('c'), sha('d'), sha('e'), sha('f'))
    private val net1 = network("web", '1')
    private val net2 = network("data", '2')
    private val episode = PrivateNetworkRetirement.Episode(sha('a'), listOf(net1,net2))
    private val declaration = sha('b')
    private val dir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

    private inner class Fixture {
        val root = Files.createTempDirectory("network-retirement-", dir).toRealPath()
        val generation = Files.createDirectory(root.resolve("q-aaaaaaaaaaaa"), dir)
        val maintenance = Files.createDirectory(root.resolve("maintenance"), dir)
        val journal = maintenance.resolve(episode.installationSha256)
        val live = episode.networks.associateBy { it.id }.toMutableMap()
        val removals = mutableListOf<String>()
        var coverage = Domain.entries.associateWith { emptyList<String>() }
        var ownerHeld = true
        var outcome: (String) -> Int = { live.remove(it); 0 }
        val owner = object : PrivateNetworkRetirement.HeldMaintenance {
            override fun recheck() { require(ownerHeld) }
            override fun observe(network: PrivateNetworkRetirement.Network) = PrivateNetworkRetirement.Observation(
                live[network.id], coverage, live.values.none { it.name == network.name })
            override fun removeOnceByFullId(id: String): Int {
                assertFailsWith<IllegalArgumentException> { retirement.requireActivationAllowed(generation) }
                assertTrue(Files.isRegularFile(journal.resolve("${live.getValue(id).role}.remove.intent.json")))
                removals += id
                return outcome(id)
            }
        }
        fun declare() = retirement.declare(generation, maintenance, episode, declaration, owner)
        fun reclaim() = retirement.reclaim(generation, maintenance, episode, declaration, owner)
    }
    private fun withFixture(action: Fixture.() -> Unit) {
        val fixture=Fixture()
        try { fixture.action() } finally { fixture.root.toFile().deleteRecursively() }
    }

    @Test fun `ordinary stop leaves activation allowed and cannot reclaim`() = withFixture {
        retirement.requireActivationAllowed(generation)
        assertFailsWith<IOException> { reclaim() }
        assertEquals(episode.networks.associateBy { it.id }, live)
        assertTrue(removals.isEmpty())
    }

    @Test fun `declaration and maintenance are separate and second pass does not rerun`() = withFixture {
        declare()
        declare()
        assertTrue(removals.isEmpty())
        assertFailsWith<IllegalArgumentException> { retirement.requireActivationAllowed(generation) }
        assertEquals(mapOf("web" to Outcome.REMOVED, "data" to Outcome.REMOVED), reclaim())
        assertEquals(mapOf("web" to Outcome.ALREADY_REMOVED, "data" to Outcome.ALREADY_REMOVED), reclaim())
        assertEquals(listOf(net1.id,net2.id), removals)
        assertTrue(live.isEmpty())
    }

    @Test fun `incomplete coverage and positive activation recovery or shared references block declaration`() = withFixture {
        for (domain in Domain.entries) {
            val baseline = coverage
            coverage = baseline - domain
            assertFailsWith<IllegalArgumentException> { declare() }
            if (domain !in setOf(Domain.INSTALLED_UNIT, Domain.CONTAINER_ALL_STATES, Domain.POD)) {
                coverage = baseline + (domain to listOf("exact reference"))
                assertFailsWith<IllegalArgumentException> { declare() }
            }
            coverage = baseline
            retirement.requireActivationAllowed(generation)
        }
        assertTrue(removals.isEmpty())
    }

    @Test fun `stopped objects and installed units block removal until removed independently`() = withFixture {
        val baseline = coverage
        val residue = listOf(Domain.INSTALLED_UNIT, Domain.CONTAINER_ALL_STATES, Domain.POD)
        coverage = baseline + residue.associateWith { listOf("known cleanup reference") }
        declare()
        assertFailsWith<IllegalArgumentException> { retirement.requireActivationAllowed(generation) }
        val error = assertFailsWith<IllegalArgumentException> { reclaim() }
        residue.forEach { assertContains(error.message.orEmpty(), it.name) }
        assertTrue(removals.isEmpty())
        coverage = baseline
        assertEquals(mapOf("web" to Outcome.REMOVED, "data" to Outcome.REMOVED), reclaim())
    }

    @Test fun `references reappearing after declaration refuse before recording an intent`() = withFixture {
        declare()
        for (domain in listOf(Domain.QUEUED_UNIT_ACTIVATION, Domain.DIRECT_UNIT_ACTIVATION, Domain.RESTORE, Domain.ROLLBACK)) {
            val baseline = coverage
            coverage = baseline + (domain to listOf("reference returned after retirement"))
            assertContains(assertFailsWith<IllegalArgumentException> { reclaim() }.message.orEmpty(),domain.name)
            coverage = baseline - domain
            assertContains(assertFailsWith<IllegalArgumentException> { reclaim() }.message.orEmpty(),domain.name)
            coverage = baseline
        }
        assertTrue(removals.isEmpty())
        assertTrue(Files.newDirectoryStream(journal).use { !it.iterator().hasNext() })
    }

    @Test fun `identity drift on the last network blocks the whole batch`() = withFixture {
        declare()
        live[net2.id] = net2.copy(configSha256 = sha('9'))
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertTrue(removals.isEmpty())
        assertFalse(Files.exists(journal.resolve("web.remove.intent.json")))
    }

    @Test fun `nonzero after possible effect never becomes a success or gets replayed`() = withFixture {
        declare()
        outcome = { id -> live.remove(id); 71 }
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertTrue(Files.exists(journal.resolve("web.remove.intent.json")))
        assertFalse(Files.exists(journal.resolve("web.remove.result.json")))
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertEquals(listOf(net1.id), removals)
    }

    @Test fun `lost maintenance authority after fsynced intent prevents remove and replay`() = withFixture {
        declare()
        val cutoff = object : PrivateNetworkRetirement.HeldMaintenance by owner {
            override fun recheck() {
                check(!Files.exists(journal.resolve("web.remove.intent.json"))) { "Authority lost after intent" }
            }
        }
        assertFailsWith<IllegalStateException> { retirement.reclaim(generation, maintenance, episode, declaration, cutoff) }
        assertTrue(Files.exists(journal.resolve("web.remove.intent.json")))
        assertFalse(Files.exists(journal.resolve("web.remove.result.json")))
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertTrue(removals.isEmpty())
    }

    @Test fun `zero exit without proof of exact absence cannot be acknowledged`() = withFixture {
        declare()
        outcome = { 0 }
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertTrue(Files.exists(journal.resolve("web.remove.intent.json")))
        assertFalse(Files.exists(journal.resolve("web.remove.result.json")))
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertEquals(listOf(net1.id), removals)
    }

    @Test fun `completed prefix is resumable when interrupted before the next intent`() = withFixture {
        declare()
        outcome = { id -> live.remove(id); 0 }
        var observations = 0
        val interrupted = object : PrivateNetworkRetirement.HeldMaintenance by owner {
            override fun observe(network: PrivateNetworkRetirement.Network): PrivateNetworkRetirement.Observation {
                observations++
                if (network == net2 && observations > 2) error("interrupted before second intent")
                return owner.observe(network)
            }
        }
        assertFailsWith<IllegalStateException> { retirement.reclaim(generation,maintenance,episode,declaration,interrupted) }
        assertEquals(listOf(net1.id), removals)
        assertEquals(mapOf("web" to Outcome.ALREADY_REMOVED, "data" to Outcome.REMOVED),reclaim())
    }

    @Test fun `a different journal or declaration cannot rearm an uncertain operation`() = withFixture {
        declare()
        outcome = { 1 }
        assertFailsWith<IllegalArgumentException> { reclaim() }
        val other = Files.createDirectory(root.resolve("other-maintenance"), dir)
        Files.createDirectory(other.resolve(episode.installationSha256), dir)
        assertFailsWith<IllegalArgumentException> { retirement.reclaim(generation, other, episode, declaration, owner) }
        assertFailsWith<IllegalArgumentException> { retirement.reclaim(generation, maintenance, episode, sha('9'), owner) }
        assertEquals(listOf(net1.id), removals)
    }

    @Test fun `replacement directory at the original journal path cannot rearm an operation`() = withFixture {
        declare()
        outcome = { 1 }
        assertFailsWith<IllegalArgumentException> { reclaim() }
        Files.move(journal, maintenance.resolve("moved-original"))
        Files.createDirectory(journal, dir)
        assertFailsWith<IllegalArgumentException> { reclaim() }
        assertEquals(listOf(net1.id), removals)
    }

    @Test fun `missing tombstone bytes and lost owner fail closed`() = withFixture {
        ownerHeld = false
        assertFailsWith<IllegalArgumentException> { declare() }
        ownerHeld = true
        ReleasePrivateFiles.save(generation.resolve(retirement.TOMBSTONE), byteArrayOf(1))
        assertFailsWith<IllegalArgumentException> { retirement.requireActivationAllowed(generation) }
        assertFails { reclaim() }
        assertTrue(removals.isEmpty())
    }
}
