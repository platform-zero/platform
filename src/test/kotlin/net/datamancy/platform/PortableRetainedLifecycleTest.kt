package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFails
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class PortableRetainedLifecycleTest {
    @TempDir lateinit var scratch: Path
    private val binding = PortableRunBinding("cedar", "q-123456abcdef", "1".repeat(64), "2".repeat(64), "3".repeat(64))
    private val original = PortableOwnerEpisode(episodeId = "e-111111111111", ordinal = 1, binding = binding,
        bundleSha256 = "4".repeat(64), ownerPid = 10001, ownerStartTicks = 42)
    private val next = original.copy(episodeId = "e-222222222222", ordinal = 2)
    private val acks = mapOf("init" to "5".repeat(64), "app" to "6".repeat(64))
    private val cids = mapOf("init" to "7".repeat(64), "app" to "8".repeat(64))
    private fun root() = Files.createDirectory(scratch.resolve(binding.generation),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    private fun markReady(entry: PortableOwnerEpisodes.Entry): PortableOwnerReady =
        PortableOwnerReady(episode = entry.episode, stageSha256 = "9".repeat(64), acknowledgements = acks)
            .also { PortableOwnerEpisodes.writeReady(entry, it) }
    private fun terminal(entry: PortableOwnerEpisodes.Entry) = PortableOwnerTerminal(episode = entry.episode,
        readySha256 = ReleaseLocks.sha256(ReleasePrivateFiles.read(entry.directory.resolve("ready.json"))),
        fenceId = "11111111-1111-1111-1111-111111111111", stoppedCids = cids, terminalEvidence = acks)

    @Test fun `restart consumes exact complete original and preserves first attempt paths`() {
        val root = root()
        val entry = PortableOwnerEpisodes.begin(root, original)
        assertEquals(root, entry.effects(root))
        assertEquals(root.resolve("quadlet-launch-q-123456abcdef-v2-app.result.json"), PortableOwnerEpisodes.path(root,
            "quadlet-launch-q-123456abcdef-v2-app.result", "q-123456abcdef-v2", "app", true))
        val ready = markReady(entry)
        PortableOwnerEpisodes.reserveStop(entry, ready)
        PortableOwnerEpisodes.writeTerminal(entry, terminal(entry))
        val proof = PortableOwnerEpisodes.predecessor(entry)
        val originalTerminal = ReleasePrivateFiles.read(entry.directory.resolve("terminal.json"))
        assertFails { PortableOwnerEpisodes.begin(root, next.copy(predecessor = proof.copy(terminalSha256 = "a".repeat(64)))) }
        val restart = PortableOwnerEpisodes.begin(root, next.copy(predecessor = proof))
        assertNotEquals(root, restart.effects(root))
        assertTrue(originalTerminal.contentEquals(ReleasePrivateFiles.read(entry.directory.resolve("terminal.json"))))
        assertEquals(restart.directory.resolve("quadlet-launch-q-123456abcdef-v2-app.result.json"), PortableOwnerEpisodes.path(root,
            "quadlet-launch-q-123456abcdef-v2-app.result", "q-123456abcdef-v2", "app", true))
        assertEquals(2, PortableOwnerEpisodes.current(root).episode.ordinal)
    }

    @Test fun `unknown start or stop cannot become terminal or authorize replay`() {
        val root = root()
        val first = PortableOwnerEpisodes.begin(root, original)
        assertFails { PortableOwnerEpisodes.begin(root, original) }
        assertFails { PortableOwnerEpisodes.predecessor(first) }
        assertFails { PortableOwnerEpisodes.reserveStop(first,
            PortableOwnerReady(episode = original, stageSha256 = "9".repeat(64), acknowledgements = acks)) }
        val ready = markReady(first)
        assertFails { PortableOwnerEpisodes.writeTerminal(first, terminal(first)) }
        PortableOwnerEpisodes.reserveStop(first, ready)
        assertFails { PortableOwnerEpisodes.reserveStop(first, ready) }
        assertFails { PortableOwnerEpisodes.writeTerminal(first, terminal(first).copy(stoppedCids = mapOf("app" to cids.getValue("app")))) }
        assertFails { PortableOwnerEpisodes.begin(root, next.copy(predecessor = PortableOwnerPredecessor(original.episodeId, "f".repeat(64)))) }
        assertEquals(listOf(original), PortableOwnerEpisodes.list(root).map { it.episode })
        assertFalse(Files.exists(first.directory.resolve("terminal.json")))
    }

    @Test fun `after main readiness may join original CID before whole READY and never after STOP`() {
        val root = root()
        val entry = PortableOwnerEpisodes.begin(root, original)
        val member = "q-123456abcdef-v2"
        val launch = QuadletLaunchResult(intentSha256 = "b".repeat(64), containerId = cids.getValue("app"),
            imageId = "c".repeat(64), nativeAcknowledged = true)
        val ack = QuadletMemberStart(bundleSha256 = original.bundleSha256, member = member, process = "app",
            installedAuditSha256 = "d".repeat(64), containerId = launch.containerId, status = RuntimeStatus("app", "running", null))
        PortableOwnerEpisodes.save(root.resolve("quadlet-member-$member-app.result.json"), ack)
        var reads = 0
        fun read(result: QuadletLaunchResult = launch) = PortableOwnerEpisodes.requireMemberReadiness(entry, root, member,
            "app", result) { reads++ }
        assertFalse(Files.exists(entry.directory.resolve("ready.json")))
        assertEquals(ack, read())
        assertFails { read(launch.copy(containerId = cids.getValue("init"))) }
        PortableOwnerEpisodes.reserveStop(entry, markReady(entry))
        assertFails { read() }
        assertEquals(1, reads)
    }

    @Test fun `degraded sidecar does not skip original reverse stop or award terminal`() {
        val events = mutableListOf<String>()
        val failure = IllegalStateException("sidecar STOP unknown")
        assertTrue(assertFails {
            stopPortableGraphAfterAuxiliaries({ events += "aux"; throw failure }, {
                events += "graph"; events += "fence"
            })
            events += "terminal"
        } === failure)
        assertEquals(listOf("aux", "graph", "fence"), events)
    }

    @Test fun `postgres observation sees only this pass original forgejo stop and cannot veto shutdown`() {
        val forgejo = RuntimeProcess("forgejo", "localhost/forgejo", "1".repeat(64), userId = 1234)
        val postgres = RuntimeProcess("postgres", "localhost/postgres", "2".repeat(64), userId = 1234)
        val forgejoCid = "3".repeat(64)
        val postgresCid = "4".repeat(64)
        val forgejoStop = QuadletStopResult(intentSha256 = "5".repeat(64), containerId = forgejoCid,
            stopped = true, nativeStopAcknowledged = true)
        val postgresStop = forgejoStop.copy(containerId = postgresCid)
        val before = mutableListOf<Triple<String, String, Map<String, QuadletStopResult>>>()
        val after = mutableListOf<Pair<String, QuadletStopResult>>()
        var lockChecks = 0
        val observers = PortableProcessStopObservers({ process, cid, priorStops ->
            before += Triple(process.id, cid, priorStops)
            if (process == postgres) error("Read-only capture census unavailable")
        }, { process, stop -> after += process.id to stop }, { lockChecks++ })

        observers.before(forgejo, forgejoCid)
        observers.after(forgejo, forgejoStop)
        observers.before(postgres, postgresCid)
        observers.after(postgres, postgresStop)
        assertEquals(listOf(Triple("forgejo", forgejoCid, emptyMap()),
            Triple("postgres", postgresCid, mapOf("forgejo" to forgejoStop))), before)
        assertEquals(listOf("forgejo" to forgejoStop, "postgres" to postgresStop), after)
        assertEquals(8, lockChecks)

        before.clear()
        after.clear()
        val alreadyExited = PortableProcessStopObservers({ process, cid, priorStops ->
            before += Triple(process.id, cid, priorStops)
        }, { process, stop -> after += process.id to stop }, {})
        alreadyExited.after(forgejo, forgejoStop.copy(nativeStopAcknowledged = false))
        alreadyExited.before(postgres, postgresCid)
        assertEquals(listOf(Triple("postgres", postgresCid, emptyMap())), before)
        assertTrue(after.isEmpty())
    }

    @Test fun `an immutable failure observation cannot be promoted by a stage digest`() {
        val root = root()
        val first = PortableOwnerEpisodes.begin(root, original)
        PortableOwnerEpisodes.save(first.directory.resolve("failure.observation.json"), "UnknownNativeOutcome")
        assertFails { markReady(first) }
        assertFails { PortableOwnerEpisodes.predecessor(first) }
        assertFalse(Files.exists(first.directory.resolve("ready.json")))
    }
}
