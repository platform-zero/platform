package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Comparator
import kotlin.test.*

class PortableImageInstallTest {
    private val ref = "example.test/selected@sha256:${"a".repeat(64)}"
    private val image = "sha256:${"b".repeat(64)}"
    private val manifest = "sha256:${"a".repeat(64)}"
    private val archive = "/detached/selected.oci.tar"
    private val selection = PortableImageInstall.Selection("selected", ManagedLaneImageBinding(
        ActivationInput(archive, "c".repeat(64)), 1024L, 2048L, image, ref, manifest, listOf(image)))

    private class State(var present: Boolean = false, var wrong: Boolean = false, var loadExit: Int = 0,
        var inspectExit: Int = 0, var becomePresent: Boolean = true, var noCommandAck: Boolean = false) { var loads = 0 }

    private fun apply(journal: Path, state: State, release: String = "d".repeat(64)) = PortableImageInstall.apply(journal,
        "cedar", Path.of("/detached/store"), release, listOf(selection), RuntimeCommands { args ->
            when (args) {
                listOf("image", "exists", ref) -> RuntimeCommandResult(if (state.present) 0 else 1, "")
                listOf("image", "inspect", ref) -> RuntimeCommandResult(state.inspectExit,
                    """[{"Id":"${if (state.wrong) "sha256:${"f".repeat(64)}" else image}","Digest":"$manifest","Os":"linux","Architecture":"amd64"}]""")
                listOf("image", "load", "--input", archive) -> {
                    assertTrue(Files.list(journal).use { it.anyMatch { file -> file.fileName.toString().endsWith(".intent.json") } })
                    state.loads++
                    if (state.noCommandAck) error("Timed out before original command returned")
                    if (state.becomePresent) state.present = true
                    RuntimeCommandResult(state.loadExit, "reviewed load")
                }
                else -> error("Unselected command $args")
            }
        })

    private fun journal(test: (Path) -> Unit) {
        val path = Files.createTempDirectory("portable-image-source-test-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        try { test(path) }
        finally { Files.walk(path).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `missing imports then exact present readback never synthesizes another load`() = journal { path ->
        val state = State()
        val fresh = apply(path, state).single()
        assertTrue(fresh.importedByThisInvocation)
        assertEquals("c".repeat(64), fresh.archiveSha256)
        assertEquals(image, fresh.imageId)
        assertFalse(apply(path, state).single().importedByThisInvocation)
        assertEquals(1, state.loads)
        state.present = false
        assertFails { apply(path, state) }
        assertEquals(1, state.loads)
    }

    @Test fun `preexisting identity needs no fabricated native result and mismatch is not absence`() = journal { path ->
        val state = State(present = true)
        assertFalse(apply(path, state).single().importedByThisInvocation)
        state.wrong = true
        assertFails { apply(path, state) }
        assertEquals(0, state.loads)
        assertEquals(listOf("control.lock"), Files.list(path).use { it.map { p -> p.fileName.toString() }.toList() })
    }

    @Test fun `typed installer reads genuine OCI shipment members and retains original effect order`() = journal { scratch ->
        val release = scratch.resolve("release")
        val manifest = PortableReleaseFixture.create(release)
        val inputs = PortableReleaseInputs.verifyBytes(release, UnixSystem().uid, PortableReleaseInputs.manifestBytes(manifest))
        val selected = listOf("huly-caddy-adapted", "mailserver-adapted").map { product ->
            PortableImageInstall.Selection(product, inputs.image("adapted-$product"))
        }
        assertNotEquals(selected[0].archive.expectedManifestDigest, selected[1].archive.expectedManifestDigest)
        val failureModes = listOf("none", "lost-ack", "lost-readback")
        for (failure in failureModes) {
            val path = Files.createDirectory(scratch.resolve(failure),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            val a = selected[0].archive
            val b = selected[1].archive
            val refs = selected.associateBy { it.archive.sourceImageReference }
            val archives = selected.associateBy { it.archive.archive.path }
            val present = mutableSetOf(b.sourceImageReference)
            val calls = mutableListOf<List<String>>()
            val load = listOf("image", "load", "--input", a.archive.path)
            val existsA = listOf("image", "exists", a.sourceImageReference)
            val existsB = listOf("image", "exists", b.sourceImageReference)
            val inspectA = listOf("image", "inspect", a.sourceImageReference)
            val inspectB = listOf("image", "inspect", b.sourceImageReference)
            val output = "fixture transport returned from actual selected archive path"
            fun records(suffix: String): List<Path> = Files.list(path).use { list ->
                list.filter { it.fileName.toString().endsWith(suffix) }.toList()
            }
            val engine = RuntimeCommands { args ->
                calls += args
                when (args[1]) {
                    "exists" -> {
                        require(args.size == 3 && args[2] in refs)
                        if (args == existsA && load in calls) {
                            val ack = records(".load-ack.json").single()
                            assertContains(Files.readString(ack), ReleaseLocks.sha256(output.encodeToByteArray()))
                            assertTrue(records(".result.json").isEmpty())
                            if (failure == "lost-readback") error("Readback interrupted after original ACK")
                        }
                        RuntimeCommandResult(if (args[2] in present) 0 else 1, "")
                    }
                    "inspect" -> {
                        require(args.size == 3 && args[2] in present)
                        val selectedArchive = refs.getValue(args[2]).archive
                        RuntimeCommandResult(0, """[{"Id":"${selectedArchive.expectedImageId}","Digest":"${selectedArchive.expectedManifestDigest}","Os":"linux","Architecture":"amd64"}]""")
                    }
                    "load" -> {
                        require(args == load)
                        val original = records(".intent.json").single()
                        assertTrue(records(".load-ack.json").isEmpty())
                        assertTrue(records(".result.json").isEmpty())
                        val member = archives.getValue(args.last()).archive
                        val realArchive = Path.of(args.last())
                        assertEquals(member.archiveBytes, Files.size(realArchive))
                        assertEquals(member.archive.sha256, RecoveryCapsule.fileHash(realArchive))
                        assertContains(Files.readString(original), member.archive.sha256)
                        present += member.sourceImageReference // the effect may happen even if its ACK is lost
                        if (failure == "lost-ack") error("Transport lost the original load ACK")
                        RuntimeCommandResult(0, output)
                    }
                    else -> error("Unselected command $args")
                }
            }
            fun install(releaseSha: String) = PortableImageInstall.apply(path,"cedar",scratch.resolve("store"),releaseSha,selected,engine)
            val releaseSha = ReleaseLocks.sha256(PortableReleaseInputs.manifestBytes(manifest))
            if (failure == "none") {
                val installed = install(releaseSha)
                assertEquals(listOf(existsA, existsB, inspectB, existsA, load, existsA, inspectA), calls)
                assertEquals(listOf(true, false), installed.map { it.importedByThisInvocation })
                val ack = records(".load-ack.json").single()
                val terminal = Files.readString(records(".result.json").single())
                assertContains(terminal, RecoveryCapsule.fileHash(ack))
                assertContains(terminal, installed.first().inspectSha256)
            } else {
                assertFailsWith<IllegalStateException> { install(releaseSha) }
                assertTrue(records(".result.json").isEmpty())
                assertEquals(if (failure == "lost-ack") 0 else 1, records(".load-ack.json").size)
                val originalCalls = calls.toList()
                val rejected = assertFailsWith<IllegalArgumentException> { install("c".repeat(64)) }
                assertContains(rejected.message.orEmpty(), if (failure == "lost-ack") "no original command ACK" else "without a semantic result")
                assertEquals(originalCalls, calls, "uncertain original must refuse before any new engine call")
            }
        }
    }

    @Test fun `failed exit or absent exact post-load inspect blocks new releases without replay`() {
        for (state in listOf(State(loadExit = 125), State(inspectExit = 125), State(becomePresent = false),
            State(noCommandAck = true))) journal { path ->
            assertFails { apply(path, state) }
            val retained = assertFails { apply(path, state, "e".repeat(64)) }
            assertEquals(1, state.loads)
            val names = Files.list(path).use { it.map { p -> p.fileName.toString() }.toList() }
            assertFalse(names.any { it.endsWith(".result.json") })
            val ack = names.singleOrNull { it.endsWith(".load-ack.json") }
            if (state.noCommandAck) {
                assertNull(ack)
                assertContains(retained.message.orEmpty(), "no original command ACK")
            } else {
                assertNotNull(ack)
                val ackText = Files.readString(path.resolve(ack))
                assertContains(ackText, "\"exitCode\":${state.loadExit}")
                assertContains(ackText, ReleaseLocks.sha256("reviewed load".encodeToByteArray()))
                assertContains(retained.message.orEmpty(), if (state.loadExit != 0) "acknowledged a failure" else "without a semantic result")
            }
        }
    }
}
