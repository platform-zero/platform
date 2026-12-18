package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlinx.serialization.json.*

/** Exercise the production entry point, not just the renderer. The OCI records are test-only. */
class GuestBundleTest {
    internal val inspector = Path.of("compiler/src/test/fixture-oci.py").toAbsolutePath().toString()

    internal fun fixtures(dir: Path, extraArtifacts: Set<String> = emptySet()) {
        val full = Json.parseToJsonElement(Path.of("release/p0-canonical-full.json").readText()).jsonObject
        val roots = full.getValue("fragments").jsonArray.map { it.jsonPrimitive.content } + "v3/caddy/r1"
        val artifacts = roots.flatMap { ref ->
            GraphFragment.lint(Path.of("graph/resources/fragments/$ref/fragment.yaml").readBytes()).artifacts
        }.toSortedSet() + extraArtifacts
        val child = ProcessBuilder(inspector, "create", dir.toString()).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        child.outputStream.bufferedWriter().use { it.write(artifacts.joinToString("\n")) }
        assertEquals(0, child.waitFor())
    }

    private fun fingerprint(bundle: Path): String {
        val entries = Files.walk(bundle).use { files -> files.filter { it != bundle }.sorted().toList() }
        val rows = entries.joinToString("") { file ->
            assertFalse(Files.isSymbolicLink(file))
            val digest = if (Files.isDirectory(file)) "dir" else ReleaseLocks.sha256(file.readBytes())
            "${bundle.relativize(file)}\t$digest\n"
        }
        return ReleaseLocks.sha256(rows.encodeToByteArray())
    }

    @Test fun `reviewed guest paths and bytes including initializer identities stay stable`() {
        // Frozen before controller removal at e5c656c. Review real bundle diffs rather than updating blindly.
        val baselines = mapOf(
            "release/p0-canonical-pair.json" to "b7b18b0a17402ff7a5084282e3d16eb891ba36e2fb7cf4be8e298d2fcc7f0ec9",
            "release/p0-qual-homeassistant.json" to "b50e5ceb1e71653032979937556a71b747c893e7f78bed5e4400971fcac8d11c",
            "release/p0-qual-livekit.json" to "e507fc39c1ce81dccf5333e81a8434e3f09971240df3b75b4cea5427b1e14981",
            "qualification/journeys/planka/stack-direct.json" to "1e45f591ad788208b57fee11455309d2181949f7c6871222dbf0c9d12ea61b4a",
            "qualification/journeys/planka/stack-sso.json" to "3adf5e64bb958c2b9989e4858b58977c788680ec8d8f6b18330825bd0053c291"
        )
        val root = Files.createTempDirectory("guest-bundles")
        try {
            val archives = Files.createDirectory(root.resolve("oci"))
            fixtures(archives)
            for ((selection, expected) in baselines) {
                val bundle = root.resolve(Path.of(selection).fileName)
                CanonicalGuestCompiler.compile(Path.of(selection), archives, bundle, inspector)
                assertEquals(expected, fingerprint(bundle), selection)
            }
            for (mode in listOf("direct", "sso")) {
                val output = root.resolve("rejected-$mode")
                val selection = Path.of("qualification/journeys/homeassistant/stack-$mode.json")
                val error = assertFailsWith<IllegalArgumentException> {
                    CanonicalGuestCompiler.compile(selection, archives, output, inspector)
                }
                assertEquals("Wrong Home Assistant image for the selected authentication mode", error.message)
                assertFalse(Files.exists(output))
            }
        } finally {
            root.toFile().deleteRecursively()
        }
    }
}
