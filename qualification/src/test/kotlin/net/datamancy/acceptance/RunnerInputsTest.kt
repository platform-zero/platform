package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*

class RunnerInputsTest {
    @Test fun `explicit case input map refuses foreign keys malformed values links and public permissions`() {
        val root = Files.createTempDirectory("runner-inputs-unit-")
        try {
            val input = root.resolve("input.json")
            fun put(text: String) {
                Files.writeString(input, text)
                Files.setPosixFilePermissions(input, PosixFilePermissions.fromString("rw-------"))
            }
            assertTrue(RunnerInputs.read(null, emptySet()).isEmpty())
            put("""{"one":{"credentialFile":"/private/scoped"}}""")
            assertEquals(setOf("one"), RunnerInputs.read(input, setOf("one")).keys)
            assertEquals(setOf("managedSourceLaneProofFile", "managedSourceLaneProofSha256"),
                RunnerInputs.generatedSourceKeys.intersect(setOf(
                    "managedSourceLaneProofFile", "managedSourceLaneProofSha256")))
            assertFailsWith<IllegalArgumentException> { RunnerInputs.read(input, setOf("other")) }
            for (field in listOf("sourceInvocation", "sourceObservation", "sourceOracle", "invocation",
                "artifactDirectory", "requiredAssertions", "adapter", "adapterResult", "result", "url",
                "qualificationMode", "controlSocket", "capabilityBase64", "caseClaimSha256", "caseIntentSha256") +
                RunnerInputs.generatedSourceKeys) {
                put("""{"one":{"$field":"/unit/foreign"}}""")
                assertFailsWith<IllegalArgumentException>(field) { RunnerInputs.read(input, setOf("one")) }
            }
            put("""{"one":{"credentialFile":"/private/scoped"},"two":{"credentialFile":"/private/other"}}""")
            val scoped = RunnerInputs.read(input, setOf("one", "two"))
            assertEquals("/private/scoped", scoped.getValue("one").getValue("credentialFile").toString().trim('"'))
            assertNotEquals(scoped.getValue("one"), scoped.getValue("two"))
            for (bad in listOf("[]", "{\"one\":true}", "{} trailing", "")) {
                put(bad); assertFails { RunnerInputs.read(input, setOf("one")) }
            }
            put("{}")
            Files.setPosixFilePermissions(input, PosixFilePermissions.fromString("rw-r--r--"))
            assertFails { RunnerInputs.read(input, emptySet()) }
            put("{}")
            val alias = root.resolve("alias")
            Files.createLink(alias, input)
            assertFails { RunnerInputs.read(input, emptySet()) }
            Files.delete(alias)
            Files.createSymbolicLink(alias, input)
            assertFails { RunnerInputs.read(alias, emptySet()) }
            Files.delete(alias)
            assertFails { RunnerInputs.read(root, emptySet()) }
            assertFails { RunnerInputs.read(root.resolve("missing"), emptySet()) }
            Files.newByteChannel(input, java.nio.file.StandardOpenOption.WRITE).use {
                it.position(4194304); it.write(java.nio.ByteBuffer.wrap(byteArrayOf(0)))
            }
            assertFails { RunnerInputs.read(input, emptySet()) }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `native manifest retains its requirements without passing retired full qualification`() {
        val manifest = Coverage.manifest(Path.of("cases/manifest.json"))
        val inventory = Coverage.inventory(Path.of("../graph/resources/products.json"))
        assertEquals(57, manifest.targets.size)
        assertEquals(57, manifest.cases.size)
        assertTrue(manifest.applianceCases.isEmpty())
        assertTrue(manifest.cases.all { it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE })
        assertEquals(emptyList(), Coverage.installedSourceGaps(inventory, manifest, Path.of(".")))
        assertTrue(CompletionRequirements.gaps(inventory, manifest).any { it.startsWith("missing required journey:") })
        val temporary = Files.createTempDirectory("client-review-unit-")
        try {
            Files.createDirectory(temporary.resolve("cases"))
            Files.writeString(temporary.resolve("cases/official-clients.json"), "{}")
            assertTrue("official-client classification or APK metadata invalid" in Coverage.gaps(inventory, manifest, temporary))
        } finally { Files.walk(temporary).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
        val case = manifest.cases.first()
        val missing = case.copy(adapter = "runners/definitely-missing-unit-fixture.py")
        assertTrue(Coverage.gaps(inventory, manifest.copy(cases = listOf(missing) + manifest.cases.drop(1)), Path.of("."))
            .any { it.contains("definitely-missing-unit-fixture.py") })
        val unpinned = case.copy(adapter = null, runnerFiles = emptySet())
        val gaps = Coverage.gaps(inventory, manifest.copy(cases = listOf(unpinned) + manifest.cases.drop(1)), Path.of("."))
        assertTrue(gaps.any { it.startsWith("qualified adapter required:") })
        assertTrue(gaps.any { it.startsWith("unpinned runner metadata:") })
    }
}
