package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class GateCliTest {
    @Test fun `qualified CLI usage and unsupported private control cannot grant qualification`() {
        val errors = mutableListOf<String>()
        assertEquals(2, runQualifiedExecutionGate(emptyList(), errors::add, {}))
        assertTrue(errors.single().startsWith("Usage:"))
        errors.clear()
        // No pinned controller launcher / private stdin: never reach phase admission or effects.
        if (System.getenv("P0V3_QUALIFICATION_CONTROL") != "1") {
            assertEquals(1, runQualifiedExecutionGate(List(6) { "absent" }, errors::add, {}))
            assertTrue(errors.single().contains("NOT QUALIFIED"))
        }
        errors.clear()
        assertEquals(2, runQualifiedExecutionGate(emptyList(), errors::add, {}, stagedOnly = true))
        assertTrue(errors.single().contains("execute-staged"))
    }

    @Test fun `CLI reports missing coverage and malformed usage without exiting the JVM`() {
        val errors = mutableListOf<String>()
        assertEquals(2, runGate(emptyArray(), errors::add, {}))
        assertTrue(errors.any { it.startsWith("Usage:") })
        errors.clear()
        val output = mutableListOf<String>()
        val inventory = Path.of("../platform/src/main/resources/products.json").toAbsolutePath().normalize()
        val manifest = Path.of("cases/manifest.json").toAbsolutePath().normalize()
        assertEquals(1, runGate(arrayOf(inventory.toString(), manifest.toString()), errors::add, output::add))
        // A reviewed exact APK certificate pin removes only the catalog gap; real
        // Android phases and managed native RESTORE remain missing until evidenced.
        assertTrue(errors.none { it.contains("official Android APK pin missing or ambiguous: donetick") })
        assertTrue(errors.any { it.contains("donetick") || it.contains("RESTORE") })
        assertTrue(output.isEmpty())
    }

    @Test fun `a complete synthetic declaration only passes structural CLI checks`() {
        val root = Files.createTempDirectory("p0v3-checker-")
        try {
            val cases = Files.createDirectory(root.resolve("cases"))
            val runner = cases.resolve("web-runner.sh")
            Files.writeString(runner, """#!/bin/sh
                [ -z "${'$'}{P0V3_HOST_SECRET:-}" ] || exit 31
                [ -z "${'$'}{OPENAI_API_KEY:-}" ] || exit 32
                [ "${'$'}{P0V3_CASE_URL:-}" = 'https://datamancy.net/' ] || exit 33
                exit 0
            """.trimIndent() + "\n")
            assertTrue(runner.toFile().setExecutable(true))
            val inventory = Inventory(1, "fixture", List(39) { "fixture-$it" })
            val allIds = inventory.ids + ReleaseGate.requiredInfrastructure
            val targetList = allIds.map { Target(it, setOf(Surface.WEB)) }
            val caseList = allIds.map {
                FunctionalCase(it, Surface.WEB, "synthetic fixture", "cases/web-runner.sh", "https://datamancy.net/")
            }
            val inventoryPath = root.resolve("inventory.json")
            val manifestPath = cases.resolve("manifest.json")
            Files.writeString(inventoryPath, Json.encodeToString(inventory))
            Files.writeString(manifestPath, Json.encodeToString(CoverageManifest(1, targetList, caseList)))
            val output = mutableListOf<String>()
            assertEquals(0, runGate(arrayOf(inventoryPath.toString(), manifestPath.toString()), {}, output::add))
            assertTrue(output.single().contains("execute every real runner"))
            val results = CaseExecutor.execute(inventoryPath, manifestPath, root.resolve("artifacts"), 10,
                mapOf("PATH" to System.getenv("PATH").orEmpty(), "P0V3_HOST_SECRET" to "private-fixture",
                    "OPENAI_API_KEY" to "private-fixture"))
            assertEquals(39 + ReleaseGate.requiredInfrastructure.size, results.size)
            assertTrue(results.all(CaseResult::passed))
            assertEquals(0, runExecutionGate(listOf(inventoryPath.toString(), manifestPath.toString(),
                root.resolve("artifacts2").toString()), {}, {}))
            Files.writeString(runner, "#!/bin/sh\nexit 3\n")
            val errors = mutableListOf<String>()
            assertEquals(1, runExecutionGate(listOf(inventoryPath.toString(), manifestPath.toString(),
                root.resolve("failed-artifacts").toString()), errors::add, {}))
            assertTrue(errors.any { it.contains("NOT ACCEPTED") })
            Files.writeString(runner, """#!/bin/sh
                if [ "${'$'}P0V3_CASE_ID" = fixture-0 ]; then sleep 30 & wait; fi
                exit 0
            """.trimIndent() + "\n")
            val timed = CaseExecutor.execute(inventoryPath, manifestPath, root.resolve("timed-artifacts"), 1)
            assertEquals(1, timed.count { !it.passed })
            assertEquals("fixture-0", timed.single { !it.passed }.serviceId)

            val external = Files.createTempFile("p0v3-external-", ".kt")
            try {
                Files.createSymbolicLink(cases.resolve("external.kt"), external)
                val unsafe = caseList.map { it.copy(runner = "cases/external.kt") }
                assertTrue(Coverage.gaps(inventory, CoverageManifest(1, targetList, unsafe), root)
                    .any { it.contains("missing or unsafe runner") })
            } finally { Files.delete(external) }
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }
}
