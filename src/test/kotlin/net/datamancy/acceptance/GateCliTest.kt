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
    @Test fun `CLI reports missing coverage and malformed usage without exiting the JVM`() {
        val errors = mutableListOf<String>()
        assertEquals(2, runGate(emptyArray(), errors::add, {}))
        assertTrue(errors.any { it.startsWith("Usage:") })
        errors.clear()
        val output = mutableListOf<String>()
        val inventory = Path.of("../platform/src/main/resources/services.json").toAbsolutePath().normalize()
        val manifest = Path.of("cases/manifest.json").toAbsolutePath().normalize()
        assertEquals(1, runGate(arrayOf(inventory.toString(), manifest.toString()), errors::add, output::add))
        assertTrue(errors.any { it.contains("unclassified: ") })
        assertTrue(output.isEmpty())
    }

    @Test fun `a complete synthetic declaration only passes structural CLI checks`() {
        val root = Files.createTempDirectory("p0v3-checker-")
        try {
            val cases = Files.createDirectory(root.resolve("cases"))
            Files.writeString(cases.resolve("web.kt"), "// Test-only structural fixture, never executed.")
            val inventory = Inventory(1, listOf(ModuleInventory("fixture", List(89) { "fixture-$it" })))
            val targetList = inventory.ids.map { Target(it, setOf(Surface.WEB)) }
            val caseList = inventory.ids.map {
                FunctionalCase(it, Surface.WEB, "synthetic fixture", "cases/web.kt", "https://datamancy.net/")
            }
            val inventoryPath = root.resolve("inventory.json")
            val manifestPath = cases.resolve("manifest.json")
            Files.writeString(inventoryPath, Json.encodeToString(inventory))
            Files.writeString(manifestPath, Json.encodeToString(CoverageManifest(1, targetList, caseList)))
            val output = mutableListOf<String>()
            assertEquals(0, runGate(arrayOf(inventoryPath.toString(), manifestPath.toString()), {}, output::add))
            assertTrue(output.single().contains("execute every real runner"))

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
