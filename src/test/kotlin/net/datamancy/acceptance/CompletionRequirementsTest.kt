package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.*

class CompletionRequirementsTest {
    private val json = Json { encodeDefaults = true }
    private val inventory = Inventory(1, "unit-only", CompletionRequirements.products.sorted())
    private fun manifest(): CoverageManifest {
        val rows = CompletionRequirements.current().journeys
        return CoverageManifest(2, rows.groupBy { it.key.target }.map { (id, entries) ->
            Target(id, entries.map { it.key.surface }.toSet())
        }, rows.map { row -> FunctionalCase(row.key.target, row.key.surface, "unit-only", "runner",
            if (row.key.surface == Surface.HEADLESS) null else "https://v3-unit.datamancy.net/", row.installAssertions,
            row.key.journey, row.key.variant, row.restoreAssertions) })
    }
    private fun fixture(block: (Path, CoverageManifest) -> Unit) {
        val root = Files.createTempDirectory("requirements-unit-")
        try { Files.writeString(root.resolve("runner"), "unit fixture only"); block(root, manifest()) }
        finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `compiled policy matches selected inventory and explicitly names infrastructure and variants`() {
        val policy = CompletionRequirements.current()
        assertEquals(Coverage.inventory(Path.of("../platform/src/main/resources/products.json")).ids, policy.products)
        assertEquals(39, policy.products.size)
        assertEquals(57, policy.targets.size)
        assertEquals(policy.products + ReleaseGate.requiredInfrastructure, policy.targets)
        assertTrue(policy.targets.containsAll(setOf("worklane", "tuios", "pi")))
        assertEquals(107, policy.journeys.size)
        assertEquals(107, policy.journeys.map { it.key.id }.toSet().size)
        assertEquals(57, policy.journeys.count { it.key.variant == CaseVariant.NATIVE })
        assertEquals(28, policy.journeys.count { it.key.variant == CaseVariant.BROWSER })
        assertEquals(22, policy.journeys.count { it.key.surface == Surface.ANDROID })
        assertTrue(policy.androidClassificationComplete)
        assertTrue(policy.journeys.all { it.key.id.matches(Regex("[a-z][a-z0-9-]{0,95}")) })
        assertEquals(CompletionRequirements.encoded(), json.encodeToString(policy))
        assertTrue(CompletionRequirements.sha256().matches(Regex("[a-f0-9]{64}")))
        val mutated = policy.targets.toMutableSet().apply { clear() }
        assertTrue(mutated.isEmpty())
        assertEquals(57, CompletionRequirements.current().targets.size)
    }

    @Test fun `complete minimum declarations pass structure but missing client variants and semantics do not`() = fixture { root, full ->
        assertEquals(emptyList(), Coverage.gaps(inventory, full, root))
        val api36 = full.cases.first { it.variant == CaseVariant.API36 }
        assertTrue(Coverage.gaps(inventory, full.copy(cases = full.cases - api36), root)
            .contains("missing required journey: ${api36.evidenceKey()}"))
        val first = full.cases.first()
        for (bad in listOf(first.copy(assertions = setOf("fake-green")), first.copy(restoreAssertions = setOf("fake-green")),
            first.copy(journey = null), first.copy(variant = null), first.copy(journey = "../../escape"),
            first.copy(journey = "workflow--native"), first.copy(variant = CaseVariant.API34),
            first.copy(assertions = emptySet()), first.copy(restoreAssertions = emptySet()), first.copy(assertions = setOf("Bad")))) {
            assertTrue(Coverage.gaps(inventory, full.copy(cases = listOf(bad) + full.cases.drop(1)), root).isNotEmpty(), bad.toString())
        }
        assertTrue(Coverage.gaps(inventory, full.copy(cases = full.cases + first), root).contains("duplicate journey variant"))
        assertTrue(Coverage.gaps(inventory.copy(products = List(39) { "fixture-$it" }), full, root)
            .contains("v2 inventory differs from the selected products"))
        assertTrue(Coverage.gaps(inventory, full.copy(schemaVersion = 1), root).contains("v2 fields require schema version 2"))
        for (surface in listOf(Surface.WEB, Surface.ANDROID)) {
            val index = full.cases.indexOfFirst { it.surface == surface }
            val cases = full.cases.toMutableList()
            cases[index] = cases[index].copy(variant = CaseVariant.NATIVE, url = "https://datamancy.net/")
            val errors = Coverage.gaps(inventory, full.copy(cases = cases), root)
            assertTrue(errors.any { it.startsWith("incompatible surface variant:") })
            assertTrue(errors.any { it.startsWith("not a real datamancy.net HTTPS route:") })
        }
    }

    @Test fun `case identity and assertion sets distinguish installation restore and each Android API`() {
        val cases = manifest().cases.filter { it.serviceId == "ntfy" && it.surface == Surface.ANDROID }
        assertEquals(2, cases.size)
        assertNotEquals(cases[0].evidenceKey(), cases[1].evidenceKey())
        for (case in cases) {
            assertEquals(case.assertions, case.requiredAssertions(ExecutionPhase.INSTALL))
            assertEquals(case.restoreAssertions, case.requiredAssertions(ExecutionPhase.RESTORE))
            assertTrue("source-oracle-readback" in case.requiredAssertions(ExecutionPhase.RESTORE))
            assertFalse("source-oracle-readback" in case.requiredAssertions(ExecutionPhase.INSTALL))
        }
    }

    @Test fun `legacy record serialization remains byte compatible without silently acquiring v2 authority`() {
        val raw = """{"serviceId":"ntfy","surface":"HEADLESS","action":"legacy","runner":"runner","url":null,"assertions":["readback"]}"""
        val case = json.decodeFromString<FunctionalCase>(raw)
        assertEquals(raw, json.encodeToString(case))
        assertEquals("ntfy-headless", case.evidenceKey())
        assertNull(case.journeyKey())
        assertEquals(case.assertions, case.requiredAssertions(ExecutionPhase.RESTORE))
        val h = "a".repeat(64)
        val binding = ExecutionBinding("trial", "generation", ExecutionPhase.INSTALL, CandidateIdentity(h, h, h, h, h))
        val invocation = CaseInvocation("invocation", binding, "ntfy", Surface.HEADLESS, h, h, h, setOf("readback"))
        val encoded = json.encodeToString(invocation)
        assertFalse("journey" in encoded)
        assertFalse("variant" in encoded)
        assertEquals(invocation, json.decodeFromString<CaseInvocation>(encoded))
        assertEquals("ntfy-headless", invocation.evidenceKey())
        val observation = NativeCaseObservation(invocationId = "invocation", serviceId = "ntfy", surface = Surface.HEADLESS,
            generationId = "generation", phase = ExecutionPhase.INSTALL, assertions = mapOf("readback" to true), artifacts = mapOf("data" to h))
        assertFalse("variant" in json.encodeToString(observation))
    }

    @Test fun `requirements CLI emits policy not fabricated executable cases`() {
        val output = mutableListOf<String>()
        val errors = mutableListOf<String>()
        assertEquals(0, runRequirementsGate(emptyList(), errors::add, output::add))
        assertEquals(CompletionRequirements.current(), json.decodeFromString<CompletionRequirementSet>(output.single()))
        assertEquals(2, runRequirementsGate(listOf("extra"), errors::add, output::add))
        assertEquals(1, output.size)
    }
}
