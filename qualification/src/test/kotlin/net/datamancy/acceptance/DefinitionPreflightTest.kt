package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Pure source definitions: no BEGIN, case runner, journal, native effects or credentials. */
class DefinitionPreflightTest {
    private fun fixture(block: (Path, Path, Path) -> Unit) {
        val root=Files.createTempDirectory("definition-preflight-")
        try {
            val cases=Files.createDirectory(root.resolve("cases"))
            val runner=cases.resolve("runner.sh")
            Files.writeString(runner,"#!/bin/sh\nexit 0\n")
            val inventory=Inventory(1,"fixture",List(39) { "fixture-$it" })
            val targets=(inventory.ids+ReleaseGate.requiredInfrastructure).sorted().map {
                Target(it,setOf(Surface.WEB))
            }
            val definitions=targets.map { FunctionalCase(it.serviceId,Surface.WEB,"fixture", "cases/runner.sh",
                "https://fixture.datamancy.net") }
            val products=root.resolve("products.json")
            val manifest=cases.resolve("manifest.json")
            Files.writeString(products,Json.encodeToString(inventory))
            Files.writeString(manifest,Json.encodeToString(CoverageManifest(1,targets,definitions)))
            block(products,manifest,runner)
        } finally {
            Files.walk(root).use { entries -> entries.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }
    private fun preflight(products:Path,manifest:Path):Pair<Int,DefinitionPreflight> {
        val errors=mutableListOf<String>();val output=mutableListOf<String>()
        val status=runDefinitionPreflightGate(listOf(products.toString(),manifest.toString()),
            errors::add,output::add)
        assertTrue(errors.isEmpty())
        return status to QualificationEvidence.json.decodeFromString<DefinitionPreflight>(output.single())
    }
    @Test fun `read only definition hash uses existing producer and never claims a trial`() = fixture { products,manifest,runner ->
        val (status,first)=preflight(products,manifest)
        assertEquals(0,status)
        assertEquals(QualifiedCaseExecutor.definitionSha256(products,manifest),first.definitionSha256)
        assertEquals(0,first.coverageGapCount)
        assertTrue(first.coverageGaps.isEmpty())
        assertFalse(first.qualificationEvidenceProduced)
        assertFalse(Files.exists(products.parent.resolve("qualification.jsonl")))
        assertFalse(Files.exists(products.parent.resolve("phase-fixture-install.definition-v2.json")))
        Files.writeString(runner,"#!/bin/sh\nexit 1\n") // Definition bytes change; never execute the script.
        val (secondStatus,second)=preflight(products,manifest)
        assertEquals(0,secondStatus)
        assertTrue(first.definitionSha256!=second.definitionSha256)
        assertFalse(second.qualificationEvidenceProduced)
    }
    @Test fun `missing implemented phases are reported and block readiness without hiding valid digest`() = fixture { products,manifest,runner ->
        val scripts=Files.createDirectory(products.parent.resolve("scripts"))
        val entry=scripts.resolve("qualified-runner.py")
        val adapter=scripts.resolve("adapter.py")
        Files.writeString(entry,"#!/usr/bin/python3\nraise SystemExit(0)\n")
        Files.writeString(adapter,"#!/usr/bin/python3\nraise SystemExit(0)\n")
        assertTrue(entry.toFile().setExecutable(true) && adapter.toFile().setExecutable(true))
        val old=Coverage.manifest(manifest)
        val incomplete=old.cases.first().copy(runner="scripts/qualified-runner.py",adapter="scripts/adapter.py",
            journey="workflow",variant=CaseVariant.BROWSER,assertions=setOf("browser-workflow"),
            restoreAssertions=setOf("source-oracle-readback"),implementedPhases=emptySet())
        Files.writeString(manifest,Json.encodeToString(old.copy(schemaVersion=2,
            cases=listOf(incomplete)+old.cases.drop(1))))
        val (status,result)=preflight(products,manifest)
        assertEquals(1,status)
        assertEquals(QualifiedCaseExecutor.definitionSha256(products,manifest),result.definitionSha256)
        val emitted=mutableListOf<ByteArray>()
        val errors=mutableListOf<String>()
        assertEquals(0,runDefinitionPreimageGate(listOf(products.toString(),manifest.toString()),errors::add,emitted::add))
        assertTrue(errors.isEmpty())
        assertTrue(emitted.single().contentEquals(QualifiedCaseExecutor.definitionPreimage(products,manifest)))
        assertFalse(emitted.single().last()=='\n'.code.toByte())
        assertEquals(result.definitionSha256,QualificationEvidence.hash(emitted.single()))
        assertTrue(result.coverageGaps.isNotEmpty(),"Raw engineering preimage is not BEGIN readiness")
        assertTrue(result.coverageGaps.any { it.contains("adapter phase implementation incomplete") && it.endsWith(" INSTALL") })
        assertTrue(result.coverageGaps.any { it.contains("adapter phase implementation incomplete") && it.endsWith(" RESTORE") })
        assertEquals(result.coverageGaps.size,result.coverageGapCount)
        assertFalse(result.qualificationEvidenceProduced)
        assertFalse(Files.exists(products.parent.resolve("qualification.jsonl")))
        assertTrue(Files.exists(runner)) // Fixture source remains intact; no runner was launched.
        Files.delete(entry) // Missing runner means no accurate digest, but phase gaps remain visible.
        val (missingStatus,missing)=preflight(products,manifest)
        assertEquals(1,missingStatus)
        assertEquals(null,missing.definitionSha256)
        emitted.clear();errors.clear()
        assertEquals(1,runDefinitionPreimageGate(listOf(products.toString(),manifest.toString()),errors::add,emitted::add))
        assertTrue(emitted.isEmpty())
        assertTrue(missing.coverageGaps.any { it.contains("adapter phase implementation incomplete") && it.endsWith(" INSTALL") })
        assertTrue(missing.coverageGaps.any { it.contains("missing or unsafe runner") })
    }
    @Test fun `new suite staging CLI refuses absent source without any copy or BEGIN`() = fixture { products,manifest,_ ->
        val errors=mutableListOf<String>();val output=mutableListOf<String>()
        val destination=products.parent.resolve("immutable-suite")
        assertEquals(2,runStageSourceSuiteGate(listOf(products.toString(),manifest.toString()),
            errors::add,output::add))
        assertTrue(output.isEmpty() && !Files.exists(destination))
        errors.clear()
        assertEquals(1,runStageSourceSuiteGate(listOf(products.toString(),
            manifest.resolveSibling("missing.json").toString(),destination.toString()),errors::add,output::add))
        assertTrue(output.isEmpty() && !Files.exists(destination))
        assertFalse(Files.exists(products.parent.resolve("qualification.jsonl")))
    }
    @Test fun `bad invocation or missing source refuses without hash or journal`() = fixture { products,manifest,_ ->
        val errors=mutableListOf<String>();val output=mutableListOf<String>()
        assertEquals(2,runDefinitionPreflightGate(listOf(products.toString()),errors::add,output::add))
        assertTrue(output.isEmpty())
        errors.clear()
        assertEquals(1,runDefinitionPreflightGate(listOf(products.toString(),manifest.resolveSibling("missing.json").toString()),
            errors::add,output::add))
        assertTrue(output.isEmpty())
        assertFalse(Files.exists(products.parent.resolve("qualification.jsonl")))
    }
}
