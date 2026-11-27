package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith
import java.nio.file.Files
import java.nio.file.Path

class FreshManagedNativeSelectionTest {
    @Test fun freshUnknownIdNeverFallsBackToOldHostArchiveOrGraph() {
        val next="q-aaaaaaaaaaaa"
        assertTrue(FreshManagedNativeSelection.lateHost(next))
        assertTrue(FreshManagedNativeSelection.normalized(next))
        assertTrue(FreshManagedNativeSelection.rootlessVfs(next))
        assertFalse(FreshManagedNativeSelection.normalized("q-5962a9fda75b"))
        assertFalse(FreshManagedNativeSelection.lateHost("q-4d3c1cb287e5"))
        assertTrue(FreshManagedNativeSelection.rootlessVfs(GenerationAfterNativeImportLineage.generation))
        assertFailsWith<IllegalArgumentException> { FreshManagedNativeSelection.normalized("../../foreign") }
    }
    @Test fun futureSelectedGraphIsDerivedFromExactPlanAndBoundGenerationRoot() {
        val next="q-aaaaaaaaaaaa"
        val root=GenerationRuntime.BASE.resolve(next)
        val source=GenerationR9ManagedPlan.selectedSourcePath(next,root)
        kotlin.test.assertEquals(Path.of(
            "/mnt/media/p0-v3/release-bootstrap-anchors/managed-lanes/$next/managed-plan.json"),source)
        assertFailsWith<IllegalArgumentException> {
            GenerationR9ManagedPlan.selectedSourcePath(next,GenerationRuntime.BASE.resolve("q-bbbbbbbbbbbb"))
        }
        assertFailsWith<IllegalArgumentException> {
            GenerationR9ManagedPlan.selectedSourcePath("../../foreign",root)
        }
        val managed=root.resolve("managed")
        val lane="d86a930b-f168-41c3-8b3f-2b190400c922"
        val subject="ca240694-c190-4116-b87e-813b4502eb92"
        val lanes=ManagedLaneKind.entries.map { kind -> ManagedLaneSpec(kind,lane,subject,"p0v3-managed",
            "home","home/workspace",if(kind==ManagedLaneKind.WORKLANE)4096 else 0,
            if(kind==ManagedLaneKind.WORKLANE)16384 else 0) }
        fun pin(path:String)=ActivationInput(path,"a".repeat(64))
        val image=ManagedLaneImageBinding(pin("/tmp/selected.oci.tar"),4096,34359738368L,
            "sha256:"+"b".repeat(64),"example.test/image@sha256:"+"b".repeat(64),
            "sha256:"+"c".repeat(64),listOf("sha256:"+"d".repeat(64)))
        val native=ManagedLaneHostBinding(pin("/tmp/worklane"),pin("/usr/bin/podman"),
            pin(managed.resolve("inputs/target-lane.toml").toString()),
            pin(managed.resolve("control/storage.conf").toString()),
            ManagedBrokerServiceBinding("e".repeat(64),"f".repeat(64),
                pin(managed.resolve("inputs/broker.json").toString())),imageArchive=image)
        val plan=ManagedLanePlan(next,lanes,native)
        val principal=plan.copy(generation=GenerationPrincipalV2Source.generation)
        val revised=principal.copy(native=native.copy(broker=requireNotNull(native.broker).copy(
            controllerSha256="1".repeat(64),executableSha256="2".repeat(64))))
        val originalSource=Path.of("/private/managed-plan.json")
        kotlin.test.assertEquals(Path.of("/private/managed-plan.controller-${"1".repeat(64)}.json"),
            GenerationR9ManagedPlan.principalControllerRevisionPath(originalSource,principal,revised))
        assertFailsWith<IllegalArgumentException> {
            GenerationR9ManagedPlan.principalControllerRevisionPath(originalSource,principal,
                revised.copy(native=revised.native.copy(manifest=pin("/foreign"))))
        }
        assertFailsWith<IllegalArgumentException> {
            GenerationR9ManagedPlan.principalControllerRevisionPath(originalSource,plan,revised.copy(generation=next))
        }
        assertFailsWith<IllegalArgumentException> {
            FreshManagedNativeSelection.requireProspectiveSelectedPlan(plan)
        } // coherent-looking but OLD/foreign Worklane pin cannot be selected
        assertFailsWith<Exception> { GenerationR9ManagedPlan.requireProspectiveMaterialize(plan,root) }
        val selected=RootlessVfsGraphCensus.Selected.fromPlan(root,plan)
        kotlin.test.assertEquals(managed.resolve("control/data/containers/storage"),selected.graph)
        kotlin.test.assertEquals(managed.resolve("control/run/containers"),selected.run)
        selected.requireStorage(("[storage]\ndriver = \"vfs\"\ngraphroot = \"${selected.graph}\"\n"+
            "runroot = \"${selected.run}\"\nrootless_storage_path = \"${selected.graph}\"\n").toByteArray())
        assertFailsWith<IllegalArgumentException> {
            selected.requireStorage("[storage]\ndriver = \"vfs\"\ngraphroot = \"/foreign\"\n".toByteArray())
        }
        assertFailsWith<IllegalArgumentException> { RootlessVfsGraphCensus.Selected.fromPlan(root.resolve("foreign"),plan) }
        assertFailsWith<IllegalArgumentException> { RootlessVfsGraphCensus.Selected.fromPlan(GenerationRuntime.BASE.resolve("q-bbbbbbbbbbbb"),plan) }
        val altered=plan.copy(native=native.copy(storageConfig=pin(managed.resolve("control/podman-graph").toString())))
        assertFailsWith<IllegalArgumentException> { RootlessVfsGraphCensus.Selected.fromPlan(root,altered) }
        assertFailsWith<IllegalArgumentException> { RootlessVfsGraphCensus.requireNativePaths(selected,
            managed.resolve("control/podman-graph"),selected.run) }
    }
    @Test fun symlinkAliasToSameResolvedTargetIsNotAnAuthorizedSelectedPath() {
        val scratch=Files.createTempDirectory("selected-root-no-alias-")
        try {
            val actual=Files.createDirectory(scratch.resolve("actual"))
            val alias=Files.createSymbolicLink(scratch.resolve("alias"),actual)
            kotlin.test.assertEquals(actual.toRealPath(),alias.toRealPath())
            assertFailsWith<IllegalArgumentException> {
                RootlessVfsGraphCensus.requireNoSymlinkAncestors(alias.resolve("child"))
            }
            RootlessVfsGraphCensus.requireNoSymlinkAncestors(actual)
        } finally {
            Files.deleteIfExists(scratch.resolve("alias"))
            Files.deleteIfExists(scratch.resolve("actual"))
            Files.deleteIfExists(scratch)
        }
    }
}
