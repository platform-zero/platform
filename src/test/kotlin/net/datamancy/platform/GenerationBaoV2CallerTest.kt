package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.io.path.createTempDirectory
import kotlin.test.*

/** Offline only: no controller, Quadlet manager, commands, or native state. */
class GenerationBaoV2CallerTest {
    private val digest = "a".repeat(64)
    private val generation = "q-111111111111"
    private val member = GenerationMember("$generation-v2")
    private val operation = GenerationFreshBaoOperation.principals(generation,
        ActivationInput(GenerationBaoPrincipalSetup.reviewPath(generation).toString(), digest))

    private fun selected(phase: FragmentPhase = FragmentPhase.INSTALL): PrivateDeploymentSpec {
        val selection = PackagedGraphFragment.pendingV3R10().first
        val products = (FragmentRecipes.fragments(5) + selection.fragments.drop(2).map {
            PackagedGraphFragment.loadPendingV3(it.id, it.revision, 10)
        }).flatMap { it.definition.artifacts }.toSet() + "kopia"
        val inventory = NativeBaoCandidate.inventory(AcquiredInventory(1, "offline-synthetic", products.map { product ->
            val hash = ReleaseLocks.sha256(product.encodeToByteArray())
            val image = "localhost/$product@sha256:$hash"
            AcquiredImage(product, "offline", image, image, hash, listOf(image), "sha256:$hash", "amd64", "linux")
        }))
        return CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory, member.name, phase,
            controllerSha256 = digest, controllerUid = 1000, controllerGid = 1000)
    }

    @Test fun coordinatorSelectionIsProspectiveScopedAndExcludesThirdSubjectAndJwt() {
        val identity = FreshIdentityBootstrap(ownerUuid = "9ce3cfa3-21b8-4fe3-a758-7a7682f85920",
            outsiderUuid = "4d07b398-366e-4be5-adaf-a87ddafd61c6",appNonMemberUuid = "4f5fd250-215f-4f31-828a-70bbfe2179b6")
        val selected = GenerationPrincipalV2Source.selection(GenerationPrincipalV2Source.generation,identity)
        assertEquals(listOf(identity.ownerUuid),selected.memberSubjects)
        assertEquals(listOf(identity.ownerUuid,identity.outsiderUuid),selected.enrolled.map { it.subject })
        assertTrue(selected.enrolled.all { it.authMount == NativeBaoCandidate.HUMAN_MOUNT })
        assertNull(selected.machine)
        assertFailsWith<IllegalArgumentException> { GenerationPrincipalV2Source.selection(generation,identity) }
    }

    @Test fun ownedAssemblyRegistrySelectsOnlyTheExactPrincipalClosure() {
        val selector = CanonicalSharedYamlGraph.PRINCIPAL_BAO_ASSEMBLY_RECIPE
        val recipe = GenerationAssembly.catalog.single { it.id == selector }
        assertEquals(member.name, GenerationAssembly.memberName(generation,selector))
        assertEquals(CanonicalSharedYamlGraph.pendingR10Capabilities() - "keykeeper",recipe.capabilities)
        assertNotNull(recipe.prepareWithRequest)
        assertNull(recipe.prepareBound)
        val spec = selected()
        assertEquals(CanonicalSharedYamlGraph.PRINCIPAL_INSTALL_PROCESSES,spec.processes.size)
        assertEquals(CanonicalSharedYamlGraph.PRINCIPAL_INSTALL_DAEMONS,spec.processes.count { !it.oneShot })
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
        assertTrue(CanonicalSharedYamlGraph.permitsPrivateIssuerBridge(spec,manifest))
        assertFalse(CanonicalSharedYamlGraph.permitsPrivateIssuerBridge(spec,PackagedGraphFragment.pendingV3R10().first))
        val graph = CanonicalPrivateIngressTrust.project(manifest,spec)
        assertTrue("auth.datamancy.net" in graph)
        assertTrue("keykeeper.datamancy.net" !in graph)
        assertTrue(CanonicalGraphCaddyfile.siteRoutes(manifest,spec).none { it.product in setOf("keykeeper","openbao") })
        assertTrue(NotebookSelectedGraph.selected(GenerationRuntime.BASE.resolve(generation),spec))
        assertEquals(spec.processes.map { it.id }.toSet(),CanonicalSharedYamlGraph.processOwnersFor(spec).keys)
        assertEquals(PrivateDeployment.inputNames(spec).toSet(),CanonicalSharedYamlGraph.inputOwnersFor(spec).keys)
        assertTrue(CanonicalSharedYamlGraph.processOwnersFor(spec).values.none { it == "keykeeper" })
        val pin = ActivationInput(GenerationBaoPrincipalSetup.assemblyReviewPath(generation).toString(),digest)
        assertEquals(pin,GenerationFreshBaoOperation.principals(generation,pin).principalSetup)
        assertFails { GenerationFreshBaoOperation.principals("q-222222222222",pin) }
        val inventory = Json.encodeToString(AcquiredInventory(1,"offline",emptyList())).encodeToByteArray()
        val request = AssemblyRequest(id = generation,candidateSha256 = digest,
            inventorySha256 = ReleaseLocks.sha256(inventory),selections = listOf(AssemblySelection(selector)),
            diskReservationMiB = 131072,store = RuntimeStore.CANONICAL_V2,baoBootstrapOperation = operation)
        assertEquals("Principal V2 requires a fresh original namespace and an external owned review pin",
            assertFailsWith<IllegalArgumentException> { GenerationAssembly().plan(request,inventory) }.message)
    }

    @Test fun exactV2BindingPassesProductionValidatorWithoutRelaxingLegacyRegex() {
        val spec = selected()
        val binding = requireNotNull(spec.fragmentBinding)
        assertTrue(PrivateDeployment.validate(spec).isNotEmpty())
        // No shared-recipe-only socket mounts when testing the generic recipe grammar.
        fun withRecipe(recipe: String) = spec.copy(fragmentBinding = binding.copy(recipe = recipe),
            processes = spec.processes.map { it.copy(controlSocketMount = null) })
        assertFailsWith<IllegalArgumentException> { PrivateDeployment.validate(withRecipe("${binding.recipe}-other")) }
        val generic = "a".repeat(24)
        assertTrue(PrivateDeployment.validate(withRecipe(generic)).isNotEmpty())
        assertEquals("Only exact generation-bound control sockets may be mounted",
            assertFailsWith<IllegalArgumentException> {
                PrivateDeployment.validate(spec.copy(fragmentBinding = binding.copy(recipe = generic)))
            }.message)
        val foreignSocket = spec.copy(processes = spec.processes.map { process ->
            if (process.id == "caddy") process.copy(controlSocketMount = requireNotNull(process.controlSocketMount)
                .copy(source = GenerationRuntime.BASE.resolve("q-222222222222/managed/control/run").toString())) else process
        })
        assertEquals("Only exact generation-bound control sockets may be mounted",
            assertFailsWith<IllegalArgumentException> { PrivateDeployment.validate(foreignSocket) }.message)
        assertFailsWith<IllegalArgumentException> { PrivateDeployment.validate(withRecipe("a".repeat(25))) }
    }

    @Test fun productionScopeDoesNotConfuseExactV2InstallRestoreOrLegacy() {
        val spec = selected()
        val binding = requireNotNull(spec.fragmentBinding)
        val pin = GenerationPin(member, digest, emptyMap(), digest, spec)
        val source = GenerationBundle(GenerationRequest(id = generation, candidateSha256 = digest,
            members = listOf(member), diskReservationMiB = 1024, store = RuntimeStore.CANONICAL_V2,
            baoBootstrapOperation = operation), listOf(pin), 1024,
            ownership = BoundSiteOwnership(AssemblySummary(AssemblyRequest(id = generation, candidateSha256 = digest,
                inventorySha256 = digest, selections = emptyList(), diskReservationMiB = 1024), emptyList(), emptySet()),
                SiteOwnership(site = "fixture", assemblySha256 = digest, processes = emptyList(),
                    state = emptyList(), inputs = emptyList(), routes = emptyList()), emptySet()))
        assertEquals(FragmentPhase.INSTALL, GenerationRuntime.quadletPrincipalBaoPhase(source, pin))
        val inputs = PrivateDeployment.inputNames(spec).associateWith { digest }
        val sealed = pin.copy(runtimeFingerprint = PrivateDeployment.expectedFingerprint(spec, inputs), inputHashes = inputs)
        val privateOriginal = source.copy(members = listOf(sealed))
        assertNull(spec.ingress)
        assertNull(spec.nativeIngress)
        assertEquals(sealed, QualificationCanonicalTopology.requireOwner(privateOriginal))
        assertFails { QualificationCanonicalTopology.require(privateOriginal) } // QClient gate unchanged
        assertFails { QualificationCanonicalTopology.requireOwner(privateOriginal, restoredTarget = true) }
        assertFails { QualificationCanonicalTopology.requireOwner(privateOriginal.copy(ownership = null)) }
        assertFails { QualificationCanonicalTopology.requireOwner(privateOriginal.copy(members = listOf(sealed.copy(spec =
            spec.copy(networks = spec.networks + "ingress-egress"))))) }
        assertEquals(ColdRestoreCohort.WHOLE_RELEASE, GenerationRuntime.quadletKopiaImportCohort(source))
        val base = createTempDirectory("bao-v2-owner-")
        try {
            val root = Files.createDirectory(base.resolve(generation),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            val bytes = Json.encodeToString(source).encodeToByteArray()
            ReleasePrivateFiles.save(root.resolve("bundle.json"), bytes)
            val owner = RuntimeQuadletOwnerStage(root, base.resolve("unused-runtime"), base,
                installed = { _, _ -> error("Must reject before installed audit") },
                manager = QuadletUnitManager { _, _ -> error("No native operations") })
            val rejected = assertFailsWith<IllegalArgumentException> {
                owner.stage(source, ReleaseLocks.sha256(bytes), pin)
            }
            assertEquals("Principal Bao requires its original retained-owner readiness hook", rejected.message)
        } finally { base.toFile().deleteRecursively() }
        assertFails { GenerationRuntime.quadletKopiaImportCohort(source.copy(ownership = null)) }
        assertFails { GenerationRuntime.quadletKopiaImportCohort(source.copy(request = source.request.copy(baoBootstrapOperation = null))) }
        val legacyPin = pin.copy(spec = spec.copy(fragmentBinding = binding.copy(recipe = NativeBaoCandidate.RECIPE)))
        val legacy = source.copy(members = listOf(legacyPin))
        assertFails { GenerationRuntime.quadletKopiaImportCohort(legacy) }
        assertEquals(ColdRestoreCohort.FORGEJO_POSTGRES, GenerationRuntime.quadletKopiaImportCohort(
            legacy.copy(request = legacy.request.copy(baoBootstrapOperation = null))))
        val restoredPin = pin.copy(spec = spec.copy(fragmentBinding = binding.copy(phase = FragmentPhase.RESTORE.name)))
        val restored = source.copy(members = listOf(restoredPin), ownership = null,
            recoverySourceKopia = KopiaSnapshotReceipt(id = "cap-111111111111", generation = "q-222222222222",
                bundleSha256 = digest, snapshotId = digest, rootObjectId = digest, manifestSha256 = digest,
                files = 1, plaintextBytes = 1, image = "fixture", imageId = digest),
            request = source.request.copy(baoBootstrapOperation = null,
                recoveredBaoOriginal = ActivationInput("/fixture/original-result.json", digest)))
        assertEquals(FragmentPhase.RESTORE, GenerationRuntime.quadletPrincipalBaoPhase(restored, restoredPin))
        val originalRestoreSpec = selected(FragmentPhase.RESTORE)
        val originalRestoreInputs = PrivateDeployment.inputNames(originalRestoreSpec).associateWith { digest }
        val projected = restoredPin.copy(spec = originalRestoreSpec, inputHashes = originalRestoreInputs,
            runtimeFingerprint = PrivateDeployment.expectedFingerprint(originalRestoreSpec, originalRestoreInputs))
        val privateRestore = restored.copy(members = listOf(projected))
        assertEquals(projected, QualificationCanonicalTopology.requireOwner(privateRestore, restoredTarget = true))
        assertTrue(projected.spec.processes.none { it.oneShot })
        assertFails { QualificationCanonicalTopology.requireOwner(privateRestore) }
        assertFails { GenerationRuntime.quadletKopiaImportCohort(restored) }
        assertFails { GenerationRuntime.quadletPrincipalBaoPhase(restored.copy(recoverySourceKopia = null), restoredPin) }
        assertFails { GenerationRuntime.quadletPrincipalBaoPhase(
            restored.copy(request = restored.request.copy(recoveredBaoOriginal = null)), restoredPin) }
    }

    @Test fun productionReadinessGateRequiresOriginalPhaseSpecificAcknowledgments() {
        val root = createTempDirectory("bao-v2-original-ack-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        try {
            fun ack(service: String, hash: String = digest, cid: String = digest) {
                ReleasePrivateFiles.save(root.resolve("quadlet-member-${member.name}-$service.result.json"),
                    Json.encodeToString(QuadletMemberStart(bundleSha256 = hash, member = member.name,
                        process = service, installedAuditSha256 = digest, containerId = cid,
                        status = RuntimeStatus(service, "running", null))).encodeToByteArray())
            }
            fun gate(phase: FragmentPhase) = requirePrincipalBaoStartAcks(root, digest, member.name, phase)
            assertFails { gate(FragmentPhase.RESTORE) }
            ack("bao")
            gate(FragmentPhase.RESTORE)
            assertFails { gate(FragmentPhase.INSTALL) }
            ack("keycloak")
            assertFails { gate(FragmentPhase.INSTALL) }
            ack("caddy", hash = "b".repeat(64))
            assertFails { gate(FragmentPhase.INSTALL) }
            Files.delete(root.resolve("quadlet-member-${member.name}-caddy.result.json"))
            ack("caddy")
            gate(FragmentPhase.INSTALL)
        } finally { root.toFile().deleteRecursively() }
    }
}
