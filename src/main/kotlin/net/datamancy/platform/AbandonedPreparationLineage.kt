package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

/** A genuinely new INSTALL must explicitly inherit only the FAILED history,
 * never its INSTALL credentials, member spec, state or native ACK. */
@Serializable internal data class AbandonedPreparationLineage(
    val priorGeneration:String,val terminal:ActivationInput,val priorCensus:ActivationInput,
    val priorControllerSha256:String,val correctedOwnershipSourceSha256:String,
    val reason:String="old-controller-final-sealed-ownership-check-used-empty-kopia-inventory",
    val generationScopedCredentials:String="new-issuance-only-no-transplant")

internal object AbandonedPreparationLineages {
    private val id=Regex("q-[a-f0-9]{12}")
    private val hash=Regex("[a-f0-9]{64}")
    internal val ownershipSourceSha256: String by lazy {
        val bytes = requireNotNull(javaClass.getResourceAsStream("/provenance/SiteOwnership.kt")) {
            "Controller build is missing ownership source provenance"
        }.use { it.readBytes() }
        ReleaseLocks.sha256(bytes)
    }
    private val json=Json { ignoreUnknownKeys=false }
    /** Prospective NEW requests have no historical source exception, even if a
     * previous release happens to have sealed another generation. */
    fun inspect(target:String,newController:String,lineage:AbandonedPreparationLineage):PreparationTerminalDisposition {
        require(ownershipSourceSha256 == lineage.correctedOwnershipSourceSha256) {
            "Fresh successor must bind current corrected ownership source"
        }
        return inspectBound(target,newController,lineage)
    }
    /** Pure binding check used only AFTER sealed bytes and typed terminal match.
     * It is not an independent authority to enter retained mode. */
    internal fun retainedIdentity(bundle:GenerationBundle,lineage:AbandonedPreparationLineage,target:String):Boolean =
        bundle.request.id==target && bundle.request.abandonedPreparation==lineage &&
            bundle.request.releaseCandidateSha256==bundle.request.candidateSha256 &&
            bundle.members.size==1 && bundle.members.single().member.name==bundle.members.single().spec.name &&
            bundle.members.single().spec.fragmentBinding?.controllerSha256==bundle.request.releaseCandidateSha256 &&
            lineage.correctedOwnershipSourceSha256.matches(hash)
    internal fun sealedBytes(bytes:ByteArray,bundle:GenerationBundle,expected:String):Boolean =
        ReleaseLocks.sha256(bytes)==expected &&
            runCatching { json.decodeFromString<GenerationBundle>(
                bytes.decodeToString(throwOnInvalidSequence=true))==bundle }.getOrDefault(false)
    /** A different operation: authenticate a REAL retained sealed bundle by its
     * original typed terminal. Never use this for issuing fresh inputs or seal.
     * Terminal verification reads original immutable receipts, NOT live native state. */
    fun inspectRetained(bundle:GenerationBundle,lineage:AbandonedPreparationLineage):PreparationTerminalDisposition {
        val target=bundle.request.id
        val expected=when(target) {
            Q07PartialInstalledUnitTerminal.generation -> {
                val terminal=Q07PartialInstalledUnitTerminal.verify(GenerationAfterQ07Lineage.predecessor)
                require(terminal.generation==target && terminal.bundleSha256==Q07PartialInstalledUnitTerminal.bundleSha &&
                    terminal.originalInstallResultAbsent && terminal.stageIntentAbsent && terminal.managedPrepareAbsent)
                terminal.bundleSha256
            }
            Q74ImportedImageInstalledUnitTerminal.generation -> {
                val terminal=Q74ImportedImageInstalledUnitTerminal.verify(GenerationAfterQ74Lineage.predecessor)
                require(terminal.generation==target && terminal.bundleSha256==Q74ImportedImageInstalledUnitTerminal.bundleSha &&
                    terminal.originalStageResultAbsent && terminal.originalManagedResultAbsent &&
                    terminal.originalWorklaneResultAbsent)
                terminal.bundleSha256
            }
            else -> error("No original typed retained-install terminal for this generation")
        }
        val bytes=ReleasePrivateFiles.read(GenerationRuntime.BASE.resolve(target).resolve("bundle.json"),4194304)
        require(sealedBytes(bytes,bundle,expected) && retainedIdentity(bundle,lineage,target)) {
            "Retained source may only bind its exact sealed bundle, controller and typed original terminal"
        }
        return inspectBound(target,requireNotNull(bundle.request.releaseCandidateSha256),lineage)
    }
    private fun inspectBound(target:String,newController:String,lineage:AbandonedPreparationLineage):PreparationTerminalDisposition {
        require(id.matches(target) && id.matches(lineage.priorGeneration) && target!=lineage.priorGeneration &&
            hash.matches(newController) && hash.matches(lineage.priorControllerSha256) &&
            newController!=lineage.priorControllerSha256 &&
            lineage.reason=="old-controller-final-sealed-ownership-check-used-empty-kopia-inventory" &&
            lineage.generationScopedCredentials=="new-issuance-only-no-transplant") {
            "A changed controller requires original terminal lineage and genuine fresh inputs"
        }
        val root=GenerationRuntime.BASE.resolve(lineage.priorGeneration)
        val saved=GenerationPreparationTerminalDisposition.readStored(root,lineage.priorCensus,lineage.terminal)
        val prior=Path.of("/mnt/media/p0-v3/runtime-deployments/${saved.member}.json")
        val bytes=ReleasePrivateFiles.read(prior,4194304)
        require(ReleaseLocks.sha256(bytes)==saved.manifestSha256)
        val spec=json.decodeFromString<PrivateDeploymentSpec>(bytes.decodeToString(throwOnInvalidSequence=true))
        require(spec.fragmentBinding?.controllerSha256==lineage.priorControllerSha256 &&
            saved.member.startsWith("${lineage.priorGeneration}-") &&
            saved.failedOutcomes.size==3 && saved.memberFileSha256.size>1)
        return saved
    }
    /** For the first NEW native effect, not just a request/source review:
     * re-observe old generation under the global owner/RSS and native locks. */
    fun verifyLive(target:String,newController:String,lineage:AbandonedPreparationLineage) {
        inspect(target,newController,lineage)
        GenerationPreparationTerminalDisposition.verify(GenerationRuntime.BASE.resolve(lineage.priorGeneration),lineage.priorCensus,lineage.terminal)
    }
}
