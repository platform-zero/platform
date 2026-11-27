package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/** Prospective authority only. q74's original results are never replayed and
 * qcbad's preseal refusal cannot be upgraded to a successful generation. */
internal object GenerationFreshRetainedSuccessorSource {
    const val q07BundleSha256="acb6a27eee51d95e46412704f894d601892e7875dbc035bdd7e843742af8c82f"
    val currentPin=ActivationInput(
        "/mnt/media/p0-v3/release-generations/q-74ba90c9136d/q07-after-q74-disabled-generator-reload-v1.disposition.json",
        "64e009e6e3d6aee09decec304017d94a6b4d840a9d1f7016f16e964cbea561a3")
    private val generation=Regex("q-[a-f0-9]{12}")
    private val reserved=setOf(GenerationAfterQ74Lineage.generation,GenerationAfterQ07Lineage.generation,
        Q07PartialInstalledUnitTerminal.generation,Q74ImportedImageInstalledUnitTerminal.generation)
    fun prospective(id:String,pin:ActivationInput,root:Path=GenerationRuntime.BASE) {
        require(root==GenerationRuntime.BASE && !Files.exists(root.resolve(id),NOFOLLOW_LINKS))
        retained(id,pin)
    }
    fun retained(id:String,pin:ActivationInput) {
        require(generation.matches(id) && id !in reserved && pin==currentPin) {
            "Fresh successor requires a distinct ID and exact persisted CURRENT receipt"
        }
        GenerationAfterQ74Lineage.verify(GenerationAfterQ74Lineage.predecessor,
            GenerationAfterQ07Lineage.predecessor,GenerationAfterQ9bLineage.predecessor,
            GenerationAfterQ583Lineage.predecessor,GenerationAfterQ583Lineage.isolatedFullPrepare,
            GenerationAfterQ273Lineage.predecessor,GenerationAfterCapacityRefusalLineage.qc3,
            GenerationAfterNativeImportLineage.terminal,GenerationAfterNativeImportLineage.probe)
        Q07AfterQ74ReloadReadback.verify(pin)
    }
    /** Caller MUST already hold the generation lock and RSS mutation owner.
     * This reconstruction checks all 134 current units afresh against sealed
     * sources; the pinned receipt alone is not live-install permission. */
    fun verifyLive(id:String,pin:ActivationInput,q07:GenerationBundle) {
        retained(id,pin)
        require(q07.request.id==Q07PartialInstalledUnitTerminal.generation)
        Q07AfterQ74ReloadReadback.verifyLive(q07,pin)
    }
}
