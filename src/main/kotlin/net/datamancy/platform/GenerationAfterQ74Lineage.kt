package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS

/** q74's original disabled-unit INSTALL succeeded; the native image import
 * completed, but stage and managed/Worklane PREPARE results were never written.
 * No install ACK or imported graph is inherited by this distinct successor. */
internal object GenerationAfterQ74Lineage {
    const val generation="q-cbad20fee2c3"
    const val predecessorSha="ce55fff8f5ef80c2fe9122a57e5c0e375824093a3be9a0a6ab7fe3c9b0c9ca17"
    val predecessor=ActivationInput(
        "/mnt/media/p0-v3/release-generations/q-74ba90c9136d/imported-image-installed-disabled-units-uncertain-prepare-v1.disposition.json",
        predecessorSha)
    fun verify(q74:ActivationInput,q07:ActivationInput,q9b:ActivationInput,q583:ActivationInput,
        full:ActivationInput,q273:ActivationInput,qc3:ActivationInput,q4d:ActivationInput,rootless:ActivationInput) {
        require(q74==predecessor)
        GenerationAfterQ07Lineage.verify(q07,q9b,q583,full,q273,qc3,q4d,rootless)
        val original=Q74ImportedImageInstalledUnitTerminal.verify(q74)
        require(original.installedUnitAudits.size==134 && original.graphAllocatedBytes>=4294967296L &&
            original.graphEntries>=180000 && original.originalStageResultAbsent &&
            original.originalManagedResultAbsent && original.originalWorklaneResultAbsent &&
            !original.applicationStarted && original.qualificationCycles==0)
    }
    fun beforeSourceIssue(value:String) {
        if(value==generation) {
            require(!Files.exists(GenerationRuntime.BASE.resolve(value),NOFOLLOW_LINKS))
            verify(predecessor,GenerationAfterQ07Lineage.predecessor,GenerationAfterQ9bLineage.predecessor,
                GenerationAfterQ583Lineage.predecessor,GenerationAfterQ583Lineage.isolatedFullPrepare,
                GenerationAfterQ273Lineage.predecessor,GenerationAfterCapacityRefusalLineage.qc3,
                GenerationAfterNativeImportLineage.terminal,GenerationAfterNativeImportLineage.probe)
        }
    }
}
