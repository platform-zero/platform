package net.datamancy.platform

/** Historical choices are fixed; an unknown fresh generation NEVER falls back
 * to the old pre-late-broker host, unnormalized OCI archive, or legacy graph.
 * The new selection must still pass the independently pinned host/archive proofs. */
internal object FreshManagedNativeSelection {
    private val legacyArchive=setOf("q-5962a9fda75b","q-5712d9335843","q-dd36ebcf43ef")
    private val historicalOldHost=legacyArchive+setOf("q-4d3c1cb287e5",
        GenerationAfterNativeImportLineage.generation)
    private val historicalOldLayout=legacyArchive+"q-4d3c1cb287e5"
    private fun valid(generation:String) {
        require(generation.matches(Regex("q-[a-f0-9]{12}")))
    }
    fun normalized(generation:String):Boolean { valid(generation);return generation !in legacyArchive }
    fun lateHost(generation:String):Boolean { valid(generation);return generation !in historicalOldHost }
    fun rootlessVfs(generation:String):Boolean { valid(generation);return generation !in historicalOldLayout }
    fun requireLateHost(generation:String,selected:ActivationInput) {
        require(lateHost(generation)) { "Historical host must retain original pinned source" }
        WorklaneLateBrokerImportProof.verifySelected(selected)
    }
    /** The caller must already have independently reopened a sealed portable run. A failed
     * portable source test never selects historical archive/store paths. */
    fun requireProspectiveSelectedPlan(plan: ManagedLanePlan, context: PortableInstallContext,
        inputs: PortableReleaseInputs) {
        if (context.detachedFixture) PortableReleaseInputProducer.requireManagedPlan(context, inputs, plan)
        else PortableManagedSource.requireProspectiveMaterialize(context, inputs, plan)
    }

    /** No unknown generation may seal an internally consistent but OLD host
     * binary/archive pair. This is checked before any native image import. */
    fun requireProspectiveSelectedPlan(plan:ManagedLanePlan) {
        require(plan.native.brokerHost?.portable == null) { "Portable managed source cannot select historical inputs" }
        val generation=plan.generation
        if (lateHost(generation)) requireLateHost(generation,plan.native.worklane)
        if (normalized(generation)) require(
            GenerationNormalizedWorklaneImage.requireSelected(plan.native.imageArchive)==
                GenerationNormalizedWorklaneImage.planned()) {
            "Selected fresh Worklane image differs from the authenticated r3 binding"
        }
        if (rootlessVfs(generation)) RootlessVfsGraphCensus.Selected.fromPlan(
            GenerationRuntime.BASE.resolve(generation),plan)
    }
}
