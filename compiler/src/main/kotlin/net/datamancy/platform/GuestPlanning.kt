package net.datamancy.platform

internal data class GuestDefinition(val ref: String, val fragment: GraphFragment, val taskBytes: ByteArray? = null)

/** Resolved before reading an OCI file. This is not authorization to render or publish. */
internal class GuestPlan(
    val selected: GuestSelection,
    val auth: GuestAuthGraph.Plan?,
    val loaded: List<GuestDefinition>,
    internal val peers: List<GraphFragment>,
    val rosters: GuestRosters,
    val attachments: Map<String, Set<String>>,
) {
    val boot = loaded.filter { it.taskBytes == null }.map { it.fragment }
    val artifacts = loaded.flatMap { it.fragment.artifacts }.distinct().sorted()
    val capabilities = auth?.report?.capabilities ?: selected.imageFileCapabilities
}

internal object GuestPlanning {
    private val fragmentPath = Regex("v[23]/([a-z][a-z0-9-]{0,39})/r([1-9][0-9]*)")

    private fun load(ref: String): GuestDefinition {
        val path = fragmentPath.matchEntire(ref) ?: error("Expected normalized v2/v3 fragment path: $ref")
        val resource = GuestPlanning::class.java.getResourceAsStream("/fragments/$ref/fragment.yaml")
            ?: error("No canonical fragment at $ref")
        val fragment = resource.use { GraphFragment.lint(it.readAllBytes()) }.also {
            require(it.product == path.groupValues[1] && it.revision.toString() == path.groupValues[2]) {
                "Canonical fragment product/revision differs from its path: $ref"
            }
        }
        val task = GuestPlanning::class.java.getResourceAsStream("/fragments/$ref/task.json")
            ?.use { it.readAllBytes() }
        require((fragment.product == "kopia") == (task != null)) { "Missing or unsupported manual task: $ref" }
        return GuestDefinition(ref, fragment, task)
    }

    fun wire(peers: List<GraphFragment>, auth: GuestAuthGraph.Plan?) =
        GuestIngressWiring.project(GuestOwnerMail.wire(GuestSocialSiteInputs.wire(peers)), auth)

    fun resolve(text: String): GuestPlan {
        val selected = GuestProfiles.decode(text)
        val cache = mutableMapOf<String, GuestDefinition>()
        fun definition(ref: String) = cache.getOrPut(ref) { load(ref) }
        val auth = GuestAuthGraph.resolve(selected.schemaVersion, selected.authMode, selected.fragments, selected.fullStack, selected.disposableOpenBao, selected.disposableWorkplace) { definition(it).fragment }
        if (auth != null) require(selected.imageFileCapabilities.isEmpty()) { "Capabilities belong to the resolved module" }
        val source = auth?.definitions?.map { (ref, fragment) -> definition(ref).copy(fragment = fragment) }
            ?: selected.fragments.sorted().map(::definition)
        val fragments = source.filter { it.taskBytes == null }.map {
            GuestPostgres.project(GuestPortalWiring.project(GuestFireflyImporterWiring.project(GuestErpWiring.project(it.fragment))), selected.disposableWebSearch)
        }
        require(!(selected.disposableMasChat && selected.disposableElementChat)) { "Select exactly one disposable Matrix roster" }
        val chatProfile = selected.disposableMasChat || selected.disposableElementChat
        val nativeMatrix = fragments.any(GuestElementAuth::native)
        require(!nativeMatrix || !chatProfile) { "Issuer roster cannot commission native MAS members" }
        val peers = if (chatProfile || nativeMatrix) GuestMasPeer.wire(fragments) else fragments
        val wired = wire(peers, auth).associateBy { it.product }
        val loaded = source.map { if (it.taskBytes == null) it.copy(fragment = wired.getValue(it.fragment.product)) else it }
        val boot = loaded.filter { it.taskBytes == null }.map { it.fragment }
        val rosters = GuestProfiles.validate(selected, auth, boot)
        return GuestPlan(selected, auth, loaded, peers, rosters, GuestNetworks.validateClosure(boot))
    }
}
