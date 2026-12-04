package net.datamancy.acceptance

/** Immutable service/surface/variant selection; context and client requests cannot choose a mode. */
internal enum class QualificationMode { HOST_NATIVE, HOST_NATIVE_WITH_DENIAL_PROBE, QCLIENT_RUNNER }

internal object QualificationExecutionPolicy {
    fun managedSourceLaneRequired(case: FunctionalCase, phase: ExecutionPhase) =
        case.serviceId in setOf("worklane", "tuios") && case.surface == Surface.HEADLESS &&
            case.variant == CaseVariant.NATIVE && case.journey == "workflow" && phase == ExecutionPhase.RESTORE

    fun savedManagedRestore(case: FunctionalCase, phase: ExecutionPhase) =
        managedSourceLaneRequired(case, phase) && case.runner == "scripts/qualified-runner.py" &&
            case.adapter == "runners/${case.serviceId}-native.py"

    /** The current executor binds the entire phase to one generation. A second
     * context or an auxiliary live-Pi lane is not a separately admitted RESTORE. */
    fun requireManagedRestoreAdmission(cases: List<FunctionalCase>, phase: ExecutionPhase) {
        require(cases.none { savedManagedRestore(it, phase) && phase in it.implementedPhases }) {
            "Saved Worklane/TUIOS RESTORE requires a separately admitted Pi RESTORE target; single-generation execution refused"
        }
    }

    private val publicNative = setOf("mastodon", "sogo", "seafile", "homeassistant", "jellyfin",
        "qbittorrent", "searxng", "grafana", "prometheus", "alertmanager")
    private val denialNative = setOf("alloy", "loki")
    private val known = CompletionRequirements.current().targets
    /** One typed edge drives ordering and protected source projection. RESTORE always
     * completes its current predecessor; only explicitly listed fields come from INSTALL. */
    internal data class Predecessor(val service: String, val surface: Surface, val variant: CaseVariant,
        val installFields: Set<String> = emptySet(), val restoreOriginalFields: Set<String> = emptySet())
    private val nativeFiles = setOf("sourceNativeOracleFile", "sourceNativeOracleSha256",
        "sourceNativeObservationFile", "sourceNativeObservationSha256")
    private val browserFiles = setOf("browserSourceOracleFile", "browserSourceOracleSha256",
        "browserSourceObservationFile", "browserSourceObservationSha256")
    private val hubBrowserFiles = setOf("hubBrowserSourceOracleFile", "hubBrowserSourceOracleSha256",
        "hubBrowserSourceObservationFile", "hubBrowserSourceObservationSha256")
    internal fun predecessor(case: FunctionalCase): Predecessor? = when {
        case.serviceId == "loki" && case.surface == Surface.HEADLESS ->
            Predecessor("alloy", Surface.HEADLESS, CaseVariant.NATIVE, setOf(
                "alloySourceOracleFile", "alloySourceOracleSha256", "alloySourceObservationFile", "alloySourceObservationSha256"))
        case.serviceId in setOf("alertmanager", "prometheus", "qbittorrent") &&
            case.surface == Surface.WEB && case.variant == CaseVariant.BROWSER ->
            Predecessor(case.serviceId,Surface.HEADLESS,CaseVariant.NATIVE,nativeFiles,nativeFiles)
        case.serviceId in setOf("grafana", "firefly-iii") && case.surface == Surface.WEB ->
            Predecessor(case.serviceId, Surface.HEADLESS, CaseVariant.NATIVE,
                if (case.serviceId == "grafana") nativeFiles else setOf("sourceNativeOracleFile"))
        case.serviceId in setOf("seafile", "homeassistant", "jellyfin", "mastodon") &&
            case.surface in setOf(Surface.WEB, Surface.ANDROID) ->
            Predecessor(case.serviceId, Surface.HEADLESS, CaseVariant.NATIVE,
                nativeFiles + (if (case.serviceId == "mastodon") setOf("originalSocialOracleFile") else emptySet()),
                if (case.serviceId in setOf("homeassistant", "jellyfin")) nativeFiles else
                    if (case.serviceId == "mastodon") setOf("originalSocialOracleFile") else emptySet())
        case.serviceId in setOf("element", "synapse", "matrix-authentication-service", "livekit") &&
            case.surface == Surface.ANDROID ->
            Predecessor("element", Surface.HEADLESS, CaseVariant.NATIVE, nativeFiles, nativeFiles)
        case.serviceId == "onlyoffice" && (case.surface == Surface.HEADLESS || case.surface == Surface.ANDROID) ->
            Predecessor("onlyoffice", Surface.WEB, CaseVariant.BROWSER, browserFiles)
        case.serviceId == "huly" && case.surface == Surface.HEADLESS ->
            Predecessor("huly", Surface.WEB, CaseVariant.BROWSER, setOf("hulyBrowserSourceOracleFile"))
        case.serviceId in setOf("jupyterhub", "jupyter-notebook") &&
            (case.surface == Surface.HEADLESS || case.serviceId == "jupyter-notebook" &&
                case.surface == Surface.WEB) ->
            Predecessor("jupyterhub", Surface.WEB, CaseVariant.BROWSER,hubBrowserFiles,hubBrowserFiles)
        case.serviceId == "identity-onboarding" && case.surface == Surface.WEB ->
            Predecessor("keycloak", Surface.WEB, CaseVariant.BROWSER, browserFiles, browserFiles)
        case.serviceId == "ntfy" && case.surface == Surface.WEB ->
            // Keycloak WEB completes original owner password/TOTP first. The ntfy
            // GROUP cookie is issued in ntfy's own browser case, not this edge.
            Predecessor("keycloak", Surface.WEB, CaseVariant.BROWSER)
        case.serviceId in setOf("keycloak", "identity-onboarding") && case.surface == Surface.HEADLESS ->
            Predecessor(case.serviceId, Surface.WEB, CaseVariant.BROWSER, browserFiles, browserFiles)
        case.serviceId == "human-agent-authorization" && case.surface == Surface.HEADLESS ->
            Predecessor("identity-onboarding", Surface.HEADLESS, CaseVariant.NATIVE)
        case.serviceId in setOf("worklane", "tuios") && case.surface == Surface.HEADLESS &&
            case.variant == CaseVariant.NATIVE ->
            // Both phase orders require the completed Pi case. On RESTORE C1 reopens
            // Pi's original managed receipt; INSTALL has no projected Pi bytes.
            Predecessor("pi", Surface.HEADLESS, CaseVariant.NATIVE)
        else -> null
    }
    fun mode(case: FunctionalCase): QualificationMode {
        require(case.surface == Surface.HEADLESS && case.variant == CaseVariant.NATIVE) { "Only native cases remain" }
        return recordedMode(case)
    }

    /** Decode an original receipt, including retired client modes, without authorizing execution. */
    fun recordedMode(case: FunctionalCase): QualificationMode {
        require(case.runner == "scripts/qualified-runner.py" && case.adapter != null && case.serviceId in known &&
            case.journeyKey() in CompletionRequirements.current().journeys.map { it.key }.toSet()) {
            "Unknown qualified service or journey"
        }
        return when (case.surface to case.variant) {
            Surface.WEB to CaseVariant.BROWSER, Surface.ANDROID to CaseVariant.API34,
            Surface.ANDROID to CaseVariant.API36 -> QualificationMode.QCLIENT_RUNNER
            Surface.HEADLESS to CaseVariant.NATIVE -> when (case.serviceId) {
                in publicNative -> QualificationMode.QCLIENT_RUNNER
                in denialNative -> QualificationMode.HOST_NATIVE_WITH_DENIAL_PROBE
                else -> QualificationMode.HOST_NATIVE
            }
            else -> throw IllegalArgumentException("Unknown qualified execution mode")
        }
    }

    /** Refuse absent nodes and cycles before any claim, instead of relying on alphabetical order. */
    fun order(cases: List<FunctionalCase>): List<FunctionalCase> {
        val keyed = cases.associateBy { it.evidenceKey() }
        require(keyed.size == cases.size)
        cases.forEach(::mode)
        val selectors = cases.map { Triple(it.serviceId, it.surface, it.variant) }
        require(selectors.size == selectors.toSet().size) { "Ambiguous service/surface/variant predecessor" }
        val native = cases.associateBy { Triple(it.serviceId, it.surface, it.variant) }
        val predecessor = cases.associateWith { case ->
            val keys = mutableSetOf<FunctionalCase>()
            fun from(service: String, surface: Surface, variant: CaseVariant, required: Boolean = true) {
                val source = native[Triple(service, surface, variant)]
                if (required) requireNotNull(source) { "Required original predecessor absent" }
                if (source != null) keys += source
            }
            predecessor(case)?.let { from(it.service, it.surface, it.variant) }
            if (case.serviceId == "identity-onboarding" && case.surface == Surface.HEADLESS &&
                case.variant == CaseVariant.NATIVE)
                from("keycloak", Surface.HEADLESS, CaseVariant.NATIVE)
            keys
        }
        val visiting = mutableSetOf<FunctionalCase>()
        val visited = mutableSetOf<FunctionalCase>()
        val sorted = mutableListOf<FunctionalCase>()
        val lexical = compareBy(FunctionalCase::serviceId, { it.surface.name }, { it.journey }, { it.variant?.name })
        fun visit(case: FunctionalCase) {
            require(case !in visiting) { "Qualification predecessor cycle" }
            if (case in visited) return
            visiting += case
            predecessor.getValue(case).sortedWith(lexical).forEach(::visit)
            visiting -= case
            visited += case
            sorted += case
        }
        cases.sortedWith(lexical).forEach(::visit)
        return sorted
    }
}
