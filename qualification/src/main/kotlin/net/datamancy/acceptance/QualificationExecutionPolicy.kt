package net.datamancy.acceptance

internal enum class QualificationMode { HOST_NATIVE, HOST_NATIVE_WITH_DENIAL_PROBE, QCLIENT_RUNNER }

internal object QualificationExecutionPolicy {
    fun managedSourceLaneRequired(case: FunctionalCase, phase: ExecutionPhase) =
        case.serviceId in setOf("worklane", "tuios") && case.surface == Surface.HEADLESS &&
            case.variant == CaseVariant.NATIVE && case.journey == "workflow" && phase == ExecutionPhase.RESTORE

    fun savedManagedRestore(case: FunctionalCase, phase: ExecutionPhase) =
        managedSourceLaneRequired(case, phase) && case.runner == "scripts/qualified-runner.py" &&
            case.adapter == "runners/${case.serviceId}-native.py"

    fun requireManagedRestoreAdmission(cases: List<FunctionalCase>, phase: ExecutionPhase) {
        require(cases.none { savedManagedRestore(it, phase) && phase in it.implementedPhases }) {
            "Saved Worklane/TUIOS RESTORE requires a separately admitted Pi RESTORE target; single-generation execution refused"
        }
    }

    private val publicNative = setOf("mastodon", "sogo", "seafile", "homeassistant", "jellyfin",
        "qbittorrent", "searxng", "grafana", "prometheus", "alertmanager")
    private val denialNative = setOf("alloy", "loki")
    private val known = CompletionRequirements.current().journeys.map { it.key }.toSet()
    // No independent native source of the required evidence exists for these consumers.
    private val unavailable = setOf("keykeeper", "human-agent-authorization", "huly", "jupyterhub", "jupyter-notebook", "keycloak", "identity-onboarding", "onlyoffice")
    internal data class Predecessor(val service: String, val surface: Surface, val variant: CaseVariant,
        val installFields: Set<String> = emptySet(), val restoreOriginalFields: Set<String> = emptySet())

    internal fun predecessor(case: FunctionalCase): Predecessor? {
        require(case.surface == Surface.HEADLESS && case.variant == CaseVariant.NATIVE)
        return when (case.serviceId) {
            "loki" -> Predecessor("alloy", Surface.HEADLESS, CaseVariant.NATIVE, setOf(
                "alloySourceOracleFile", "alloySourceOracleSha256", "alloySourceObservationFile", "alloySourceObservationSha256"))
            "human-agent-authorization" -> Predecessor("identity-onboarding", Surface.HEADLESS, CaseVariant.NATIVE)
            "worklane", "tuios" -> Predecessor("pi", Surface.HEADLESS, CaseVariant.NATIVE)
            else -> null
        }
    }
    fun mode(case: FunctionalCase): QualificationMode {
        require(case.serviceId !in unavailable) { "Required native evidence unavailable: ${case.serviceId}" }
        return recordedMode(case)
    }
    fun recordedMode(case: FunctionalCase): QualificationMode {
        require(case.runner == "scripts/qualified-runner.py" && case.adapter != null && case.journeyKey() in known) {
            "Unknown native service or journey"
        }
        return when (case.serviceId) {
            in publicNative -> QualificationMode.QCLIENT_RUNNER
            in denialNative -> QualificationMode.HOST_NATIVE_WITH_DENIAL_PROBE
            else -> QualificationMode.HOST_NATIVE
        }
    }

    fun order(cases: List<FunctionalCase>): List<FunctionalCase> {
        cases.forEach(::mode)
        val native = cases.associateBy { Triple(it.serviceId, it.surface, it.variant) }
        require(native.size == cases.size) { "Ambiguous native case" }
        val visiting = mutableSetOf<FunctionalCase>()
        val visited = mutableSetOf<FunctionalCase>()
        val sorted = mutableListOf<FunctionalCase>()
        fun visit(case: FunctionalCase) {
            require(case !in visiting) { "Qualification predecessor cycle" }
            if (!visited.add(case)) return
            visiting += case
            predecessor(case)?.let { edge -> visit(requireNotNull(native[Triple(edge.service, edge.surface, edge.variant)]) {
                "Required original predecessor absent"
            }) }
            visiting -= case
            sorted += case
        }
        cases.sortedBy { it.serviceId }.forEach(::visit)
        return sorted
    }
}
