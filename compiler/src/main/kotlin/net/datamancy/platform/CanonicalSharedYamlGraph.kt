package net.datamancy.platform

import kotlinx.serialization.Serializable

@Serializable internal data class CanonicalSharedFragmentRef(val id: String, val revision: Int)
@Serializable internal data class CanonicalSharedManifest(val schemaVersion: Int, val id: String, val revision: Int,
    val fragments: List<CanonicalSharedFragmentRef>, val scope: String = "development-core",
    val integratedReference: IntegratedOldReference? = null,
    val extraBindings: List<IntegratedExtraBinding> = emptyList())
/** Pinned OLD descriptors remain auditable even when an agreed v3 release
 * deliberately folds or EXCLUDES them. Excluded references contribute zero
 * processes, native controls, credentials, routes and capacity.
 */
@Serializable internal enum class HistoricalSupportDisposition {
    EXECUTABLE_SUPPORT, ROOTLESS_CI_CONTROL, FOLDED_POSTGRES, FOLDED_FOUNDATION,
    FOLDED_IDENTITY, MANAGED_TEST_RUNTIME, EXCLUDED_REFERENCE
}
@Serializable internal data class IntegratedExtraBinding(val id: String, val nativeDaemons: List<String> = emptyList(),
    val nativeControl: String? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val historicalDisposition: HistoricalSupportDisposition? = null)

/** Public, pinned OLD integrated architecture in the SAME packaged manifest as executable fragments.
 * These reference IDs never authorize running legacy images, scripts, routes or credentials.
 */
@Serializable internal data class IntegratedOldReference(val repository: String, val commit: String,
    val generatorRepository: String, val generatorCommit: String, val generatorSha256: String,
    val routeSourceSha256: String, val modules: List<IntegratedOldModule>,
    val routes: List<IntegratedOldRoute>, val deviations: List<IntegratedDeviation>,
    val wiring: List<IntegratedWiring>) {
    fun validate(selected: Set<String>) {
        val sha = Regex("[a-f0-9]{64}")
        require(repository == "geraldsummers/p0-modules" &&
            commit == "36b6b74211036df8d425f8c6d6bec276c5f50aae" &&
            generatorRepository == "geraldsummers/sso-stack-generator" &&
            generatorCommit == "42bd13939bc95439b3237cd3f53b06d03f6b85d4" &&
            generatorSha256 == "92aaf2c9bbeea10c6cbe1b91bbc3950dda6548431ffd80fadf35629ee1deb1e6" &&
            routeSourceSha256 == "cd5297dd239b573ea677539a61415a21cd0ed9d32917b064120ea640862775e6" &&
            modules.size == 47 &&
            modules.map { it.id }.distinct().size == modules.size &&
            modules.filter { it.role == "selected" }.map { it.id }.toSet() == selected &&
            modules.filter { it.role == "historical-support" }.map { it.id }.toSet() ==
                setOf("forgejo-runner", "keycloak-auth-gateway", "legal-research-mcp", "onboarding", "portal",
                    "postgres-ssd", "stack-foundation", "test-runners"))
        val mapped = modules.flatMap { it.nativeDaemons }
        require(mapped.distinct().size == mapped.size && modules.all {
            (it.nativeDaemons.isEmpty() || it.role == "selected") &&
                (it.nativeControl == null || (it.role == "selected" && it.nativeDaemons.isEmpty() &&
                    it.nativeControl.matches(Regex("[a-z][a-z-]{1,63}"))))
        } && mapped.isNotEmpty()) {
            "Native processes must have unique selected reference owners"
        }
        val services = modules.flatMap { it.services }
        val ids = services.map { it.id }.toSet()
        require(services.isNotEmpty() && ids.size == services.size &&
            modules.all { it.descriptorSha256.matches(sha) && it.runtimeSha256.matches(sha) &&
                it.services.isNotEmpty() } &&
            services.all { service -> service.lifecycle in setOf("daemon", "oneshot", "on-demand") &&
                service.dependsOn.distinct().size == service.dependsOn.size &&
                service.dependsOn.all { it in ids && it != service.id } &&
                service.networks.distinct().size == service.networks.size &&
                service.state.distinct().size == service.state.size } &&
            routes.isNotEmpty() && routes.map { it.label }.distinct().size == routes.size &&
            routes.all { it.label.matches(Regex("[a-z][a-z0-9-]*(?:\\.[a-z][a-z0-9-]*)?")) &&
                it.upstreams.isNotEmpty() && it.upstreams.all(ids::contains) } &&
            deviations.map { it.id }.toSet() == setOf("vault", "postgres", "forgejo-ci", "managed-lanes",
                "backup", "identity", "routes", "lifecycle", "search", "resource") &&
            deviations.size == 10 && deviations.all { it.source.isNotBlank() &&
                it.destination.isNotBlank() && it.contract.isNotBlank() } &&
            wiring.size in 120..512 && wiring.distinct().size == wiring.size &&
            wiring.all { edge -> edge.source != edge.target &&
                edge.source in selected + setOf("keykeeper", "openbao", "worklane", "tuios", "pi") &&
                edge.target in selected + setOf("keykeeper", "openbao", "worklane", "tuios", "pi") &&
                edge.kind in setOf("startup", "provider", "route", "state-backup", "identity", "config",
                    "telemetry", "deviation", "managed-lane") && edge.requirement.isNotBlank() } &&
            selected.all { product -> wiring.any { it.source == product || it.target == product } } &&
            modules.filter { module -> module.id in selected && module.services.any { it.state.isNotEmpty() } &&
                module.id != "kopia" }.all { module ->
                    wiring.any { it.source == module.id && it.target == "kopia" && it.kind == "state-backup" } } &&
            setOf("keycloak" to "matrix-authentication-service", "matrix-authentication-service" to "synapse",
                "seafile" to "onlyoffice", "mailserver" to "sogo", "keykeeper" to "openbao").all { (a, b) ->
                wiring.any { it.source == a && it.target == b && it.kind in setOf("identity", "config") } }) {
            "Incomplete or disconnected pinned integrated reference topology"
        }
        val endpoints = selected + setOf("keykeeper", "openbao", "worklane", "tuios", "pi")
        val connected = mutableSetOf("postgres")
        do {
            val before = connected.size
            wiring.forEach { edge ->
                if (edge.source in connected) connected.add(edge.target)
                if (edge.target in connected) connected.add(edge.source)
            }
        } while (connected.size != before)
        require(connected == endpoints) { "The selected integrated private topology is disconnected" }
        // Old startup cycles are not transferable as initialization ordering.
        // Every future runnable fragment must independently declare its ordered dependencies.
    }
}
@Serializable internal data class IntegratedOldModule(val id: String, val role: String,
    val descriptorSha256: String, val runtimeSha256: String, val services: List<IntegratedOldService>,
    val nativeDaemons: List<String> = emptyList(), val nativeControl: String? = null,
    /** Fresh-only ingress owned by this selected module; never OLD's untrusted listener state. */
    val privateRoutes: List<CanonicalIngressRoute> = emptyList())
@Serializable internal data class CanonicalIngressRoute(val label: String, val host: String,
    val process: String? = null, val network: String? = null, val port: Int? = null,
    val policy: String, val special: String = "", val tlsName: String? = null,
    val caInput: String? = null, val aliasOf: String? = null, val groups: String? = null)

@Serializable internal data class IntegratedOldService(val id: String, val lifecycle: String,
    val dependsOn: List<String>, val networks: List<String>, val state: List<String>)
@Serializable internal data class IntegratedOldRoute(val label: String, val upstreams: List<String>)
@Serializable internal data class IntegratedWiring(val source: String, val target: String,
    val kind: String, val requirement: String)
@Serializable internal data class IntegratedDeviation(val id: String, val source: String,
    val destination: String, val contract: String)

/** First actual V3 shared-provider Quadlet composition, NOT the full release recipe.
 * The sealed YAML manifest alone selects components. Historical V2 index/recipes are
 * byte-for-byte unchanged. Later components must join this same provider namespace,
 * never add a second database or another private standalone member.
 */
internal object CanonicalSharedYamlGraph {
    const val RECIPE = "canonical-shared-core-v3"
    const val R9_ASSEMBLY_RECIPE = "full-private-r9"
    const val R10_ASSEMBLY_RECIPE = "full-private-r10"
    const val PRINCIPAL_BAO_ASSEMBLY_RECIPE = "native-bao-principals-v2"
    const val PRINCIPAL_INSTALL_PROCESSES = 132
    const val PRINCIPAL_INSTALL_DAEMONS = 78

    /** Guest ingress uses the pinned route declarations, never the adapted historical fixture. */
    internal fun guestIngressSource(): CanonicalSharedManifest {
        val (manifest, pins) = PackagedGraphFragment.pendingV3R10()
        require(pins.getValue("canonical/r10/index.yaml") ==
            "219b83a99f5c9c0da853c17f5b6f7559772efd19f9822db3a264dc60ca1d192f") {
            "Guest ingress requires the reviewed r10 route index"
        }
        return NativeBaoCandidate.manifest(validateManifest(manifest))
    }

    /** Source input to the exact secret basename used by the shared ingress renderer. */
    private val approvedFrontCa = mapOf("jupyterhub" to ("jupyterhub-ca.pem" to "hub-ca.pem"),
        "huly" to ("huly-ca.pem" to "huly-ca.pem"),
        "mastodon" to ("mastodon-ca.pem" to "mastodon-ca.pem"),
        "erpnext" to ("erp-ca.pem" to "erp-ca.pem"),
        "sogo" to ("sogo-ca.pem" to "sogo-ca.pem"),
        "seafile" to ("seafile-ca.pem" to "seafile-ca.pem"),
        "onlyoffice" to ("onlyoffice-office-ca.pem" to "onlyoffice-ca.pem"),
        "opensearch" to ("opensearch-ca.pem" to "opensearch-ca.pem"),
        "keykeeper" to ("keeper-ca.pem" to "keeper-ca.pem"))
    internal val identityIngressCa = RuntimeFile("identity-ca.pem", "/run/secrets/identity-ca.pem")

    internal fun caddyWebNetwork(network: String) = network.endsWith("-web")

    internal fun caddyUpstreamCa(owner: GraphFragment, endpoint: FragmentProcess, target: String): RuntimeFile {
        val mount = if (owner.product == "keycloak") identityIngressCa else {
            // Guest-only serving listener; do not alter the archived generation trust inventory.
            val (file, basename) = if (owner.product == "searxng") "searxng-ca.pem" to "searxng-ca.pem"
                else approvedFrontCa.getValue(owner.product)
            RuntimeFile(file, "/run/secrets/$basename")
        }
        require(mount.target == "/run/secrets/$target" && !endpoint.oneShot && endpoint in owner.processes &&
            endpoint.files.any { it.file == mount.file } &&
            owner.inputs.any { it.name == mount.file && it.owner == owner.product &&
                it.purpose == FragmentInputPurpose.RUNTIME && endpoint.id in it.consumers } &&
            mount.file in owner.exportedInputs) {
            "Ingress upstream trust must be the selected endpoint's approved CA at /run/secrets/$target"
        }
        return mount
    }

    /** Known container-to-front calls, not wildcard DNS on each application network. */
    internal val privateIngressCallerAliases = listOf(
        RuntimeNetworkAlias("seafile-web", "office.datamancy.net"),
        RuntimeNetworkAlias("onlyoffice-web", "files.datamancy.net"),
        RuntimeNetworkAlias("firefly-importer-web", "firefly.datamancy.net"),
        RuntimeNetworkAlias("bookstack-web", "bookstack.datamancy.net")
    )

    private fun validateManifest(parsed: CanonicalSharedManifest): CanonicalSharedManifest {
        require(parsed.schemaVersion == 2 && parsed.id == RECIPE && parsed.revision in 1..128 &&
            parsed.scope in setOf("development-core", "full-private") &&
            parsed.fragments.size in 3..64 &&
            parsed.fragments.map { it.id to it.revision }.distinct().size == parsed.fragments.size &&
            parsed.fragments.take(2) == listOf(CanonicalSharedFragmentRef("postgres-timescale", 1),
                CanonicalSharedFragmentRef("forgejo-postgres", if (parsed.scope == "full-private") 5 else 4)) &&
            parsed.fragments.drop(2).all { it.id.matches(Regex("[a-z][a-z0-9-]{0,39}")) && it.revision in 1..128 }) {
            "V3 manifest must select the reviewed shared provider topology"
        }
        if (parsed.revision >= 7) {
            val baseline = requireNotNull(parsed.integratedReference) {
                "Integrated old reference must be bound into current packaged graph"
            }
            baseline.validate(ProductSelection.bundled().products.toSet())
            val mapped = baseline.modules.filter { it.nativeDaemons.isNotEmpty() }.map { it.id }.toSet()
            val controlled = baseline.modules.filter { it.nativeControl != null }.map { it.id }.toSet()
            val extraDaemons = parsed.extraBindings.flatMap { it.nativeDaemons }
            // OLD stays traceable; only approved executable/CI support owners
            // are release bindings. Folded, managed and excluded descriptors
            // do not add products, daemon slots or admission prerequisites.
            val requiredSupport = mapOf(
                "forgejo-runner" to HistoricalSupportDisposition.ROOTLESS_CI_CONTROL,
                "keycloak-auth-gateway" to HistoricalSupportDisposition.EXECUTABLE_SUPPORT,
                "portal" to HistoricalSupportDisposition.EXECUTABLE_SUPPORT)
            val foldedReferences = mapOf(
                "onboarding" to HistoricalSupportDisposition.FOLDED_IDENTITY,
                "postgres-ssd" to HistoricalSupportDisposition.FOLDED_POSTGRES,
                "stack-foundation" to HistoricalSupportDisposition.FOLDED_FOUNDATION,
                "test-runners" to HistoricalSupportDisposition.MANAGED_TEST_RUNTIME,
                "legal-research-mcp" to HistoricalSupportDisposition.EXCLUDED_REFERENCE)
            require(requiredSupport.keys + foldedReferences.keys == baseline.modules
                .filter { it.role == "historical-support" }.map { it.id }.toSet())
            require(parsed.extraBindings.map { it.id }.distinct().size == parsed.extraBindings.size &&
                (mapped.isNotEmpty() && mapped.intersect(parsed.extraBindings.map { it.id }.toSet()).isEmpty()) &&
                extraDaemons.distinct().size == extraDaemons.size &&
                (parsed.scope == "development-core" && mapped.size < 39 && parsed.extraBindings.isEmpty() ||
                    parsed.scope == "full-private" && mapped + controlled == ProductSelection.bundled().products.toSet() &&
                        controlled == setOf("kopia", "mastodon-rss-publisher") &&
                        baseline.modules.single { it.id == "kopia" }.nativeControl == "kopia-generation-store" &&
                        baseline.modules.single { it.id == "mastodon-rss-publisher" }.nativeControl == "rss-scheduled-controller" &&
                        parsed.extraBindings.map { it.id }.toSet() ==
                            setOf("keykeeper", "openbao", "worklane", "tuios", "pi") +
                            requiredSupport.keys &&
                        parsed.extraBindings.filter { it.id in setOf("keykeeper", "openbao") }.all {
                            it.nativeDaemons.isNotEmpty() && it.nativeControl == null &&
                                it.historicalDisposition == null
                        } &&
                        parsed.extraBindings.filter { it.id in setOf("worklane", "tuios", "pi") }.all {
                            it.nativeDaemons.isEmpty() && !it.nativeControl.isNullOrBlank() &&
                                it.historicalDisposition == null
                        } && parsed.extraBindings.filter { it.id in requiredSupport }.all { support ->
                            support.historicalDisposition == requiredSupport.getValue(support.id) &&
                                when (support.historicalDisposition) {
                                    HistoricalSupportDisposition.EXECUTABLE_SUPPORT ->
                                        support.nativeDaemons == listOf(if (support.id == "keycloak-auth-gateway")
                                            "auth-gateway" else support.id) && support.nativeControl == null &&
                                            parsed.fragments.drop(2).any { it.id == "private-${support.id}" }
                                    HistoricalSupportDisposition.ROOTLESS_CI_CONTROL ->
                                        support.nativeDaemons.isEmpty() &&
                                            support.nativeControl == "forgejo-ephemeral-rootless-runner"
                                    else -> false
                                }
                        } && parsed.fragments.drop(2).none { it.id in foldedReferences })) {
                "Unbound families cannot be released as an integrated full stack"
            }
        }
        return parsed
    }

    /** Source-only full-r9 projection; never selected by the active release or
     * permitted to replace a sealed historical member. No native actuator. */

    /** Private development producer for the added Valkey principal. Original Forgejo/PG
     * credentials remain in their established six-secret producer; never infer them from
     * a source marker or recreate them on cold restore.
     */

}
