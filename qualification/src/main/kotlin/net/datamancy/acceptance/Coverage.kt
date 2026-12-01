package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.*

@Serializable
data class Inventory(val schemaVersion: Int, val status: String, val products: List<String>) {
    val ids: Set<String> get() = products.toSet()
}

enum class Surface { WEB, ANDROID, HEADLESS }
@Serializable
data class Target(val serviceId: String, val surfaces: Set<Surface>)
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class FunctionalCase(
    val serviceId: String,
    val surface: Surface,
    val action: String,
    val runner: String,
    val url: String? = null,
    val assertions: Set<String> = emptySet(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val journey: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val variant: CaseVariant? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val restoreAssertions: Set<String> = emptySet(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val adapter: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val runnerFiles: Set<String> = emptySet(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val implementedPhases: Set<ExecutionPhase> = emptySet(),
) {
    fun executableFiles(): Set<String> = setOf(runner) + listOfNotNull(adapter) + runnerFiles
    fun journeyKey(): JourneyKey? = if (journey != null && variant != null) JourneyKey(serviceId, journey, surface, variant) else null
    fun evidenceKey(): String = journeyKey()?.id ?: "$serviceId-${surface.name.lowercase()}"
    fun requiredAssertions(phase: ExecutionPhase): Set<String> =
        if (journeyKey() != null && phase == ExecutionPhase.RESTORE) restoreAssertions else assertions
}
@Serializable
data class CoverageManifest(
    val schemaVersion: Int,
    val targets: List<Target>,
    val cases: List<FunctionalCase>,
    // Same v2 definition/closure; appliance-only cases never enter historical activation trials.
    val applianceCases: List<FunctionalCase> = emptyList(),
)

object Coverage {
    private val json = Json { ignoreUnknownKeys = false }
    // Classification is separate from artifact availability; missing APK pins remain runner admission failures.
    private val knownAndroidIds get() = CompletionRequirements.androidTargets
    private val requiredExtras = ReleaseGate.requiredInfrastructure
    private val localImport = Regex("(?m)^\\s*(?:from|import)\\s+([a-zA-Z_][a-zA-Z0-9_]*)\\b")
    private val relativeFile = Regex("\\b(?:with_name|sibling)\\(\\s*['\"]([a-zA-Z0-9_-]+\\.(?:py|java|sh|cjs|mjs|json))['\"]\\s*(?:,\\s*['\"][a-zA-Z0-9_-]+['\"]\\s*)?\\)")
    private val suiteLiteral = Regex("\\b((?:runners|scripts)/[a-zA-Z0-9_-]+\\.(?:py|java|sh|cjs|mjs|json))\\b")

    /** Detect local source-level imports and literal helper paths; unlisted dependencies cannot silently change. */
    internal fun helperGaps(case: FunctionalCase, root: Path): List<String> {
        if (case.runner != "scripts/qualified-runner.py" || case.adapter == null) return emptyList()
        val pinned = case.executableFiles()
        val errors = mutableListOf<String>()
        val pending = ArrayDeque<String>().apply { add(case.runner); add(case.adapter) }
        val visited = mutableSetOf<String>()
        while (pending.isNotEmpty()) {
            val file = pending.removeFirst()
            if (!visited.add(file)) continue
            if (visited.size > 512) { errors += "runner dependency graph exceeds bound: ${case.evidenceKey()}"; break }
            val path = root.resolve(file).normalize()
            if (!path.startsWith(root) || !Files.isRegularFile(path) || !file.endsWith(".py") || Files.size(path) > 16L * 1024 * 1024) continue
            if (!runCatching { path.toRealPath().startsWith(root.toRealPath()) }.getOrDefault(false)) {
                errors += "unsafe local helper: ${case.evidenceKey()} $file"
                continue
            }
            val source = runCatching { Files.readString(path) }.getOrNull()
            if (source == null) { errors += "unreadable local helper: ${case.evidenceKey()} $file"; continue }
            val dependencies = mutableSetOf<String>()
            for (match in localImport.findAll(source)) {
                val name = match.groupValues[1]
                val candidate = path.parent.resolve("$name.py")
                val relative = root.relativize(candidate).toString()
                if (Files.isRegularFile(candidate) || relative in pinned) dependencies += relative
            }
            for (match in relativeFile.findAll(source)) dependencies += root.relativize(path.parent.resolve(match.groupValues[1]).normalize()).toString()
            for (match in suiteLiteral.findAll(source)) dependencies += match.groupValues[1]
            for (dependency in dependencies) {
                if (dependency !in pinned) errors += "unpinned local helper: ${case.evidenceKey()} $dependency"
                else if (!Files.isRegularFile(root.resolve(dependency))) errors += "missing local helper: ${case.evidenceKey()} $dependency"
                else pending.add(dependency)
            }
        }
        return errors
    }

    /** Explicit appliance adapters; a historical manifest URL is a selector, never the destination. */
    internal fun applianceBrowser(manifest: CoverageManifest, key: String): FunctionalCase {
        require(manifest.schemaVersion == 2)
        if (key in setOf("prometheus--workflow--web--browser", "grafana--workflow--web--browser")) {
            val prometheus = key.startsWith("prometheus--")
            val service = if (prometheus) "prometheus" else "grafana"
            val adapter = "guest_${service}_case.py"
            val helpers = setOf("appliance_keycloak_case.py", "guest_keycloak_browser.py", "keykeeper-browser.py",
                "guest_owner_mail.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_searxng.cjs") +
                listOf("ui", "contract", "identity", "phase").map { "guest_seafile_$it.cjs" } +
                (if (prometheus) setOf("guest_searxng.py", "guest_prometheus_broker.py", "guest_prometheus_transport.py")
                 else setOf("guest_grafana_supervisor.py", "guest_grafana_policy.py", "guest_grafana_host.py")) +
                listOf("driver", "contract", "phase", if (prometheus) "history" else "gate").map { "guest_${service}_$it.cjs" }
            val required = CompletionRequirements.current().journeys.single { it.key.id == key }
            return manifest.applianceCases.single { it.evidenceKey() == key }.also {
                require(it.journeyKey() == required.key && it.runner == "scripts/qualified-runner.py" &&
                    it.adapter == "runners/$adapter" && it.url == "https://$service.p0.home.arpa/" &&
                    it.implementedPhases == ExecutionPhase.entries.toSet() && it.assertions == required.installAssertions &&
                    it.restoreAssertions == required.restoreAssertions && it.runnerFiles.containsAll(helpers.map { name -> "runners/$name" }))
            }
        }
        if (key == "element--workflow--web--browser") {
            val helpers = setOf("appliance_keycloak_case.py", "guest_keycloak_browser.py", "keykeeper-browser.py",
                "guest_owner_mail.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_mas_fixture.py",
                "guest_mas_links.sh", "guest_mas_account.cjs", "guest_mas_enrollment.cjs", "guest_element_host.py") +
                listOf("driver", "login", "phase", "ui", "contract", "writes").map { "guest_element_$it.cjs" }
            val required = CompletionRequirements.current().journeys.single { it.key.id == key }
            return manifest.applianceCases.single { it.evidenceKey() == key }.also {
                require(it.journeyKey() == required.key && it.runner == "scripts/qualified-runner.py" &&
                    it.adapter == "runners/guest_element_case.py" && it.url == "https://chat.p0.home.arpa/" &&
                    it.implementedPhases == ExecutionPhase.entries.toSet() && it.assertions == required.installAssertions &&
                    it.restoreAssertions == required.restoreAssertions && it.runnerFiles.containsAll(helpers.map { name -> "runners/$name" }))
            }
        }
        if (key == "matrix-authentication-service--workflow--web--browser") {
            val helpers = setOf("appliance_keycloak_case.py", "guest_keycloak_browser.py", "keykeeper-browser.py",
                "guest_owner_mail.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_mas_host.py",
                "guest_mas_fixture.py", "guest_mas_links.sh") +
                listOf("driver", "phase", "account", "enrollment").map { "guest_mas_$it.cjs" }
            val required = CompletionRequirements.current().journeys.single { it.key.id == key }
            return manifest.applianceCases.single { it.evidenceKey() == key }.also {
                require(it.journeyKey() == required.key && it.runner == "scripts/qualified-runner.py" &&
                    it.adapter == "runners/guest_mas_case.py" && it.url == "https://matrix-auth.p0.home.arpa/" &&
                    it.implementedPhases == ExecutionPhase.entries.toSet() && it.assertions == required.installAssertions &&
                    it.restoreAssertions == required.restoreAssertions && it.runnerFiles.containsAll(helpers.map { name -> "runners/$name" }))
            }
        }
        if (key == "erpnext--workflow--web--browser") {
            val helpers = setOf("appliance_keycloak_case.py", "guest_keycloak_browser.py", "keykeeper-browser.py",
                "guest_owner_mail.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_searxng.cjs",
                "guest_erpnext_host.py", "guest_erpnext_worker.py") +
                listOf("driver", "phase", "contract", "signin").map { "guest_erpnext_$it.cjs" }
            val required = CompletionRequirements.current().journeys.single { it.key.id == key }
            return manifest.applianceCases.single { it.evidenceKey() == key }.also {
                require(it.journeyKey() == required.key && it.runner == "scripts/qualified-runner.py" &&
                    it.adapter == "runners/guest_erpnext_case.py" && it.url == "https://erp.p0.home.arpa/" &&
                    it.implementedPhases == ExecutionPhase.entries.toSet() && it.assertions == required.installAssertions &&
                    it.restoreAssertions == required.restoreAssertions && it.runnerFiles.containsAll(helpers.map { name -> "runners/$name" }))
            }
        }
        if (key == "qbittorrent--workflow--web--browser") {
            val helpers = setOf("appliance_keycloak_case.py", "guest_keycloak_browser.py", "keykeeper-browser.py",
                "qbittorrent_host.py", "qbittorrent_fixture.py", "qbittorrent-native.py", "a12_private.py",
                "qbittorrent_guest_ui.py", "qbittorrent_driver.cjs", "guest_qbittorrent.cjs", "guest_owner_mail.py",
                "guest_https_relay.py", "guest_multi_origin.cjs", "guest_searxng.py", "guest_searxng.cjs")
            val required = CompletionRequirements.current().journeys.single { it.key.id == key }
            return manifest.applianceCases.single { it.evidenceKey() == key }.also {
                require(it.journeyKey() == required.key && it.runner == "scripts/qualified-runner.py" &&
                    it.adapter == "runners/guest_qbittorrent_case.py" && it.url == "https://qbittorrent.p0.home.arpa/" &&
                    it.implementedPhases == ExecutionPhase.entries.toSet() && it.assertions == required.installAssertions &&
                    it.restoreAssertions == required.restoreAssertions && it.runnerFiles.containsAll(helpers.map { name -> "runners/$name" }))
            }
        }
        if (key == "wikijs--workflow--web--browser") {
            require(manifest.cases.none { it.evidenceKey() == key })
            return manifest.applianceCases.single { it.evidenceKey() == key }.also {
                val base = setOf("browser-workflow", "browser-authorization-denial")
                require(it.runner == "scripts/qualified-runner.py" && it.adapter == "runners/wikijs-browser.py" &&
                    it.url == "https://wiki.p0.home.arpa/" && it.implementedPhases == ExecutionPhase.entries.toSet() &&
                    it.assertions == base && it.restoreAssertions == base + setOf("source-oracle-readback", "restore-isolation", "bootstrap-not-replayed"))
            }
        }
        val (adapter, selector) = when (key) {
            "ntfy--workflow--web--browser" -> "ntfy-browser" to "ntfy"
            "keycloak--workflow--web--browser" -> "keycloak-browser" to "auth"
            "alertmanager--workflow--web--browser" -> "alertmanager-browser" to "alerts"
            "searxng--workflow--web--browser" -> "searxng-browser" to "search"
            "seafile--workflow--web--browser" -> "seafile-browser" to "files"
            "forgejo--workflow--web--browser" -> "forgejo-browser" to "forgejo"
            "sogo--workflow--web--browser" -> "sogo-browser" to "groupware"
            else -> error("Unsupported appliance browser definition")
        }
        val helpers = setOf("appliance_keycloak_case.py", "guest_keycloak_browser.py", "keykeeper-browser.py") +
            if (adapter == "alertmanager-browser") setOf("guest_alertmanager_native.sh", "guest_alertmanager_host.py", "guest_alertmanager_driver.cjs", "guest_alertmanager_phase.cjs", "guest_alertmanager_contract.cjs", "guest_multi_origin.cjs", "guest_searxng.cjs", "guest_owner_mail.py", "guest_https_relay.py")
            else if (adapter == "searxng-browser") setOf("guest_owner_mail.py", "guest_searxng.py", "guest_searxng.cjs", "guest_multi_origin.cjs", "guest_https_relay.py")
            else if (adapter == "seafile-browser") setOf("guest_seafile_host.py", "guest_seafile_identity.py", "guest_https_relay.py",
                "guest_multi_origin.cjs", "guest_owner_mail.py", "guest_searxng.cjs") +
                listOf("identity", "contract", "driver", "journal", "phase", "ui").map { "guest_seafile_$it.cjs" }
            else if (adapter == "sogo-browser") setOf("guest_owner_mail.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_sogo.py") +
                listOf("driver", "contract", "phase").map { "guest_sogo_$it.cjs" }
            else if (adapter == "forgejo-browser") setOf("guest_owner_mail.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_forgejo_worker.py") +
                listOf("driver", "contract", "phase", "ui").map { "guest_forgejo_$it.cjs" }
            else if (adapter == "ntfy-browser") setOf("guest_ntfy_host.py", "guest_https_relay.py", "guest_multi_origin.cjs", "guest_owner_mail.py", "guest_searxng.cjs") +
                listOf("context", "driver", "edge", "identity", "oracle", "phase", "publish", "records", "routes").map { "guest_ntfy_$it.cjs" }
            else emptySet()
        val required = CompletionRequirements.current().journeys.single { it.key.id == key }
        return manifest.cases.single { it.evidenceKey() == key }.also {
            require(it.journeyKey() == required.key && it.runner == "scripts/qualified-runner.py" &&
                it.adapter == "runners/$adapter.py" && it.url == "https://$selector.datamancy.net/" &&
                it.implementedPhases == ExecutionPhase.entries.toSet() && it.assertions == required.installAssertions &&
                it.restoreAssertions == required.restoreAssertions && it.runnerFiles.containsAll(helpers.map { name -> "runners/$name" })) {
                "Unsupported appliance browser definition"
            }
        }
    }

    private val portableBaoInstall = setOf("authorization-denial", "ordinary-boot-sealed", "recovery-unseal-binding",
        "root-retirement", "scoped-access", "threshold-unseal")
    private val portableBaoRestore = portableBaoInstall + setOf("source-oracle-readback", "restore-isolation", "bootstrap-not-replayed")

    /** Keep in lockstep with the Platform owner selector. No compatibility fallback for unknown adapters. */
    internal fun requirePortableExecution(cases: List<FunctionalCase>, phase: ExecutionPhase) {
        require(cases.size == 1) { "Portable suite contains unsupported adapters" }
        selectPortableCase(cases, phase, engineering = false)
    }

    /** Engineering dispatch exercises a real proof path without declaring suite coverage. */
    internal fun selectPortableCase(cases: List<FunctionalCase>, phase: ExecutionPhase,
        engineering: Boolean): FunctionalCase {
        val case = cases.single { it.serviceId == "openbao" && it.journey == "workflow" &&
            it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE }
        require(case.serviceId == "openbao" && case.journey == "workflow" && case.surface == Surface.HEADLESS &&
            case.variant == CaseVariant.NATIVE && case.runner == "scripts/qualified-runner.py" &&
            case.adapter == "runners/openbao-native.py" && (engineering || phase in case.implementedPhases) &&
            case.assertions == portableBaoInstall && case.restoreAssertions == portableBaoRestore &&
            case.runnerFiles.containsAll(setOf("runners/openbao_infra.py", "runners/portable_site.py")) &&
            (case.url == null || case.url == "https://bao:8200")) { "Unsupported portable adapter, phase or source closure" }
        return case
    }

    /** A definition URL is a logical selector, not a deployed site URL. Validate the
     * owner-selected projection against the exact graph role and unchanged path. */
    internal fun requirePortableCaseUrl(case: FunctionalCase, site: PortableAcceptanceSite, selected: String?): String? {
        val template = case.url ?: run {
            require(selected == null) { "Unexpected portable case route" }
            return null
        }
        val value = requireNotNull(selected) { "Owner did not select a portable case route" }
        if (template in setOf("https://bao:8200", "https://bao:8200/ui/")) {
            require(case.serviceId in setOf("openbao", "keykeeper", "human-agent-authorization") && value == template) {
                "Internal Bao endpoint cannot be changed by site selection"
            }
            return value
        }
        val original = java.net.URI(template)
        require(original.scheme == "https" && original.rawUserInfo == null && original.port == -1 &&
            original.rawQuery == null && original.rawFragment == null && original.rawAuthority == original.host)
        val role = requireNotNull(original.host).removeSuffix(".datamancy.net")
        require(original.host == "$role.datamancy.net" && role.matches(Regex("[a-z][a-z0-9-]{0,63}"))) {
            "Unsupported logical manifest route selector"
        }
        require(site.requireRoute(value, role).rawPath == original.rawPath) { "Portable case path differs from its definition" }
        return value
    }

    fun inventory(path: Path): Inventory = json.decodeFromString(Files.readString(path))
    fun manifest(path: Path): CoverageManifest = json.decodeFromString(Files.readString(path))

    private fun clientMetadataGaps(manifest: CoverageManifest, root: Path): List<String> = try {
        val review = json.parseToJsonElement(Files.readString(root.resolve("cases/official-clients.json"))).jsonObject
        val rows = review.getValue("targets").jsonArray.map { it.jsonObject }
        require(review.getValue("classificationComplete").jsonPrimitive.boolean &&
            rows.size == CompletionRequirements.current().targets.size &&
            rows.map { it.getValue("target").jsonPrimitive.content }.toSet() == CompletionRequirements.current().targets &&
            rows.filter { it.getValue("androidRequired").jsonPrimitive.boolean }
                .map { it.getValue("target").jsonPrimitive.content }.toSet() == CompletionRequirements.androidTargets)
        val apps = json.parseToJsonElement(Files.readString(root.resolve("cases/android-apps.json"))).jsonObject
            .getValue("apps").jsonArray.map { it.jsonObject }
        manifest.cases.filter { it.surface == Surface.ANDROID }.map { it.serviceId }.distinct().mapNotNull { target ->
            val matches = apps.filter { app -> app.getValue("serviceIds").jsonArray.any { it.jsonPrimitive.content == target } }
            val pinned = matches.singleOrNull()?.let { app ->
                listOf("sha256", "signerSha256").all { app.getValue(it).jsonPrimitive.content.matches(Regex("[a-f0-9]{64}")) } &&
                    app.getValue("packageName").jsonPrimitive.content.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+"))
            } == true
            if (pinned) null else "official Android APK pin missing or ambiguous: $target"
        }
    } catch (_: Exception) { listOf("official-client classification or APK metadata invalid") }

    /** This gate NEVER treats a proposed case as a passing functional test. */
    fun gaps(inventory: Inventory, manifest: CoverageManifest, suiteRoot: Path): List<String> =
        gaps(inventory, manifest, suiteRoot, checkPhaseDeclarations = true)

    /** The engineering operation still requires the complete installed suite and source closure. */
    internal fun installedSourceGaps(inventory: Inventory, manifest: CoverageManifest, suiteRoot: Path): List<String> =
        gaps(inventory, manifest, suiteRoot, checkPhaseDeclarations = false)

    private fun gaps(inventory: Inventory, manifest: CoverageManifest, suiteRoot: Path,
        checkPhaseDeclarations: Boolean): List<String> {
        val problems = mutableListOf<String>()
        if (inventory.schemaVersion != 1 || manifest.schemaVersion !in setOf(1, 2)) problems += "unsupported schema"
        if (manifest.schemaVersion == 2) problems += CompletionRequirements.gaps(inventory, manifest)
        else if (manifest.cases.any { it.journey != null || it.variant != null || it.restoreAssertions.isNotEmpty() ||
                it.adapter != null || it.runnerFiles.isNotEmpty() || it.implementedPhases.isNotEmpty() })
            problems += "v2 fields require schema version 2"
        val ids = inventory.products
        if (ids.size != 39 || ids.toSet().size != ids.size || "portal" in ids ||
            ids.any { !it.matches(Regex("[a-z][a-z0-9-]{0,63}")) }) problems += "catalog must have 39 unique logical products without portal"
        if (manifest.cases.any { it.runner == "scripts/qualified-runner.py" }) {
            problems += clientMetadataGaps(manifest, suiteRoot)
        }
        val declared = manifest.targets.map(Target::serviceId)
        if (declared.size != declared.toSet().size) problems += "duplicate target"
        problems += ((inventory.ids + requiredExtras) - declared.toSet()).sorted().map { "unclassified: $it" }
        problems += (declared.toSet() - (inventory.ids + requiredExtras)).sorted().map { "unknown target: $it" }
        for (id in (knownAndroidIds intersect inventory.ids).sorted()) {
            if (manifest.targets.singleOrNull { it.serviceId == id }?.surfaces?.contains(Surface.ANDROID) != true) {
                problems += "Android app journey required: $id"
            }
        }
        val expected = manifest.targets.flatMap { target ->
            if (target.surfaces.isEmpty()) problems += "no surfaces: ${target.serviceId}"
            target.surfaces.map { target.serviceId to it }
        }.toSet()
        val actual = manifest.cases.map { it.serviceId to it.surface }
        if (manifest.schemaVersion == 1 && actual.size != actual.toSet().size) problems += "duplicate case"
        problems += (expected - actual.toSet()).sortedWith(compareBy({ it.first }, { it.second.name }))
            .map { "missing real ${it.second} case: ${it.first}" }
        problems += (actual.toSet() - expected).map { "undeclared surface: ${it.first} ${it.second}" }
        for (case in manifest.cases) {
            if (case.action.isBlank()) problems += "empty action: ${case.serviceId}"
            for (file in case.executableFiles()) {
                val path = runCatching { Path.of(file) }.getOrNull()
                val root = suiteRoot.toAbsolutePath().normalize()
                val resolved = path?.let { root.resolve(it).normalize() }
                val safe = path != null && !path.isAbsolute && file.isNotBlank() &&
                    resolved != null && resolved.startsWith(root) && Files.isRegularFile(resolved) &&
                    runCatching { resolved.toRealPath().startsWith(root.toRealPath()) }.getOrDefault(false) &&
                    ((file != case.adapter && file != "scripts/qualified-runner.py") || Files.isExecutable(resolved))
                if (!safe) problems += "missing or unsafe runner: ${case.serviceId} $file"
            }
            if (case.runner == "scripts/qualified-runner.py") {
                problems += helperGaps(case, suiteRoot.toAbsolutePath().normalize())
                if (case.adapter == null) problems += "qualified adapter required: ${case.serviceId}"
                if (checkPhaseDeclarations) for (phase in ExecutionPhase.entries) if (phase !in case.implementedPhases)
                    problems += "adapter phase implementation incomplete: ${case.evidenceKey()} ${phase.name}"
                val metadata = setOf("cases/official-clients.json") +
                    (if (case.surface == Surface.ANDROID) setOf("cases/android-apps.json") else emptySet())
                if (!case.runnerFiles.containsAll(metadata)) problems += "unpinned runner metadata: ${case.serviceId}"
            }
            if (case.surface != Surface.HEADLESS) {
                val url = runCatching { java.net.URI(case.url) }.getOrNull()
                val host = url?.host.orEmpty()
                // The logical Keykeeper workflow is the native Bao UI, not a site route.
                val privateBao = manifest.schemaVersion == 2 && case.serviceId == "keykeeper" &&
                    case.surface == Surface.WEB && case.variant == CaseVariant.BROWSER && case.journey == "workflow" &&
                    case.runner == "scripts/qualified-runner.py" && case.adapter == "runners/keykeeper-native.py"
                if (privateBao && case.url != "https://bao:8200/ui/") {
                    problems += "not the exact private Bao UI route: ${case.serviceId}"
                } else if (!privateBao && (url?.scheme != "https" || !(host == "datamancy.net" || host.endsWith(".datamancy.net")) ||
                    (manifest.schemaVersion == 2 && host == "datamancy.net") ||
                    url.rawUserInfo != null || url.rawQuery != null || url.rawFragment != null ||
                    url.port !in setOf(-1, 443))) {
                    problems += "not a real datamancy.net HTTPS route: ${case.serviceId}"
                }
            }
        }
        return problems
    }
}
