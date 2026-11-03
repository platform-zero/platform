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
)

object Coverage {
    private val json = Json { ignoreUnknownKeys = false }
    // Classification is separate from artifact availability; missing APK pins remain runner admission failures.
    private val knownAndroidIds get() = CompletionRequirements.androidTargets
    private val requiredExtras = ReleaseGate.requiredInfrastructure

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
    fun gaps(inventory: Inventory, manifest: CoverageManifest, suiteRoot: Path): List<String> {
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
                if (case.adapter == null) problems += "qualified adapter required: ${case.serviceId}"
                for (phase in ExecutionPhase.entries) if (phase !in case.implementedPhases)
                    problems += "adapter phase implementation incomplete: ${case.evidenceKey()} ${phase.name}"
                val metadata = setOf("cases/official-clients.json") +
                    (if (case.surface == Surface.ANDROID) setOf("cases/android-apps.json") else emptySet())
                if (!case.runnerFiles.containsAll(metadata)) problems += "unpinned runner metadata: ${case.serviceId}"
            }
            if (case.surface != Surface.HEADLESS) {
                val url = runCatching { java.net.URI(case.url) }.getOrNull()
                val host = url?.host.orEmpty()
                if (url?.scheme != "https" || !(host == "datamancy.net" || host.endsWith(".datamancy.net")) ||
                    (manifest.schemaVersion == 2 && host == "datamancy.net") ||
                    url.rawUserInfo != null || url.rawQuery != null || url.rawFragment != null ||
                    url.port !in setOf(-1, 443)) {
                    problems += "not a real datamancy.net HTTPS route: ${case.serviceId}"
                }
            }
        }
        return problems
    }
}
