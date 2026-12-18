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

@Serializable enum class ExecutionPhase { INSTALL, RESTORE }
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

    fun inventory(path: Path): Inventory = json.decodeFromString(Files.readString(path))
    fun manifest(path: Path): CoverageManifest = json.decodeFromString(Files.readString(path))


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
        if (manifest.applianceCases.isNotEmpty()) problems += "unexpected extra case declarations"
        if (manifest.schemaVersion == 2) problems += CompletionRequirements.gaps(inventory, manifest)
        else if (manifest.cases.any { it.journey != null || it.variant != null || it.restoreAssertions.isNotEmpty() ||
                it.adapter != null || it.runnerFiles.isNotEmpty() || it.implementedPhases.isNotEmpty() })
            problems += "v2 fields require schema version 2"
        val ids = inventory.products
        if (ids.size != 39 || ids.toSet().size != ids.size || "portal" in ids ||
            ids.any { !it.matches(Regex("[a-z][a-z0-9-]{0,63}")) }) problems += "catalog must have 39 unique logical products without portal"
        val declared = manifest.targets.map(Target::serviceId)
        if (declared.size != declared.toSet().size) problems += "duplicate target"
        problems += ((inventory.ids + requiredExtras) - declared.toSet()).sorted().map { "unclassified: $it" }
        problems += (declared.toSet() - (inventory.ids + requiredExtras)).sorted().map { "unknown target: $it" }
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
            }
            if (case.surface != Surface.HEADLESS) {
                val url = runCatching { java.net.URI(case.url) }.getOrNull()
                val host = url?.host.orEmpty()
                if ((url?.scheme != "https" || !(host == "datamancy.net" || host.endsWith(".datamancy.net")) ||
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
