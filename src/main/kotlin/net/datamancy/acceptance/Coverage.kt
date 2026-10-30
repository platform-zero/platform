package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class ModuleInventory(val id: String, val services: List<String>)
@Serializable
data class Inventory(val schemaVersion: Int, val modules: List<ModuleInventory>) {
    val ids: Set<String> get() = modules.flatMap { it.services }.toSet()
}

enum class Surface { WEB, ANDROID, HEADLESS }
@Serializable
data class Target(val serviceId: String, val surfaces: Set<Surface>)
@Serializable
data class FunctionalCase(
    val serviceId: String,
    val surface: Surface,
    val action: String,
    val runner: String,
    val url: String? = null,
)
@Serializable
data class CoverageManifest(
    val schemaVersion: Int,
    val targets: List<Target>,
    val cases: List<FunctionalCase>,
)

object Coverage {
    private val json = Json { ignoreUnknownKeys = false }
    // Upstream-maintained APKs pinned in cases/android-apps.json; this is a known subset, not a complete classification.
    private val knownAndroidIds = setOf("ntfy", "mastodon-web", "jellyfin", "homeassistant", "seafile", "element", "synapse")

    fun inventory(path: Path): Inventory = json.decodeFromString(Files.readString(path))
    fun manifest(path: Path): CoverageManifest = json.decodeFromString(Files.readString(path))

    /** This gate NEVER treats a proposed case as a passing functional test. */
    fun gaps(inventory: Inventory, manifest: CoverageManifest, suiteRoot: Path): List<String> {
        val problems = mutableListOf<String>()
        if (inventory.schemaVersion != 1 || manifest.schemaVersion != 1) problems += "unsupported schema"
        val ids = inventory.modules.flatMap { it.services }
        if (ids.size != 89 || ids.toSet().size != ids.size) problems += "inventory must have 89 unique IDs"
        val declared = manifest.targets.map(Target::serviceId)
        if (declared.size != declared.toSet().size) problems += "duplicate target"
        problems += (inventory.ids - declared.toSet()).sorted().map { "unclassified: $it" }
        problems += (declared.toSet() - inventory.ids).sorted().map { "unknown target: $it" }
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
        if (actual.size != actual.toSet().size) problems += "duplicate case"
        problems += (expected - actual.toSet()).sortedWith(compareBy({ it.first }, { it.second.name }))
            .map { "missing real ${it.second} case: ${it.first}" }
        problems += (actual.toSet() - expected).map { "undeclared surface: ${it.first} ${it.second}" }
        for (case in manifest.cases) {
            if (case.action.isBlank()) problems += "empty action: ${case.serviceId}"
            val path = runCatching { Path.of(case.runner) }.getOrNull()
            val root = suiteRoot.toAbsolutePath().normalize()
            val resolved = path?.let { root.resolve(it).normalize() }
            val safe = path != null && !path.isAbsolute && case.runner.isNotBlank() &&
                resolved != null && resolved.startsWith(root) && Files.isRegularFile(resolved) &&
                runCatching { resolved.toRealPath().startsWith(root.toRealPath()) }.getOrDefault(false)
            if (!safe) problems += "missing or unsafe runner: ${case.serviceId} ${case.runner}"
            if (case.surface != Surface.HEADLESS) {
                val url = runCatching { java.net.URI(case.url) }.getOrNull()
                val host = url?.host.orEmpty()
                if (url?.scheme != "https" || !(host == "datamancy.net" || host.endsWith(".datamancy.net")) ||
                    url.rawUserInfo != null || url.rawQuery != null || url.rawFragment != null ||
                    url.port !in setOf(-1, 443)) {
                    problems += "not a real datamancy.net HTTPS route: ${case.serviceId}"
                }
            }
        }
        return problems
    }
}
