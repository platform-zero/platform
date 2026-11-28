package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import net.datamancy.appliance.contracts.ApplianceProcess
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.SelectedService
import net.datamancy.platform.DependencyOrder
import net.datamancy.platform.FragmentTemplateFormat
import net.datamancy.platform.FragmentTemplateSpec
import net.datamancy.platform.FragmentTemplates
import net.datamancy.platform.FragmentValueKind
import net.datamancy.platform.FragmentYaml

@Serializable
internal data class SlicePin(
    val revision: Int,
    val source: String? = null, val id: String? = null, val sha256: String? = null, val archiveLimitMiB: Int? = null,
)

@Serializable
private data class SliceProfile(val schemaVersion: Int, val profile: String? = null, val services: Map<String, SlicePin>)

@Serializable
private data class SliceFragment(
    val schemaVersion: Int, val id: String, val revision: Int, val dependencies: List<String>,
    val files: Map<String, String> = emptyMap(), val response: String? = null,
    val graphId: String? = null, val process: ApplianceProcess? = null,
)

internal data class SliceBuildPlan(
    val runtimeAbi: Int,
    val files: Map<String, String>,
    val selected: Map<String, SelectedService>,
)

internal fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

internal object SliceGraph {
    private val configs = mapOf("caddy" to "Caddyfile", "valkey" to "valkey.conf")

    fun plan(profileFile: Path, root: Path, imageId: (String) -> String): SliceBuildPlan {
        val profile = FragmentYaml.decode(readFile(profileFile), SliceProfile.serializer())
        require(profile.schemaVersion in 1..2) { "unsupported profile schema" }
        val typed = profile.schemaVersion == 2
        require(profile.services.keys.all(ApplianceSelection.slug::matches)) { "invalid service path" }
        require(Files.isDirectory(root, NOFOLLOW_LINKS)) { "graph root must be a directory" }
        fun readResource(relative: Path): ByteArray {
            var child = root
            for (part in relative.parent) {
                child = child.resolve(part)
                require(Files.isDirectory(child, NOFOLLOW_LINKS)) { "missing or linked graph directory: $relative" }
            }
            return readFile(root.resolve(relative))
        }
        val fragments = profile.services.mapValues { (service, pin) ->
            val revision = Path.of(service, "r${pin.revision}")
            FragmentYaml.decode(readResource(revision.resolve("fragment.yaml")), SliceFragment.serializer())
        }
        val selection = fragments.mapValues { (id, f) ->
            SelectedService(f.graphId ?: ApplianceSelection.legacy[id] ?: id, f.revision, f.dependencies, f.process)
        }
        val edges = fragments.mapValues { it.value.dependencies }
        val order = DependencyOrder.resolve(edges)
        val files = mutableMapOf<String, String>()
        if (typed) files.putAll(ApplianceSelection.networks(selection))
        for (service in order) {
            val pin = profile.services.getValue(service)
            val fragment = fragments.getValue(service)
            val image = imageId(service)
            if (fragment.process != null) {
                for (file in fragment.process.config.sorted()) {
                    val path = Path.of(file)
                    require(!path.isAbsolute && path.none { it.toString() == ".." }) { "invalid config path: $file" }
                    files[ApplianceSelection.config(service, file)] = readResource(Path.of(service, "r${pin.revision}").resolve(path))
                        .decodeToString(throwOnInvalidSequence = true)
                }
                files[ApplianceSelection.member(service, selection.getValue(service))] = ApplianceSelection.generated(service, selection.getValue(service), image)
                continue
            }
            for (file in listOf(ApplianceSelection.unit(service), configs.getValue(service))) {
                val text = readResource(Path.of(service, "r${pin.revision}", file)).decodeToString(throwOnInvalidSequence = true)
                val (format, parameters, values) = when (file) {
                    "Caddyfile" -> Triple(FragmentTemplateFormat.CADDYFILE, mapOf("RESPONSE" to FragmentValueKind.RESPONSE_TEXT),
                        mapOf("RESPONSE" to requireNotNull(fragment.response)))
                    "valkey.conf" -> Triple(FragmentTemplateFormat.LITERAL, emptyMap(), emptyMap())
                    else -> Triple(FragmentTemplateFormat.QUADLET, mapOf("IMAGE_ID" to FragmentValueKind.HEX64), mapOf("IMAGE_ID" to image))
                }
                files[file] = FragmentTemplates.render(FragmentTemplateSpec(file, file, format, parameters), text, values)
            }
        }
        return SliceBuildPlan(profile.schemaVersion, files.toSortedMap(),
            if (typed) order.associateWith(selection::getValue) else emptyMap())
    }

    private fun readFile(path: Path): ByteArray {
        require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "missing or linked graph input: $path" }
        return Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readAllBytes() }
    }
}
