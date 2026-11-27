package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import net.datamancy.appliance.contracts.ApplianceProcess
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.SelectedService
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.readBounded
import net.datamancy.platform.DependencyOrder
import net.datamancy.platform.FragmentTemplateFormat
import net.datamancy.platform.FragmentTemplateSpec
import net.datamancy.platform.FragmentTemplates
import net.datamancy.platform.FragmentValueKind
import net.datamancy.platform.FragmentYaml

@Serializable
internal data class SlicePin(
    val source: String, val id: String, val revision: Int, val sha256: String,
    val archiveLimitMiB: Int? = null,
)

@Serializable
private data class SliceProfile(val schemaVersion: Int, val profile: String, val services: Map<String, SlicePin>)

@Serializable
private data class SliceFragment(
    val schemaVersion: Int, val id: String, val revision: Int, val dependencies: List<String>,
    val files: Map<String, String>, val response: String? = null,
    val graphId: String? = null, val process: ApplianceProcess? = null,
)

@Serializable
internal data class SliceGraphReceipt(
    val schemaVersion: Int, val profile: String, val sequence: Long, val profileSha256: String,
    val resources: Map<String, String>, val pins: Map<String, SlicePin>, val bundleSha256: String,
    val selected: Map<String, SelectedService> = emptyMap(),
)

internal data class SliceBuildPlan(
    val profileSha256: String, val resources: Map<String, String>, val pins: Map<String, SlicePin>,
    val files: Map<String, String>,
    val selected: Map<String, SelectedService>,
)

internal fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

/** ABI 1 accepts only reviewed isolation/state templates, not arbitrary signed systemd directives.
 * The actual template bytes and substitution values come from the pinned graph closure.
 */
internal object SliceGraph {
    private val hash = Regex("[0-9a-f]{64}")
    private val repositories = mapOf("caddy" to "docker.io/library/caddy", "valkey" to "docker.io/valkey/valkey")
    private val configs = mapOf("caddy" to "Caddyfile", "valkey" to "valkey.conf")
    private val abiTemplates = ApplianceSelection.legacyTemplates
    private val pinnedSource = Regex("[a-z0-9.-]+(?:/[a-z0-9_.-]+)+@sha256:[a-f0-9]{64}")

    fun plan(profileFile: Path, root: Path): SliceBuildPlan {
        val raw = readFile(profileFile, 64 * 1024)
        val profile = FragmentYaml.decode(raw, SliceProfile.serializer())
        require(profile.schemaVersion in 1..2 && profile.profile == SliceBundle.PROFILE)
        val typed = profile.schemaVersion == 2
        require(if (typed) profile.services.size in 1..64 && profile.services.keys.all {
            it.length <= 48 && ApplianceSelection.slug.matches(it)
        } else profile.services.keys == SliceBundle.SERVICES) { "invalid profile selection" }
        require(Files.isDirectory(root, NOFOLLOW_LINKS)) { "graph root must be a directory" }
        val resources = sortedMapOf<String, String>()
        fun readPinned(relative: Path, expected: String): ByteArray {
            var child = root
            for (part in relative.parent) {
                child = child.resolve(part)
                require(Files.isDirectory(child, NOFOLLOW_LINKS)) { "missing or linked graph directory: $relative" }
            }
            val bytes = readFile(root.resolve(relative))
            require(digest(bytes) == expected) { "graph pin mismatch: $relative" }
            resources[relative.toString()] = expected
            return bytes
        }
        val fragments = profile.services.mapValues { (service, pin) ->
            val repository = repositories[service]
            require(pinnedSource.matches(pin.source) && (repository == null || pin.source.substringBefore('@') == repository) &&
                hash.matches(pin.id) && hash.matches(pin.sha256) && pin.revision > 0) { "invalid pin: $service" }
            require(pin.archiveLimitMiB == null || (typed && pin.archiveLimitMiB in 1..1536)) {
                "invalid measured archive policy: $service"
            }
            val revision = Path.of(service, "r${pin.revision}")
            require(Files.isDirectory(root.resolve(service), NOFOLLOW_LINKS) &&
                Files.isDirectory(root.resolve(revision), NOFOLLOW_LINKS)) { "missing or linked graph revision: $revision" }
            val fragment = FragmentYaml.decode(readPinned(revision.resolve("fragment.yaml"), pin.sha256), SliceFragment.serializer())
            val legacy = service in ApplianceSelection.legacy
            require(fragment.schemaVersion == (if (legacy) 1 else 2) && fragment.id == service && fragment.revision == pin.revision) {
                "graph revision identity mismatch: $revision"
            }
            require(if (legacy) fragment.graphId == null && fragment.process == null &&
                fragment.files.keys == setOf(ApplianceSelection.unit(service), configs.getValue(service))
            else typed && fragment.graphId != null && fragment.process != null &&
                fragment.files.keys == fragment.process.config.toSet()) { "wrong graph file or descriptor closure: $service" }
            require((service == "caddy") == (fragment.response != null)) { "unexpected response owner" }
            fragment
        }
        val selection = fragments.mapValues { (id, f) ->
            SelectedService(f.graphId ?: ApplianceSelection.legacy.getValue(id), f.revision, f.dependencies, f.process)
        }
        val edges = fragments.mapValues { it.value.dependencies }
        val order = if (typed) ApplianceSelection.order(selection) else DependencyOrder.resolve(edges).also {
            require(edges.values.all { it.isEmpty() }) { "ABI 1 has no inter-service dependencies" }
        }
        val files = mutableMapOf<String, String>()
        if (typed) files.putAll(ApplianceSelection.networks(selection))
        for (service in order) {
            val pin = profile.services.getValue(service)
            val fragment = fragments.getValue(service)
            if (fragment.process != null) {
                for ((file, expected) in fragment.files.toSortedMap()) {
                    require(hash.matches(expected))
                    files[ApplianceSelection.config(service, file)] = readPinned(Path.of(service, "r${pin.revision}", file), expected)
                        .decodeToString(throwOnInvalidSequence = true)
                }
                files[ApplianceSelection.member(service, selection.getValue(service))] = ApplianceSelection.generated(service, selection.getValue(service), pin.id)
                continue
            }
            for ((file, expected) in fragment.files) {
                require(expected == abiTemplates.getValue(file)) { "unapproved ABI 1 template: $file" }
                val text = readPinned(Path.of(service, "r${pin.revision}", file), expected).decodeToString(throwOnInvalidSequence = true)
                val (format, parameters, values) = when (file) {
                    "Caddyfile" -> Triple(FragmentTemplateFormat.CADDYFILE, mapOf("RESPONSE" to FragmentValueKind.RESPONSE_TEXT),
                        mapOf("RESPONSE" to requireNotNull(fragment.response)))
                    "valkey.conf" -> Triple(FragmentTemplateFormat.LITERAL, emptyMap(), emptyMap())
                    else -> Triple(FragmentTemplateFormat.QUADLET, mapOf("IMAGE_ID" to FragmentValueKind.HEX64), mapOf("IMAGE_ID" to pin.id))
                }
                files[file] = FragmentTemplates.render(FragmentTemplateSpec(file, file, format, parameters), text, values)
            }
        }
        return SliceBuildPlan(digest(raw), resources, order.associateWith(profile.services::getValue),
            if (typed) files.toSortedMap() else SliceBundle.FILES.associateWith(files::getValue),
            if (typed) order.associateWith(selection::getValue) else emptyMap())
    }

    private fun readFile(path: Path, limit: Int = 8192): ByteArray {
        require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "missing or linked graph input: $path" }
        return readBounded(path, limit)
    }
}
