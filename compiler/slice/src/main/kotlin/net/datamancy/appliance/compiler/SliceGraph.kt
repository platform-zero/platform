package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.readBounded
import net.datamancy.platform.DependencyOrder
import net.datamancy.platform.FragmentTemplateFormat
import net.datamancy.platform.FragmentTemplateSpec
import net.datamancy.platform.FragmentTemplates
import net.datamancy.platform.FragmentValueKind
import net.datamancy.platform.FragmentYaml

@Serializable
internal data class SlicePin(val source: String, val id: String, val revision: Int, val sha256: String)

@Serializable
private data class SliceProfile(val schemaVersion: Int, val profile: String, val services: Map<String, SlicePin>)

@Serializable
private data class SliceFragment(
    val schemaVersion: Int, val id: String, val revision: Int, val dependencies: List<String>,
    val files: Map<String, String>, val response: String? = null,
)

@Serializable
internal data class SliceGraphReceipt(
    val schemaVersion: Int, val profile: String, val sequence: Long, val profileSha256: String,
    val resources: Map<String, String>, val pins: Map<String, SlicePin>, val bundleSha256: String,
)

internal data class SliceBuildPlan(
    val profileSha256: String, val resources: Map<String, String>, val pins: Map<String, SlicePin>,
    val files: Map<String, String>,
)

internal fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

/** ABI 1 accepts only reviewed isolation/state templates, not arbitrary signed systemd directives.
 * The actual template bytes and substitution values come from the pinned graph closure.
 */
internal object SliceGraph {
    private val hash = Regex("[0-9a-f]{64}")
    private val repositories = mapOf("caddy" to "docker.io/library/caddy", "valkey" to "docker.io/valkey/valkey")
    private val configs = mapOf("caddy" to "Caddyfile", "valkey" to "valkey.conf")
    private val abiTemplates = mapOf(
        "p0-slice-caddy.container" to "1c8b144fe30f8b1c2718dc0e50d18c7026cf6a8d65b55588934bdc6e0825a13d",
        "p0-slice-valkey.container" to "fdaac9d52d248f95181e26e331f30d92742decec4d2a1c5d8f4381d6e4fa8203",
        "Caddyfile" to "526eca32a6e11ea3b5612fd45e9c9951ba335a725506e1f28d415585216dd758",
        "valkey.conf" to "f62376021410ef5ef2d1db3329b287950420c7ae5c2657d7cb549c22b876b840",
    )

    fun plan(profileFile: Path, root: Path): SliceBuildPlan {
        val raw = readFile(profileFile)
        val profile = FragmentYaml.decode(raw, SliceProfile.serializer())
        require(profile.schemaVersion == 1 && profile.profile == SliceBundle.PROFILE &&
            profile.services.keys == SliceBundle.SERVICES) { "profile must select only Caddy and Valkey" }
        require(Files.isDirectory(root, NOFOLLOW_LINKS)) { "graph root must be a directory" }
        val resources = sortedMapOf<String, String>()
        fun readPinned(relative: Path, expected: String): ByteArray {
            val bytes = readFile(root.resolve(relative))
            require(digest(bytes) == expected) { "graph pin mismatch: $relative" }
            resources[relative.toString()] = expected
            return bytes
        }
        val fragments = SliceBundle.SERVICES.associateWith { service ->
            val pin = profile.services.getValue(service)
            val repository = repositories.getValue(service)
            require(pin.source.matches(Regex("${Regex.escape(repository)}@sha256:[0-9a-f]{64}")) &&
                hash.matches(pin.id) && hash.matches(pin.sha256) && pin.revision > 0) { "invalid pin: $service" }
            val revision = Path.of(service, "r${pin.revision}")
            require(Files.isDirectory(root.resolve(service), NOFOLLOW_LINKS) &&
                Files.isDirectory(root.resolve(revision), NOFOLLOW_LINKS)) { "missing or linked graph revision: $revision" }
            val fragment = FragmentYaml.decode(readPinned(revision.resolve("fragment.yaml"), pin.sha256), SliceFragment.serializer())
            require(fragment.schemaVersion == 1 && fragment.id == service && fragment.revision == pin.revision) {
                "graph revision identity mismatch: $revision"
            }
            require(fragment.files.keys == setOf("p0-slice-$service.container", configs.getValue(service))) {
                "wrong graph file closure: $service"
            }
            require((service == "caddy") == (fragment.response != null)) { "unexpected response owner" }
            fragment
        }
        val edges = fragments.mapValues { it.value.dependencies }
        val order = DependencyOrder.resolve(edges)
        require(edges.values.all { it.isEmpty() }) { "ABI 1 has no inter-service dependencies" }
        val files = mutableMapOf<String, String>()
        for (service in order) {
            val pin = profile.services.getValue(service)
            val fragment = fragments.getValue(service)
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
            SliceBundle.FILES.associateWith(files::getValue)) // Keep the ABI 1 encoder's historical key order.
    }

    private fun readFile(path: Path): ByteArray {
        require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "missing or linked graph input: $path" }
        return readBounded(path, 8192)
    }
}
