package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable internal data class PortableReleaseImage(
    val imageId: String, val manifestDigest: String, val reference: String,
    val layerDiffIds: List<String>, val maximumUnpackedBytes: Long
)

@Serializable internal data class PortableReleaseArtifact(
    val path: String, val sha256: String, val bytes: Long, val mode: String,
    val image: PortableReleaseImage? = null
)

@Serializable internal data class PortableReleaseCi(val repository: String, val trustedCommit: String)

@Serializable internal data class PortableMastodonLua(val schemaVersion: Int = 1,
    val imageManifestSha256: String, val versions: List<String>, val renderedSha256: Map<String, String>)

@Serializable internal data class PortableReleaseManifest(
    val schemaVersion: Int = 1,
    val controllerSha256: String,
    val acceptanceSha256: String,
    val suiteSha256: String,
    val graphResources: Map<String, String>,
    val artifacts: Map<String, PortableReleaseArtifact>,
    val ci: PortableReleaseCi
)

/** Pure source readback. The bootstrap has already authenticated the release root and manifest
 * digest. A descriptor has no authority on its own, and cannot select local host paths. */
internal class PortableReleaseInputs private constructor(
    private val root: Path, private val owner: Long, private val manifestSha256: String,
    private val manifest: PortableReleaseManifest,
    val inventory: AcquiredInventory, val inventorySha256: String, private val rawInventory: ByteArray
) {
    val inventoryBytes: ByteArray get() = rawInventory.copyOf()
    val controllerSha256: String get() = manifest.controllerSha256
    val acceptanceSha256: String get() = manifest.acceptanceSha256
    val suiteSha256: String get() = manifest.suiteSha256
    val graphResources: Map<String, String> get() = manifest.graphResources.toMap()
    val ci: PortableReleaseCi get() = manifest.ci

    fun requireContext(context: PortableInstallContext) {
        require(context.releaseRoot == root && context.bootstrap.releaseManifestSha256 == manifestSha256 &&
            context.bootstrap.sitePolicySha256 == PortableInstallContract.policySha256(context.policy) &&
            context.candidateSha256 == PortableInstallContract.candidateSha256(context.policy, manifestSha256)) {
            "Foreign portable release context"
        }
    }

    /** Positive installed boundary; source-only projection does not attest to either distribution. */
    fun verifyInstalled(context: PortableInstallContext): PortableReleaseDistribution =
        PortableReleaseDistribution.open(context, this, owner)

    fun controllerLauncher(context: PortableInstallContext): ActivationInput =
        PortableReleaseDistribution.controllerLauncher(context, this, owner)

    fun artifact(role: String): ActivationInput {
        val entry = manifest.artifacts[role] ?: error("Unknown portable release artifact role: $role")
        val path = file(root, owner, entry.path, setOf(entry.mode))
        require(Files.size(path) == entry.bytes && RecoveryCapsule.fileHash(path) == entry.sha256 &&
            Files.size(path) == entry.bytes) { "Missing or changed portable release artifact: $role" }
        return ActivationInput(path.toString(), entry.sha256)
    }

    fun workflowBytes(pin: ActivationInput): ByteArray {
        require(pin == artifact("ci-workflow")) { "Foreign portable workflow pin" }
        return data(Path.of(pin.path), 65536).also { require(ReleaseLocks.sha256(it) == pin.sha256) }
    }

    fun mastodonLua(): PortableMastodonLua {
        val pin = artifact("mastodon-rendered-lua")
        val raw = data(Path.of(pin.path), 65536)
        require(ReleaseLocks.sha256(raw) == pin.sha256)
        val lua = json.decodeFromString<PortableMastodonLua>(raw.decodeToString(throwOnInvalidSequence = true))
        val mastodon = inventory.images.single { it.product == "mastodon" }
        require(lua.schemaVersion == 1 && lua.imageManifestSha256 == mastodon.selectedManifestDigest.removePrefix("sha256:") &&
            lua.versions == listOf("mastodon-4.7.4", "sidekiq-8.1.6", "sidekiq-unique-jobs-8.1.0", "sidekiq-scheduler-6.0.2") &&
            lua.renderedSha256.size == 13 && lua.renderedSha256.all { (key, pin) ->
                key.matches(Regex("[a-f0-9]{40}")) && sha.matches(pin)
            }) { "Missing or foreign rendered Lua source closure" }
        return lua
    }

    /** The immutable complete bundle must advertise the same main commit as the release.
     * The repo importer must also unpack and compare bytes at that commit before any push. */
    fun repository(): ActivationInput {
        val pin = artifact("ci-repository")
        val prefix = Files.newInputStream(Path.of(pin.path), NOFOLLOW_LINKS).use { it.readNBytes(65536) }
        val end = (1 until prefix.size).firstOrNull { prefix[it - 1] == 10.toByte() && prefix[it] == 10.toByte() }
        require(end != null && end + 5 < prefix.size &&
            prefix.copyOfRange(end + 1, end + 5).decodeToString() == "PACK") { "Unrecognized complete CI Git bundle" }
        val rows = prefix.copyOfRange(0, end - 1).decodeToString(throwOnInvalidSequence = true).split('\n')
        require(rows.firstOrNull() in setOf("# v2 git bundle", "# v3 git bundle") &&
            rows.drop(1).let { if (it.firstOrNull() == "@object-format=sha1") it.drop(1) else it }.let { refs ->
                refs.size in 1..2 && "${ci.trustedCommit} refs/heads/main" in refs && refs.all {
                    it in setOf("${ci.trustedCommit} refs/heads/main", "${ci.trustedCommit} HEAD")
                } && refs.distinct() == refs
            }) { "CI bundle does not advertise the exact released main commit" }
        return pin
    }

    /** Use the existing complete, bounded OCI platform/config/layer reader, not a tag or an
     * archive hash as a substitute for a native image identity. Does not observe a native store. */
    fun image(role: String): ManagedLaneImageBinding {
        val entry = manifest.artifacts.getValue(role)
        val image = requireNotNull(entry.image) { "Expected OCI role: $role" }
        val pin = artifact(role)
        return ManagedLaneImageBinding(pin, entry.bytes, image.maximumUnpackedBytes,
            image.imageId, image.reference, image.manifestDigest, image.layerDiffIds.toList()).also {
            ManagedLaneOciArchive.inspect(Path.of(pin.path), it, Math.addExact(System.currentTimeMillis(), 600000L))
        }
    }

    fun adaptedImages(): Map<String, ManagedLaneImageBinding> = adapted.associateWith { image("adapted-$it") }

    /** A source-only legacy/fixture deck is not a shipment to an empty canonical store. */
    fun installImageRoles(): Map<String, String> = inventory.images.associate { row -> row.product to installRole(row.product) }
        .also { require(manifest.artifacts.keys.containsAll(it.values)) { "Release lacks complete canonical OCI shipment" } }

    fun canonicalImage(product: String): ManagedLaneImageBinding = image(installImageRoles().getValue(product))

    fun piRuntime(): ActivationInput = artifact("pi-model-runtime")

    companion object {
        private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
        fun manifestBytes(manifest: PortableReleaseManifest): ByteArray =
            PortableInstallContract.canonical(json.encodeToJsonElement(PortableReleaseManifest.serializer(), manifest))

        private val sha = Regex("[a-f0-9]{64}")
        private val digest = Regex("sha256:[a-f0-9]{64}")
        private val pinnedRef = Regex("[a-z0-9][a-z0-9./_:-]*@sha256:[a-f0-9]{64}")
        private val productName = Regex("[a-z0-9]+(?:-[a-z0-9]+)*")
        private val relativePart = Regex("[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
        private val readOnly = setOf("0400", "0444")
        private val execOnly = setOf("0500", "0555")
        private val perms = mapOf("0400" to "r--------", "0444" to "r--r--r--", "0500" to "r-x------", "0555" to "r-xr-xr-x")
        private val execRoles = setOf("ci-runner", "worklane", "caddy-tool")
        private val adapted = setOf("huly-caddy-adapted", "huly-elasticsearch-adapted", "huly-kvs-adapted",
            "mail-bootstrap-adapted", "mailserver-adapted", "keycloak-auth-gateway")
        private val imageRoles = setOf("ci-job-image", "ci-runner-image", "ci-transport-image", "worklane-image") +
            adapted.map { "adapted-$it" }
        internal fun installRole(product: String) = if (product in adapted) "adapted-$product" else "install-$product"
        internal fun isInstallRole(role: String) = role.startsWith("install-") && productName.matches(role.removePrefix("install-"))
        internal fun isOptionalRole(role: String) = role == "pi-model-runtime"
        private fun isImageRole(role: String) = role in imageRoles || isInstallRole(role)
        val roles: Set<String> get() = execRoles + imageRoles + setOf("inventory", "ci-workflow", "ci-repository", "mastodon-rendered-lua")

        private fun lexical(relative: String): List<String> = relative.split('/').also { parts ->
            require(relative.length in 1..512 && parts.size <= 12 && parts.all(relativePart::matches)) {
                "Unsafe portable release relative path"
            }
        }
        private fun uid(path: Path) = (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong()
        private fun mode(path: Path) = (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt() and 4095
        private fun directory(path: Path, owner: Long) {
            require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
                Files.isDirectory(path, NOFOLLOW_LINKS) && uid(path) == owner && mode(path) and 0b111000010010 == 0) {
                "Unsafe portable release directory"
            }
        }
        private fun file(root: Path, owner: Long, relative: String, modes: Set<String>): Path {
            val parts = lexical(relative)
            directory(root, owner)
            var parent = root
            for (part in parts.dropLast(1)) {
                parent = parent.resolve(part)
                directory(parent, owner)
            }
            val path = parent.resolve(parts.last())
            require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) && uid(path) == owner &&
                (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
                mode(path) and 0b111000000000 == 0 && modes.any {
                    Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == PosixFilePermissions.fromString(perms.getValue(it))
                }) { "Unsafe portable release file type, owner, link or mode" }
            return path
        }
        private fun data(path: Path, limit: Int): ByteArray = Files.newInputStream(path, NOFOLLOW_LINKS).use {
            it.readNBytes(limit + 1)
        }.also { require(it.size in 1..limit) { "Empty or oversized release metadata" } }

        internal fun descriptor(role: String, entry: PortableReleaseArtifact) {
            val parts = lexical(entry.path)
            val maximum = when (role) {
                "inventory" -> 2097152L
                "ci-workflow", "mastodon-rendered-lua" -> 65536L
                "ci-repository" -> 128L * 1048576L
                "pi-model-runtime" -> 128L * 1048576L
                in execRoles -> 256L * 1048576L
                else -> RecoveryCapsule.MAX_TOTAL
            }
            val minimum = if (isImageRole(role) || role in execRoles || role == "ci-repository") 1024L else 1L
            require(entry.path != "portable-release.json" && sha.matches(entry.sha256) &&
                entry.bytes in minimum..maximum && entry.mode in (if (role in execRoles) execOnly else readOnly) &&
                (entry.image != null) == isImageRole(role) && (role != "worklane" || parts.last() == "worklane") &&
                (role != "pi-model-runtime" || parts.last().endsWith(".mjs"))) {
                "Invalid portable artifact descriptor: $role"
            }
            entry.image?.let {
                require(digest.matches(it.imageId) && digest.matches(it.manifestDigest) &&
                    pinnedRef.matches(it.reference) && it.layerDiffIds.size in 1..128 &&
                    it.layerDiffIds.all(digest::matches) && it.maximumUnpackedBytes in 1024..RecoveryCapsule.MAX_TOTAL &&
                    it.imageId != it.manifestDigest && "sha256:${entry.sha256}" !in setOf(it.imageId, it.manifestDigest)) {
                    "Invalid OCI source binding: $role"
                }
            }
        }

        /** Full release byte closure for admission, preparation and explicit verification. */
        fun open(context: PortableInstallContext): PortableReleaseInputs = openSelected(context).verifyClosure()

        /** Reopen only the bootstrap-pinned manifest and inventory at selected native boundaries.
         * Every descriptor and its inventory binding is validated here; a consumer must still
         * use artifact()/image() for actual file ownership, layout, mode and content readback.
         * This reader neither attests a complete on-disk shipment nor observes native storage. */
        fun openSelected(context: PortableInstallContext): PortableReleaseInputs {
            val root = context.releaseRoot
            val owner = uid(root)
            require(owner == 0L || owner == context.bootstrap.ownerUid) { "Foreign portable release owner" }
            val encoded = data(file(root, owner, "portable-release.json", readOnly), 1048576)
            require(ReleaseLocks.sha256(encoded) == context.bootstrap.releaseManifestSha256) { "Portable release manifest pin differs" }
            return readMetadata(root, owner, encoded).also { it.requireContext(context) }
        }

        /** Export validation of all copied public bytes; not a bootstrap verification. */
        internal fun verifyBytes(root: Path, owner: Long, encoded: ByteArray): PortableReleaseInputs =
            readMetadata(root, owner, encoded).verifyClosure()

        private fun PortableReleaseInputs.verifyClosure(): PortableReleaseInputs = apply {
            // A descriptor pin is not evidence that an unconsumed file exists or has matching bytes.
            manifest.artifacts.keys.filter { it !in setOf("inventory", "mastodon-rendered-lua") }.forEach(::artifact)
            mastodonLua()
        }

        private fun readMetadata(root: Path, owner: Long, encoded: ByteArray): PortableReleaseInputs {
            require(encoded.size in 1..1048576)
            directory(root, owner)
            val manifestSha = ReleaseLocks.sha256(encoded)
            val manifest = json.decodeFromString<PortableReleaseManifest>(encoded.decodeToString(throwOnInvalidSequence = true))
            require(manifestBytes(manifest).contentEquals(encoded)) { "Noncanonical portable release manifest" }
            require(manifest.schemaVersion == 1 && listOf(manifest.controllerSha256, manifest.acceptanceSha256,
                manifest.suiteSha256).all(sha::matches) && manifest.graphResources.size in 1..2048 &&
                manifest.graphResources.all { (name, pin) -> lexical(name).isNotEmpty() && sha.matches(pin) } &&
                manifest.artifacts.keys.containsAll(roles) && (manifest.artifacts.keys - roles).all { isInstallRole(it) || isOptionalRole(it) } &&
                manifest.artifacts.values.map { it.path }.distinct().size == manifest.artifacts.size &&
                manifest.ci.repository.matches(Regex("[a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62}")) &&
                manifest.ci.trustedCommit.matches(Regex("[a-f0-9]{40}"))) { "Unexpected portable release manifest shape" }
            manifest.artifacts.forEach(::descriptor)
            val inventoryEntry = manifest.artifacts.getValue("inventory")
            val inventoryRaw = data(file(root, owner, inventoryEntry.path, setOf(inventoryEntry.mode)), 2097152)
            require(inventoryRaw.size.toLong() == inventoryEntry.bytes && ReleaseLocks.sha256(inventoryRaw) == inventoryEntry.sha256)
            val inventory = json.decodeFromString<AcquiredInventory>(inventoryRaw.decodeToString(throwOnInvalidSequence = true))
            val names = inventory.images.map { it.product }
            require(inventory.schemaVersion == 1 && inventory.status.isNotBlank() && names.size == 65 &&
                names.distinct().size == names.size && names.containsAll(setOf("openbao", "mastodon")) && names.containsAll(adapted) &&
                names.none { it in setOf("keykeeper", NativeBaoCandidate.LEGACY_ARTIFACT) } && inventory.images.all {
                    productName.matches(it.product) && sha.matches(it.imageId) && digest.matches(it.selectedManifestDigest) &&
                        pinnedRef.matches(it.pinnedImage) && it.os == "linux" && it.architecture == "amd64"
                }) { "Expected complete principal-Bao source inventory (not native presence)" }
            val extra = manifest.artifacts.keys.filter(::isInstallRole).toSet()
            require(extra.isEmpty() || extra == (names.map(::installRole).toSet() - roles)) { "Partial or foreign canonical OCI shipment" }
            for (row in inventory.images.filter { it.product in adapted || extra.isNotEmpty() }) {
                val product = row.product
                val image = requireNotNull(manifest.artifacts.getValue(installRole(product)).image)
                require(image.imageId == "sha256:${row.imageId}" && image.manifestDigest == row.selectedManifestDigest &&
                    image.reference == row.pinnedImage) { "Adapted archive differs from pinned inventory: $product" }
            }
            return PortableReleaseInputs(root, owner, manifestSha, manifest, inventory, inventoryEntry.sha256, inventoryRaw)
        }
    }
}
