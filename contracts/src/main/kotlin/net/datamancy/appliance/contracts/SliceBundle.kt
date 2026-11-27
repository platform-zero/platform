package net.datamancy.appliance.contracts

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Deployment contract for the Debian 13 / amd64 appliance, not the full-selection interchange. */
@Serializable
data class SliceImage(
    val manifest: String, val id: String, val archiveSha256: String,
    // Both absent for legacy archives. A measured policy carries exact input bytes and bounded expanded layer bytes.
    val archiveBytes: Long? = null, val expandedBytes: Long? = null,
) {
    val archiveLimit get() = archiveBytes ?: SliceBundle.MAX_OCI

    fun checkArchiveSize(size: Long) {
        require(size in 1..archiveLimit && (archiveBytes == null || size == archiveBytes)) { "invalid OCI archive size" }
    }
}

@Serializable
data class SliceBundle(
    val profile: String,
    val runtimeAbi: Int,
    val stateAbi: Int,
    val sequence: Long,
    val images: Map<String, SliceImage>,
    val files: Map<String, String>,
    val selected: Map<String, SelectedService> = emptyMap(),
) {
    val descriptors get() = if (runtimeAbi == 1) ApplianceSelection.legacy.mapValues { (_, id) ->
        SelectedService(id, 1, emptyList())
    } else selected
    val order get() = if (runtimeAbi == 1) listOf("valkey", "caddy") else ApplianceSelection.order(selected)
    val members get() = setOf(MANIFEST, SIGNATURE) + images.keys.map { "$it.oci" }

    fun checked(): SliceBundle = apply {
        require(profile == PROFILE && runtimeAbi in 1..2 && stateAbi == 1 && sequence > 0) { "incompatible slice bundle" }
        require(images.keys == descriptors.keys && images.values.all {
            it.manifest.startsWith("sha256:") && hash.matches(it.manifest.removePrefix("sha256:")) &&
                hash.matches(it.id) && hash.matches(it.archiveSha256)
        }) { "unexpected image set or digest" }
        require(images.values.all { image ->
            (image.archiveBytes == null && image.expandedBytes == null) || (runtimeAbi == 2 &&
                image.archiveBytes != null && image.expandedBytes != null && image.archiveBytes in 1..MAX_LARGE_OCI && image.expandedBytes in 1..MAX_EXPANDED_OCI)
        }) { "invalid OCI byte envelope" }
        require(images.values.sumOf { it.archiveBytes ?: 0 } <= MAX_BUNDLE_ARCHIVES &&
            images.values.sumOf { it.expandedBytes ?: 0 } <= MAX_BUNDLE_EXPANDED) { "aggregate OCI envelope exceeded" }
        require(files.values.all { it.isNotEmpty() && it.length <= 8192 && '\u0000' !in it }) { "invalid slice file" }
        if (runtimeAbi == 1) {
            require(selected.isEmpty() && files.keys == FILES) { "unexpected ABI 1 members" }
        } else {
            val order = order
            val networks = ApplianceSelection.networks(selected)
            require(files.keys == networks.keys + order.flatMap { ApplianceSelection.files(it, selected.getValue(it)) }) {
                "signed file closure does not match selection"
            }
            require(networks.all { (name, content) -> files[name] == content }) { "unexpected generated network" }
            for (id in order) {
                val spec = selected.getValue(id)
                ApplianceSelection.checkInitializerImage(spec, images.getValue(id))
                if (spec.process == null) ApplianceSelection.verifyLegacy(id, files, images.getValue(id).id)
                else require(files[ApplianceSelection.member(id, spec)] == ApplianceSelection.generated(id, spec, images.getValue(id).id)) {
                    "$id: signed unit differs from reviewed renderer"
                }
            }
        }
    }

    fun encode(): ByteArray = Json.encodeToString(serializer(), checked()).encodeToByteArray()

    companion object {
        const val PROFILE = "p0-debian13-amd64"
        const val MANIFEST = "bundle.json"
        const val SIGNATURE = "bundle.sig"
        const val MAX_MANIFEST = 1024 * 1024
        const val MIB = 1024L * 1024
        const val MAX_OCI = 512 * MIB
        const val MAX_LARGE_OCI = 1536 * MIB
        const val MAX_EXPANDED_OCI = 6144 * MIB
        const val MAX_BUNDLE_ARCHIVES = 8192 * MIB
        const val MAX_BUNDLE_EXPANDED = 24576 * MIB
        val SERVICES = setOf("caddy", "valkey")
        val FILES = setOf("p0-slice-caddy.container", "p0-slice-valkey.container", "Caddyfile", "valkey.conf")
        val MEMBERS = setOf(MANIFEST, SIGNATURE) + SERVICES.map { "$it.oci" }
        private val hash = Regex("[0-9a-f]{64}")
        fun decode(bytes: ByteArray): SliceBundle {
            require(bytes.size in 1..MAX_MANIFEST) { "invalid manifest size" }
            val bundle = Json.decodeFromString(serializer(), bytes.decodeToString(throwOnInvalidSequence = true)).checked()
            // ABI 2 has one encoding, so duplicate fields, coercion and ambiguous encodings cannot slip through.
            require(bundle.runtimeAbi == 1 || bytes.contentEquals(bundle.encode())) { "noncanonical ABI 2 manifest" }
            return bundle
        }
    }
}

fun readBounded(path: Path, size: Int): ByteArray = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(size + 1) }.also {
    require(it.size <= size) { "oversized input: $path" }
}

fun sha256(path: Path, limit: Long = Long.MAX_VALUE): String {
    val digest = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(path, NOFOLLOW_LINKS).use { stream ->
        val buffer = ByteArray(256 * 1024)
        var total = 0L
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            total += count
            require(total <= limit) { "oversized hashed input: $path" }
            digest.update(buffer, 0, count)
        }
    }
    return digest.digest().toHexString()
}

fun copyBounded(source: Path, destination: Path, limit: Long): Long =
    Files.newInputStream(source, NOFOLLOW_LINKS).use { input ->
        Files.newOutputStream(destination, CREATE_NEW, WRITE).use { output ->
            val buffer = ByteArray(256 * 1024)
            var total = 0L
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                require(total <= limit) { "oversized archive: $source" }
                output.write(buffer, 0, count)
            }
            total
        }
    }

object SliceSignature {
    private val keys = KeyFactory.getInstance("Ed25519")
    fun sign(bytes: ByteArray, privateKey: Path): ByteArray = Signature.getInstance("Ed25519").run {
        initSign(keys.generatePrivate(PKCS8EncodedKeySpec(readBounded(privateKey, 512))))
        update(bytes)
        sign()
    }
    fun verify(bytes: ByteArray, signature: ByteArray, publicKey: Path) {
        val valid = Signature.getInstance("Ed25519").run {
            initVerify(keys.generatePublic(X509EncodedKeySpec(readBounded(publicKey, 512))))
            update(bytes)
            signature.size == 64 && verify(signature)
        }
        require(valid) { "invalid slice signature" }
    }
}
