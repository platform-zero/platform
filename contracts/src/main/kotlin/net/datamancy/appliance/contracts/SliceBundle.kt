package net.datamancy.appliance.contracts

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Deployment contract for the Debian 13 / amd64 appliance, not the full-selection interchange. */
@Serializable
data class SliceImage(val manifest: String, val id: String, val archiveSha256: String)

@Serializable
data class SliceBundle(
    val profile: String,
    val runtimeAbi: Int,
    val stateAbi: Int,
    val sequence: Long,
    val images: Map<String, SliceImage>,
    val files: Map<String, String>,
) {
    fun checked(): SliceBundle = apply {
        require(profile == PROFILE && runtimeAbi == 1 && stateAbi == 1 && sequence > 0) { "incompatible slice bundle" }
        require(images.keys == SERVICES && images.values.all {
            it.manifest.startsWith("sha256:") && hash.matches(it.manifest.removePrefix("sha256:")) &&
                hash.matches(it.id) && hash.matches(it.archiveSha256)
        }) { "unexpected image set or digest" }
        require(files.keys == FILES && files.values.all { it.isNotEmpty() && it.length <= 8192 && '\u0000' !in it }) {
            "unexpected slice file set"
        }
    }

    fun encode(): ByteArray = Json.encodeToString(serializer(), checked()).encodeToByteArray()

    companion object {
        const val PROFILE = "p0-debian13-amd64"
        const val MANIFEST = "bundle.json"
        const val SIGNATURE = "bundle.sig"
        const val MAX_OCI = 512L * 1024 * 1024
        val SERVICES = setOf("caddy", "valkey")
        val FILES = setOf("p0-slice-caddy.container", "p0-slice-valkey.container", "Caddyfile", "valkey.conf")
        val MEMBERS = setOf(MANIFEST, SIGNATURE) + SERVICES.map { "$it.oci" }
        private val hash = Regex("[0-9a-f]{64}")
        fun decode(bytes: ByteArray): SliceBundle = Json.decodeFromString(serializer(), bytes.decodeToString(throwOnInvalidSequence = true)).checked()
    }
}

fun readBounded(path: Path, size: Int): ByteArray = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(size + 1) }.also {
    require(it.size <= size) { "oversized input: $path" }
}

fun sha256(path: Path): String {
    val digest = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(path, NOFOLLOW_LINKS).use { stream ->
        val buffer = ByteArray(256 * 1024)
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
    }
    return digest.digest().toHexString()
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
