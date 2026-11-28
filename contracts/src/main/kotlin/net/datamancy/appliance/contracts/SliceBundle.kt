package net.datamancy.appliance.contracts

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Deployment contract for the Debian 13 / amd64 appliance, not the full-selection interchange. */
@Serializable
data class SliceImage(
    val manifest: String, val id: String,
    // Read legacy bundle metadata without requiring or producing it.
    val archiveSha256: String? = null, val archiveBytes: Long? = null, val expandedBytes: Long? = null,
)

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
    val descriptors get() = if (runtimeAbi == 1) images.keys.associateWith { id ->
        SelectedService(ApplianceSelection.legacy.getValue(id), 1, emptyList())
    } else selected
    val order by lazy {
        if (runtimeAbi == 1) listOf("valkey", "caddy").filter(images::containsKey) else ApplianceSelection.order(selected)
    }

    fun encode(): ByteArray = Json.encodeToString(serializer(), this).encodeToByteArray()

    companion object {
        const val PROFILE = "p0-debian13-amd64"
        const val MANIFEST = "bundle.json"
        val SERVICES = setOf("caddy", "valkey")
        val FILES = setOf("p0-slice-caddy.container", "p0-slice-valkey.container", "Caddyfile", "valkey.conf")
        val MEMBERS = setOf(MANIFEST) + SERVICES.map { "$it.oci" }
        fun decode(bytes: ByteArray): SliceBundle =
            Json.decodeFromString(serializer(), bytes.decodeToString(throwOnInvalidSequence = true))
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
