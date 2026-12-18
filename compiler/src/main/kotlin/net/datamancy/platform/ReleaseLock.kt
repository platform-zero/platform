package net.datamancy.platform

import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** A reviewed lock is operator-supplied; the historical container inventory is never executable. */
@Serializable data class ProductSelection(val schemaVersion: Int, val status: String, val products: List<String>) {
    companion object {
        fun bundled(): ProductSelection = Json.decodeFromString(
            requireNotNull(ProductSelection::class.java.getResource("/products.json")).readText())
    }
}

object ReleaseLocks {
    private val json = Json { ignoreUnknownKeys = false }

    private val hex = "0123456789abcdef".toCharArray()

    fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "${hex[(it.toInt() and 255) shr 4]}${hex[it.toInt() and 15]}" }

}
