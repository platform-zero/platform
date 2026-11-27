package net.datamancy.appliance.contracts

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Offline interchange for rendered units, not a signed deployment authorization. */
@Serializable
data class UnitBundle(val version: Int, val lockSha256: String, val units: Map<String, String>) {
    fun checked(): UnitBundle = apply {
        require(version == 1 && lockSha256.matches(Regex("[0-9a-f]{64}")))
        require(units.isNotEmpty() && units.size <= 4096)
        require(units.all { (name, text) -> name.matches(Regex("p0v3-[a-z0-9-]+\\.(container|network|volume|timer)")) &&
            text.isNotEmpty() && text.length <= 65536 && '\u0000' !in text })
    }
    fun encode(): String = Json.encodeToString(serializer(), checked())
    companion object { fun decode(text: String): UnitBundle = Json.decodeFromString(serializer(), text).checked() }
}
