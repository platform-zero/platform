package net.datamancy.acceptance

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/** Explicit, per-case inputs. Never discover credentials from the process environment. */
object RunnerInputs {
    fun read(path: Path?, allowedKeys: Set<String>): Map<String, JsonObject> {
        if (path == null) return emptyMap()
        val absolute = path.toAbsolutePath().normalize()
        require(absolute == absolute.toRealPath() && Files.isRegularFile(absolute, NOFOLLOW_LINKS) &&
            Files.size(absolute) in 1..4194304 &&
            Files.getPosixFilePermissions(absolute, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------") &&
            (Files.getAttribute(absolute, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(absolute, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) { "Unsafe runner input file" }
        val objectValue = Json.parseToJsonElement(Files.readString(absolute)) as? JsonObject
            ?: throw IllegalArgumentException("Case input map required")
        require(objectValue.keys.all { it in allowedKeys }) { "Unknown case input" }
        return objectValue.mapValues { (_, value) -> value as? JsonObject
            ?: throw IllegalArgumentException("Case context object required") }
    }
}
