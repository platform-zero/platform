package net.datamancy.platform

import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import kotlinx.serialization.Serializable

/** Layout-only preflight for the existing signed-publication contract. No directory is created,
 * no request or key is read, and no custody or signature can be proved by this scan. */
internal object QualificationPublicationLayout {
    private val project = Path.of("/mnt/media/p0-v3")
    val registry: Path = project.resolve("release-artifacts")
    val trust: Path = project.resolve("release-trust/qualification-producer-ed25519.pub")
    private val digest = Regex("[a-f0-9]{64}")

    @Serializable data class Check(val role: String, val path: String, val state: String)
    @Serializable data class Report(val schemaVersion: Int = 1, val scope: String = "METADATA_ONLY",
        val layoutReady: Boolean, val checks: List<Check>, val signatureVerified: Boolean = false,
        val artifactsPublished: Boolean = false, val qualificationEvidenceProduced: Boolean = false)

    private fun state(path: Path, owner: Long, mode: Int?, directory: Boolean, maximum: Long): String = try {
        val attrs = Files.readAttributes(path, "unix:uid,mode,nlink,size,isRegularFile,isDirectory", NOFOLLOW_LINKS)
        when {
            !path.isAbsolute || path.normalize() != path || path.toRealPath() != path -> "NONCANONICAL"
            attrs[if (directory) "isDirectory" else "isRegularFile"] != true -> "WRONG_TYPE"
            (attrs.getValue("uid") as Number).toLong() != owner -> "WRONG_OWNER"
            mode != null && (attrs.getValue("mode") as Number).toInt().and(4095) != mode -> "WRONG_MODE"
            !directory && (attrs.getValue("nlink") as Number).toLong() != 1L -> "LINK_COUNT"
            !directory && (attrs.getValue("size") as Number).toLong() !in 1..maximum -> "INVALID_SIZE"
            else -> "PRESENT"
        }
    } catch (_: NoSuchFileException) { "MISSING" }
    catch (_: AccessDeniedException) { "NOT_OBSERVABLE" }
    catch (_: java.io.IOException) { "UNVERIFIED" }
    catch (_: SecurityException) { "NOT_OBSERVABLE" }

    internal fun requireDirectory(path: Path, mode: Int?, owner: Long = 0L) {
        require(state(path, owner, mode, directory = true, maximum = 0) == "PRESENT") {
            "Signed qualification publication directory custody refused"
        }
    }
    internal fun registryFile(root: Path, sha256: String): Path {
        require(digest.matches(sha256)) { "Qualification registry requires an exact closure digest" }
        return root.resolve("$sha256.json")
    }
    fun inspect(): Report = inspectAt(project, 0L)

    internal fun inspectAt(base: Path, owner: Long): Report {
        val rows = mutableListOf<Check>()
        fun check(role: String, path: Path, mode: Int?, directory: Boolean, maximum: Long = 0L,
            initializable: Boolean = false): String {
            val state = state(path, owner, mode, directory, maximum).let {
                if (it == "MISSING" && initializable) "AUTHORIZED_CREATE_REQUIRED" else it
            }
            rows += Check(role, path.toString(), state)
            return state
        }
        val parent = check("registry-parent", base, null, true)
        check("registry", base.resolve("release-artifacts"), 493, true, initializable = parent == "PRESENT")
        val trust = base.resolve("release-trust")
        check("reviewed-anchor-directory", trust, 493, true)
        check("reviewed-anchor-file", trust.resolve("qualification-producer-ed25519.pub"), 420, false, 4096)
        val request = base.resolve("qualification-publication")
        check("fixed-wrapper-request-directory", request, 448, true)
        check("fixed-wrapper-request-file", request.resolve("artifacts.request.json"), 384, false, 65536)
        return Report(layoutReady = rows.all { it.state in setOf("PRESENT", "AUTHORIZED_CREATE_REQUIRED") }, checks = rows)
    }
}
