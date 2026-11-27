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
    internal val managedSavedProofFiles = mapOf(
        "managedSavedRestoreIntentSha256" to "managed-saved-restore.intent.json",
        "managedSavedRestoreColdSha256" to "managed-saved-restore.cold.result.json",
        "managedSavedRestoreResultSha256" to "managed-saved-restore.result.json",
        "managedSavedRestoreAuxiliarySha256" to "managed-saved-restore.auxiliary.json")
    internal const val targetIsolationPin = "targetIsolationProofSha256"
    internal const val portableCaseUrl = "portableCaseUrl"

    /** Protected completed-case or C1 owner projections, never caller-supplied. */
    internal val generatedSourceKeys = setOf("alloySourceOracleFile", "alloySourceOracleSha256",
        "alloySourceObservationFile", "alloySourceObservationSha256", "sourceNativeOracleFile",
        "sourceNativeOracleSha256", "sourceNativeObservationFile", "sourceNativeObservationSha256",
        "browserSourceOracleFile", "browserSourceOracleSha256", "browserSourceObservationFile",
        "browserSourceObservationSha256", "hulyBrowserSourceOracleFile", "hubBrowserSourceOracleFile",
        "hubBrowserSourceOracleSha256", "hubBrowserSourceObservationFile", "hubBrowserSourceObservationSha256",
        "originalSocialOracleFile", "sourceOfficeOracle",
        "ntfyOriginalOwnerFile", "ntfyOriginalOwnerSha256", "ntfyCompletedPasswordFile",
        "ntfyCompletedPasswordSha256", "ntfyCompletedTotpFile", "ntfyCompletedTotpSha256",
        "ntfyOriginalOwnerSubject", "ntfyIssuerAddress", "ntfyGatewayAddress",
        "ntfyIssuerLeafSha256", "ntfyGatewayLeafSha256", "ntfyIssuerCaSha256",
        "ntfyGatewayCaSha256", "ntfyGroupAdmissionFile", "ntfyGroupAdmissionSha256",
        "ntfyBrowserSessionFile", "ntfyBrowserSessionSha256",
        "managedSourceLaneProofFile", "managedSourceLaneProofSha256") + managedSavedProofFiles.keys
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
        val reserved = setOf("sourceInvocation", "sourceObservation", "sourceOracle", "invocation",
            "artifactDirectory", "requiredAssertions", "adapter", "adapterResult", "result", "url",
            "qualificationMode", "controlSocket", "capabilityBase64", "caseClaimSha256", "caseIntentSha256",
            targetIsolationPin, portableCaseUrl, "portableSite")
        return objectValue.mapValues { (_, value) ->
            val context = value as? JsonObject ?: throw IllegalArgumentException("Case context object required")
            require(context.keys.intersect(reserved + generatedSourceKeys).isEmpty()) { "Executor-owned case context field" }
            context
        }
    }
}
