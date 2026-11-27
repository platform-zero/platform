package net.datamancy.platform

import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

/** Host-owner-only decryption boundary for a REAL original Bao encrypted
 * export. This is temporary local RESTORE authority, never offline custody or
 * an unseal/readback ACK. Caller must zero plaintext after actual target use. */
internal object GenerationBaoLocalAgeDecrypt {
    private val json = Json { ignoreUnknownKeys = false }

    fun decryptOriginal(sourceGeneration: String, ciphertext: ActivationInput,
        originalInitSha256: String, originalIssuerResultSha256: String,
        originalContext: PortableInstallContext? = null): ByteArray {
        require(originalContext == null || originalContext.generation == sourceGeneration)
        require(sourceGeneration.matches(Regex("q-[a-f0-9]{12}")) &&
            originalInitSha256.matches(Regex("[a-f0-9]{64}")) &&
            originalIssuerResultSha256.matches(Regex("[a-f0-9]{64}")))
        val recipient = OwnerRecoveryAgeIdentity.verifyLocal(sourceGeneration, originalContext)
        val sourceRoot = originalContext?.generationRoot ?: GenerationRuntime.BASE.resolve(sourceGeneration)
        val root = sourceRoot.resolve("bao-custody")
        val envelope = root.resolve("$sourceGeneration-original-init.age")
        val issuerBytes = ReleasePrivateFiles.read(root.resolve(
            "$sourceGeneration-original-issuer.result.json"), 8192)
        require(ReleaseLocks.sha256(issuerBytes) == originalIssuerResultSha256)
        val sourceBundleBytes = ReleasePrivateFiles.read(sourceRoot.resolve("bundle.json"), 4194304)
        val sourceBundle = json.decodeFromString<GenerationBundle>(sourceBundleBytes
            .decodeToString(throwOnInvalidSequence = true))
        json.decodeFromString<GenerationFreshBaoNativeResult>(issuerBytes
            .decodeToString(throwOnInvalidSequence = true)).also { native ->
            native.validate(sourceGeneration, sourceBundle, originalContext)
            require(originalContext == null || originalContext.candidateSha256 == sourceBundle.request.candidateSha256)
            require(native.originalInit.sha256 == originalInitSha256 &&
                native.bundleSha256 == ReleaseLocks.sha256(sourceBundleBytes))
        }
        val receipt = root.resolve("$sourceGeneration-original-init-export.result.json")
        val intentFile = root.resolve("$sourceGeneration-original-init-export.intent.json")
        require(ciphertext.path == envelope.toString() &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(envelope, 131073)) == ciphertext.sha256)
        val claim = json.decodeFromString<BaoEncryptedExportIntent>(
            ReleasePrivateFiles.read(intentFile, 8192).decodeToString(throwOnInvalidSequence = true))
        val result = json.decodeFromString<BaoEncryptedExportResult>(
            ReleasePrivateFiles.read(receipt, 8192).decodeToString(throwOnInvalidSequence = true))
        require(claim.generation == sourceGeneration && claim.recipientSha256 == recipient.sha256 &&
            claim.originalInitSha256 == originalInitSha256 &&
            claim.originalIssuerResultSha256 == originalIssuerResultSha256 &&
            result.intentSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(intentFile, 8192)) &&
            result.encryptedArchive == ciphertext && result.originalInitSha256 == originalInitSha256 &&
            result.originalIssuerResultSha256 == originalIssuerResultSha256 &&
            !result.operatorOfflineHandoffAcknowledged && !result.qualificationEvidence) {
            "Local owner key cannot adopt an unbound original Bao export or invent offline custody"
        }
        val age = GenerationBaoOfflineCustody.ageTool(originalContext)
        val identity = OwnerRecoveryAgeIdentity.identityPath(sourceGeneration, originalContext)
        val process = ProcessBuilder(age.toString(), "-d", "-i", identity.toString(), envelope.toString())
            .redirectError(ProcessBuilder.Redirect.DISCARD).apply {
                environment().clear(); environment()["LANG"] = "C"
                if (originalContext == null) environment()["PATH"] = "/usr/bin:/bin"
                else {
                    ReleasePrivateFiles.directory(originalContext.runRoot)
                    directory(originalContext.runRoot.toFile())
                    environment()["HOME"] = originalContext.runRoot.toString()
                    environment()["TMPDIR"] = originalContext.runRoot.toString()
                }
            }.start()
        var pending: java.util.concurrent.CompletableFuture<ByteArray>? = null
        var granted = false
        try {
            process.outputStream.close()
            val observed = java.util.concurrent.CompletableFuture.supplyAsync {
                process.inputStream.use { it.readNBytes(65537) }
            }
            pending = observed
            require(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) {
                "Original local age decryption failed; no target unseal ACK"
            }
            val bytes = observed.get(5,TimeUnit.SECONDS)
            if (bytes.size !in 128..65536 || ReleaseLocks.sha256(bytes) != originalInitSha256) {
                bytes.fill(0)
                error("Original local age decryption/refingerprint refused; no target unseal ACK")
            }
            granted = true
            return bytes
        } finally {
            if (!granted) pending?.thenAccept { it.fill(0) }
            if (process.isAlive) process.destroyForcibly().waitFor(5,TimeUnit.SECONDS)
        }
    }
}
