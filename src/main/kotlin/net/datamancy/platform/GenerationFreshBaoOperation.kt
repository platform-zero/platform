package net.datamancy.platform

import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi

/** Separately sealed post-native result, NOT a field in the sealed request.
 * Written only by the same-generation stage owner after the original native
 * CID, transport issuer/leaf, initialized/unsealed readback and derived-token
 * result all agree. An intent or source declaration cannot substitute for it.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable internal data class GenerationFreshBaoNativeResult(val generation: String,
    val bundleSha256: String, val operationSha256: String, val selectedMember: String,
    val selectedProcess: String, val originalCid: String, val originalNativeStageResultSha256: String,
    val issuerCaSha256: String, val servedLeafDerSha256: String,
    val originalInit: ActivationInput, val derivedKeykeeperToken: ActivationInput,
    val initializedAndUnsealedReadback: Boolean, val scope: String = "original-install",
    @EncodeDefault(EncodeDefault.Mode.NEVER) val principalSetupSha256: String? = null) {
    fun validate(generationId: String, bundle: GenerationBundle, portable: PortableInstallContext? = null) {
        val operation = requireNotNull(bundle.request.baoBootstrapOperation).also { it.validate(generation, portable) }
        val serializer = if (operation.nativeInfrastructure) GenerationBaoInfrastructure.json
            else kotlinx.serialization.json.Json
        require(generation==generationId && bundle.request.id==generation &&
            bundleSha256==ReleaseLocks.sha256(serializer.encodeToString(
                GenerationBundle.serializer(),bundle).toByteArray()) &&
            operationSha256==ReleaseLocks.sha256(serializer.encodeToString(
                GenerationFreshBaoOperation.serializer(),operation).toByteArray()) &&
            selectedMember==bundle.members.single().member.name && selectedProcess=="bao" &&
            originalCid.matches(Regex("[a-f0-9]{64}")) &&
            listOf(originalNativeStageResultSha256,issuerCaSha256,servedLeafDerSha256,
                originalInit.sha256,derivedKeykeeperToken.sha256).all { it.matches(Regex("[a-f0-9]{64}")) } &&
            initializedAndUnsealedReadback && scope==operation.resultScope &&
            (if (operation.principalInfrastructure) principalSetupSha256?.matches(Regex("[a-f0-9]{64}")) == true
             else principalSetupSha256 == null))
    }
}

/** Pre-start declaration only. It does not assert an already-issued root or
 * scoped token, init ACK, operator share custody or an active Bao instance.
 * The original native issuer's eventual result must bind this exact authority
 * separately before any Keykeeper consumer is allowed to start.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable internal data class GenerationFreshBaoOperation(val generation: String,
    val selectedProcess: String = "bao", val endpoint: String = "https://bao:8200",
    val issuer: String = "FreshOpenBaoBootstrap.issueOriginal",
    val derivedPolicy: String = "p0v3-keykeeper",
    val phase: String = "INSTALL",
    @EncodeDefault(EncodeDefault.Mode.NEVER) val principalSetup: ActivationInput? = null) {
    val principalInfrastructure: Boolean get() = issuer == "GenerationBaoInfrastructure.installPrincipals"
    val nativeInfrastructure: Boolean get() = issuer == "GenerationBaoInfrastructure.install" || principalInfrastructure
    val resultScope: String get() = when {
        principalInfrastructure -> NativeBaoPrincipalCandidate.RECIPE
        nativeInfrastructure -> GenerationBaoInfrastructure.RECIPE
        else -> "original-install"
    }

    companion object {
        fun infrastructure(generation: String) = GenerationFreshBaoOperation(generation,
            issuer = "GenerationBaoInfrastructure.install", derivedPolicy = GenerationBaoInfrastructure.POLICY)
        fun principals(generation: String, principalSetup: ActivationInput, portable: PortableInstallContext? = null) =
            GenerationFreshBaoOperation(generation, issuer = "GenerationBaoInfrastructure.installPrincipals",
                derivedPolicy = GenerationBaoInfrastructure.POLICY, principalSetup = principalSetup).also {
                it.validate(generation, portable)
            }
    }

    fun validate(id: String, portable: PortableInstallContext? = null) {
        require(portable == null || portable.generation == id && principalInfrastructure)
        val allowed = if (portable != null) setOf(GenerationBaoPrincipalSetup.portableReviewPath(portable).toString())
        else setOf(GenerationBaoPrincipalSetup.reviewPath(id).toString(), GenerationBaoPrincipalSetup.assemblyReviewPath(id).toString())
        require(generation == id && id.matches(Regex("q-[a-f0-9]{12}")) &&
            selectedProcess == "bao" && endpoint == "https://bao:8200" &&
            phase == "INSTALL" && ((issuer == "FreshOpenBaoBootstrap.issueOriginal" &&
                derivedPolicy == "p0v3-keykeeper") || (nativeInfrastructure &&
                derivedPolicy == GenerationBaoInfrastructure.POLICY)) &&
            (if (principalInfrastructure) principalSetup?.let {
                it.path in allowed && it.sha256.matches(Regex("[a-f0-9]{64}"))
            } == true else principalSetup == null)) {
            "Fresh original OpenBao is a typed late issuer, not a preissued token"
        }
    }
}
