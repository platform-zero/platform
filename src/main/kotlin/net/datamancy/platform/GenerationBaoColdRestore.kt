package net.datamancy.platform

import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpClient
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.*

/** Operator-supplied, private and target-scoped offline share handoff. These
 * exact two shares must originate from the independent owner; the controller
 * never silently falls back to source-local original init/root material. */
@Serializable internal data class BaoRestoreOperatorGrant(val generation: String, val originalGeneration: String,
    val originalInitSha256: String, val encryptedOwnerExportSha256: String,
    val offlineOwnerReceipt: ActivationInput, val shares: List<String>)
@Serializable internal data class BaoLocalAgeGrantPlan(val sourceGeneration: String,
    val targetGeneration: String, val snapshotSha256: String, val ciphertext: ActivationInput,
    val originalInitSha256: String, val localAgeIdentitySha256: String,
    val recipientSha256: String, val originalIssuerResultSha256: String)
@Serializable internal data class BaoLocalAgeDecryptResult(val schemaVersion: Int = 1,
    val qualificationScope: String = "LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE",
    val sourceGeneration: String, val targetGeneration: String, val snapshotSha256: String,
    val encryptedArchiveSha256: String, val originalInitSha256: String,
    val decryptedOriginalInitSha256: String, val localAgeIdentitySha256: String,
    val recipientSha256: String, val originalIssuerResultSha256: String,
    val nativeDecryptionVerified: Boolean = true, val independentOffsiteCustodyVerified: Boolean = false)
@Serializable internal data class BaoRestoredUnsealResult(val generation: String,val bundleSha256: String,
    val originalIssuerResultSha256: String,val localAgePlanSha256: String,val originalBaoCid: String,
    val originalBaoStartSha256: String,val effectiveCaSha256: String,val servedLeafDerSha256: String,
    val result: String = "initialized-unsealed-original-raft")
@Serializable internal data class BaoInfraRestoreOwnerIntent(val target: BaoInfraTarget,
    val recovery: BaoInfraRecovery, val ownerPid: Long)
@Serializable internal data class PortableBaoReopenIntent(val episode: PortableOwnerEpisode, val target: BaoInfraTarget,
    val sourceGeneration: String, val originalIssuerSha256: String, val originalInitSha256: String,
    val originalProofSha256: String, val ciphertext: ActivationInput, val clusterId: String)
@Serializable internal data class PortableBaoReopenResult(val intentSha256: String, val target: BaoInfraTarget,
    val clusterId: String, val thresholdProgress: List<Int>, val retiredRootStatus: Int)

internal object GenerationBaoColdRestore {
    private val json=Json { encodeDefaults=true;ignoreUnknownKeys=false }
    private fun data(path: Path,max: Int=65536)=ReleasePrivateFiles.read(path,max)
    private fun context(bundle: GenerationBundle) = bundle.request.portable?.let(PortableInstallContract::reopen)
    private fun original(portable: PortableInstallContext?, generation: String) =
        portable?.let { PortablePrivateRoutes.originalContext(it,generation) }
    private fun generationRoot(id: String, portable: PortableInstallContext?) =
        portable?.generationRoot ?: GenerationRuntime.BASE.resolve(id)
    private fun scope(bundle:GenerationBundle,expected:String,portable: PortableInstallContext? = context(bundle)):
        Triple<GenerationPin,Path,GenerationFreshBaoNativeResult> {
        PortablePrivateRoutes.requireContext(bundle,portable)
        val root=generationRoot(bundle.request.id,portable)
        require(bundle.ownership==null && bundle.recoverySourceKopia!=null &&
            bundle.request.baoBootstrapOperation==null && bundle.members.size==1 &&
            ReleaseLocks.sha256(data(root.resolve("bundle.json"),4194304))==expected)
        val source=requireNotNull(bundle.request.recoveredBaoOriginal)
        val snapshot=requireNotNull(bundle.recoverySourceKopia).also(KopiaGenerationStore::validate)
        val sourceContext = original(portable,snapshot.generation)
        val sourceRoot = generationRoot(snapshot.generation,sourceContext)
        val issuerPath = sourceRoot.resolve("bao-custody/${snapshot.generation}-original-issuer.result.json")
        require(source.path == issuerPath.toString())
        val raw=data(issuerPath,8192)
        require(ReleaseLocks.sha256(raw)==source.sha256)
        val issuer=json.decodeFromString<GenerationFreshBaoNativeResult>(raw.decodeToString(throwOnInvalidSequence=true))
        val sourceBundle=json.decodeFromString<GenerationBundle>(data(sourceRoot.resolve("bundle.json"),4194304)
            .decodeToString(throwOnInvalidSequence=true))
        PortablePrivateRoutes.requireContext(sourceBundle,sourceContext)
        issuer.validate(snapshot.generation,sourceBundle,sourceContext)
        require(snapshot.bundleSha256==issuer.bundleSha256 &&
            (portable == null || issuer.scope == NativeBaoPrincipalCandidate.RECIPE))
        val pin=bundle.members.single()
        if (GenerationBaoInfrastructure.supportedScope(issuer.scope)) {
            GenerationBaoInfrastructure.requireMember(pin,"RESTORE",issuer.scope)
            require(bundle.request.id != issuer.generation && bundle.recoverySourceArchiveSha256 == null &&
                expected == ReleaseLocks.sha256(json.encodeToString(bundle).encodeToByteArray()) &&
                GenerationFreshBaoStage.verifyNative(sourceBundle,snapshot.bundleSha256,verifyPrivateInputs=false,portable=sourceContext) == issuer)
        } else require(pin.spec.processes.single { it.id=="keeper" }.lateEnvironmentFile=="keeper-bao-late.env")
        return Triple(pin,root,issuer)
    }
    /** Owner-locked metadata preflight only; plaintext appears later INSIDE the
     * bounded child after a durable target intent. No manual share or offsite ACK. */
    private fun localPlan(bundle:GenerationBundle,issuer:GenerationFreshBaoNativeResult): BaoLocalAgeGrantPlan {
        val target=bundle.request.id
        val source=issuer.generation
        val sourceContext=original(context(bundle),source)
        val exportRoot=generationRoot(source,sourceContext).resolve("bao-custody")
        val export=json.decodeFromString<BaoEncryptedExportResult>(data(exportRoot.resolve(
            "$source-original-init-export.result.json"),8192).decodeToString(throwOnInvalidSequence=true))
        val recipient=OwnerRecoveryAgeIdentity.verifyLocal(source,sourceContext)
        val localBinding=data(OwnerRecoveryAgeIdentity.identityPath(source,sourceContext).resolveSibling("binding.json"),8192)
        val localIdentity=json.decodeFromString<OwnerRecoveryIdentityBinding>(localBinding
            .decodeToString(throwOnInvalidSequence=true))
        require(export.originalInitSha256==issuer.originalInit.sha256 &&
            export.originalIssuerResultSha256==bundle.request.recoveredBaoOriginal?.sha256 &&
            export.encryptedArchive.path==exportRoot.resolve("$source-original-init.age").toString() &&
            ReleaseLocks.sha256(data(Path.of(export.encryptedArchive.path),131072))==export.encryptedArchive.sha256 &&
            localIdentity.generation==source && localIdentity.recipientSha256==recipient.sha256 &&
            !export.operatorOfflineHandoffAcknowledged && !export.qualificationEvidence)
        val snapshot=KopiaGenerationStore.receiptHash(requireNotNull(bundle.recoverySourceKopia))
        return BaoLocalAgeGrantPlan(source,target,snapshot,export.encryptedArchive,
            issuer.originalInit.sha256,localIdentity.identitySha256,recipient.sha256,
            requireNotNull(bundle.request.recoveredBaoOriginal).sha256)
    }
    private fun firstRecoveredEpisode(portable: PortableInstallContext, expected: String): PortableOwnerEpisodes.Entry =
        PortableOwnerEpisodes.list(portable.generationRoot).first().also {
            require(it.episode.ordinal == 1 && it.episode.recovered && it.episode.binding == portable.binding &&
                it.episode.bundleSha256 == expected)
        }

    // The immutable first RESTORE proof is not rewritten during a later episode.
    // Before unseal, additionally require the first episode to be current and serving.
    private fun firstRestoredStart(bundle: GenerationBundle, pin: GenerationPin, root: Path, expected: String,
        portable: PortableInstallContext?, live: Boolean = false,
        requireOriginalOwner: Boolean = true): Pair<QuadletMemberStart,ByteArray> {
        val first = portable?.let { firstRecoveredEpisode(it,expected) }
        val effects = first?.effects(root) ?: root
        val bytes = data(effects.resolve("quadlet-member-${pin.spec.name}-bao.result.json"),8192)
        val start = json.decodeFromString<QuadletMemberStart>(bytes.decodeToString(throwOnInvalidSequence = true))
        require(start.process == "bao" && start.bundleSha256 == expected && start.status.state == "running")
        if (portable != null && live) {
            require(PortableOwnerEpisodes.current(root) == first) { "First recovered Bao unseal cannot run during restart" }
            if (!requireOriginalOwner) require(ProcessHandle.current().parent().orElseThrow().pid() ==
                requireNotNull(first).episode.ownerPid) { "Foreign Bao restore child" }
            val observed = PortableRouteOwnerProof(PortableHostRuntime.from(portable),bundle,expected)
                .requireServing("bao",requireOriginalOwner)
            require(observed.start == start && observed.startBytes.contentEquals(bytes) &&
                PortableOwnerEpisodes.current(root) == first)
        }
        return start to bytes
    }

    private data class InfrastructureSource(val proof: BaoInfraProof, val recovery: BaoInfraRecovery,
        val age: BaoLocalAgeDecryptResult)
    private fun infrastructureSource(root: Path, pin: GenerationPin, plan: BaoLocalAgeGrantPlan): InfrastructureSource {
        val portable = pin.spec.fragmentBinding?.portable?.let(PortableInstallContract::reopen)
        val sourceRoot = generationRoot(plan.sourceGeneration,original(portable,plan.sourceGeneration))
        val raw = data(GenerationBaoInfrastructure.proofPath(sourceRoot,plan.sourceGeneration),8192)
        val source = json.decodeFromString<BaoInfraProof>(raw.decodeToString())
        require(raw.contentEquals(json.encodeToString(source).encodeToByteArray()) &&
            source.target.generation == plan.sourceGeneration && source.originalInitSha256 == plan.originalInitSha256)
        val snapshot = json.decodeFromString<KopiaSnapshotReceipt>(data(root.resolve("recovery.source.json"),8192).decodeToString())
        KopiaGenerationStore.validate(snapshot)
        require(KopiaGenerationStore.receiptHash(snapshot) == plan.snapshotSha256 &&
            snapshot.generation == source.target.generation && snapshot.bundleSha256 == source.target.bundleSha256)
        val importIntent = json.decodeFromString<Map<String,String>>(data(root.resolve("import.intent.json"),8192).decodeToString())
        val importedRelease = json.decodeFromString<GenerationOutcome>(data(root.resolve("import.result.json"),65536).decodeToString())
        val verification = importIntent.getValue("verificationId")
        val targetBundle = ReleaseLocks.sha256(data(root.resolve("bundle.json"),4194304))
        require(verification.matches(Regex("ver-[a-f0-9]{12}")) && importIntent["action"] == "quadlet-cold-import-v1" &&
            importIntent["source"] == snapshot.generation && importIntent["sourceBundleSha256"] == snapshot.bundleSha256 &&
            importIntent["targetBundleSha256"] == targetBundle && importIntent["snapshotId"] == snapshot.snapshotId &&
            importIntent["captureId"] == snapshot.id && importedRelease.action == "restore-import" &&
            importedRelease.passed && importedRelease.failureType == null && importedRelease.bundleSha256 == targetBundle &&
            importedRelease.fences.keys == setOf(pin.spec.name))
        val fenceId = importedRelease.fences.getValue(pin.spec.name)
        if (portable == null) {
            val released = json.decodeFromString<Map<String,String>>(data(root.resolve("quadlet-import-release.result.json"),8192).decodeToString())
            require(released == mapOf("bundleSha256" to targetBundle,"released" to "true","fenceId" to fenceId))
        } else {
            val first = firstRecoveredEpisode(portable,targetBundle)
            val expectedFence = PortableOwnerEpisodes.read<MaintenanceFence>(first.directory.resolve("restore-fence-release.intent.json"),8192)
            val importedFence = json.decodeFromString<MaintenanceFence>(data(root.resolve("quadlet-import-fence.result.json"),8192).decodeToString())
            val released = PortableOwnerEpisodes.read<String>(first.directory.resolve("restore-fence-release.result.json"),8192)
            require(expectedFence == importedFence && expectedFence.id == fenceId && released == fenceId &&
                expectedFence.fingerprint == pin.runtimeFingerprint && expectedFence.reason == "restore" && expectedFence.stageTarget == null)
        }
        val volume = pin.spec.processes.single { it.id == "bao" }.volumes.single { it.target == "/bao/data" }.volume
        val manifestPath = sourceRoot.resolve("kopia-verifications/$verification/recovered/manifest.json")
        RecoveryCapsule.guard(manifestPath,1048576)
        val manifestRaw = Files.newInputStream(manifestPath,NOFOLLOW_LINKS).use { it.readNBytes(1048577) }
        require(manifestRaw.size <= 1048576 && ReleaseLocks.sha256(manifestRaw) == snapshot.manifestSha256)
        val manifest = json.decodeFromString<CapsuleManifest>(manifestRaw.decodeToString())
        if (portable != null) QuadletColdEvidence.requireOriginalBao(manifest,
            requireNotNull(original(portable,plan.sourceGeneration)),snapshot.bundleSha256)
        val archive = "${source.target.member}/volumes/$volume.tar"
        val archiveHash = manifest.volumes.singleOrNull { it.name == archive }?.sha256
            ?: manifest.files.single { it.name == archive }.sha256
        val volumeRaw = data(root.resolve("quadlet-import-$volume.result.json"),8192)
        val imported = json.decodeFromString<QuadletColdImportVolumeResult>(volumeRaw.decodeToString())
        val list = json.decodeFromString<List<QuadletColdImportVolumeResult>>(data(root.resolve(
            "quadlet-import-member.result.json"),65536).decodeToString())
        require(list.single { it.volume == volume } == imported && imported.schemaVersion == 1 &&
            imported.member == pin.spec.name && imported.fingerprint == pin.runtimeFingerprint && imported.entries > 0 &&
            imported.originalArchiveSha256 == archiveHash &&
            imported.intentSha256 == ReleaseLocks.sha256(data(root.resolve("quadlet-import-$volume.intent.json"),8192)) &&
            listOf(imported.originalArchiveSha256,imported.nativeReadbackSha256).all { it.matches(Regex("[a-f0-9]{64}")) })
        val age = BaoLocalAgeDecryptResult(sourceGeneration=plan.sourceGeneration,
            targetGeneration=plan.targetGeneration,snapshotSha256=plan.snapshotSha256,
            encryptedArchiveSha256=plan.ciphertext.sha256,originalInitSha256=plan.originalInitSha256,
            decryptedOriginalInitSha256=plan.originalInitSha256,localAgeIdentitySha256=plan.localAgeIdentitySha256,
            recipientSha256=plan.recipientSha256,originalIssuerResultSha256=plan.originalIssuerResultSha256)
        return InfrastructureSource(source,BaoInfraRecovery(ReleaseLocks.sha256(raw),plan.originalIssuerResultSha256,
            plan.snapshotSha256,imported.originalArchiveSha256,ReleaseLocks.sha256(volumeRaw),
            ReleaseLocks.sha256(json.encodeToString(plan).encodeToByteArray()),
            ReleaseLocks.sha256(json.encodeToString(age).encodeToByteArray())),age)
    }
    fun startAfterImportedBao(bundle:GenerationBundle,expected:String,controller:Path) {
        val portable=context(bundle)
        val (pin,root,issuer)=scope(bundle,expected,portable)
        val (start,startBytes) = firstRestoredStart(bundle,pin,root,expected,portable,live = true)
        val modern = GenerationBaoInfrastructure.supportedScope(issuer.scope)
        val agePlan=localPlan(bundle,issuer)
        val planBytes=json.encodeToString(agePlan).toByteArray()
        val ip=GenerationFreshBaoStage.address(pin,start.containerId,portable)
        val custody=root.resolve("bao-custody")
        if (modern && !Files.exists(custody,NOFOLLOW_LINKS)) {
            ReleasePrivateFiles.directory(root)
            Files.createDirectory(custody,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(root)
        }
        val hosts=custody.resolve("${bundle.request.id}-restore-bao.hosts")
        val intent=custody.resolve("${bundle.request.id}-restore-transport.intent.json")
        val result=custody.resolve("${bundle.request.id}-restore-unseal.result.json")
        val localIntent=custody.resolve("${bundle.request.id}-local-age-decrypt.intent.json")
        val localResult=custody.resolve("${bundle.request.id}-local-age-decrypt.result.json")
        val ownerIntent = custody.resolve("${bundle.request.id}-infra-restore-owner.intent.json")
        val proofPath = GenerationBaoInfrastructure.proofPath(root,bundle.request.id)
        require(listOf(hosts,intent,result,localIntent,localResult,ownerIntent,proofPath).none { Files.exists(it,NOFOLLOW_LINKS) }) {
            "Isolated Bao target attempt already exists; do not replay"
        }
        val memberRoot=portable?.memberRoot ?: PrivateDeployment.BASE.resolve(pin.spec.name)
        val ca=data(memberRoot.resolve("bao-ca.pem"))
        val leaf=data(memberRoot.resolve("bao-web.pem"))
        require(ReleaseLocks.sha256(ca)==pin.inputHashes.getValue("bao-ca.pem") &&
            ReleaseLocks.sha256(leaf)==pin.inputHashes.getValue("bao-web.pem"))
        val cert=java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(leaf.inputStream())
        val leafSha=ReleaseLocks.sha256(cert.encoded)
        val planned=BaoRestoredUnsealResult(bundle.request.id,expected,bundle.request.recoveredBaoOriginal!!.sha256,
            ReleaseLocks.sha256(planBytes),start.containerId,ReleaseLocks.sha256(startBytes),
            pin.inputHashes.getValue("bao-ca.pem"),leafSha)
        val command=GenerationFreshBaoStage.issuerChild(controller,requireNotNull(pin.spec.fragmentBinding?.controllerSha256),
            "generation-restored-bao-unseal",bundle.request.id,expected,portable)
        if (modern) {
            val original = infrastructureSource(root,pin,agePlan)
            val target = GenerationBaoInfrastructure.target(pin,bundle.request.id,expected,start,startBytes,
                ip,planned.effectiveCaSha256,leafSha)
            val expectation = original.proof.copy(target=target, phase="RESTORE", bootInitialized=true,
                rootRevokeStatus=null,recovery=original.recovery)
            GenerationBaoInfrastructure.validate(expectation,target,original.proof)
            ReleasePrivateFiles.save(ownerIntent,json.encodeToString(BaoInfraRestoreOwnerIntent(
                target,original.recovery,ProcessHandle.current().pid())).encodeToByteArray())
        }
        ReleasePrivateFiles.save(localIntent,planBytes)
        ReleasePrivateFiles.save(intent,json.encodeToString(planned).toByteArray())
        ReleasePrivateFiles.save(hosts,"$ip bao\n".toByteArray())
        val child=command.also {
                it.environment()["JAVA_TOOL_OPTIONS"]="-Djdk.net.hosts.file=$hosts"
                it.redirectError(ProcessBuilder.Redirect.DISCARD)
                it.redirectOutput(ProcessBuilder.Redirect.DISCARD)
            }.start()
        try { require(child.waitFor(90,TimeUnit.SECONDS) && child.exitValue()==0) {
            "Restored Bao unseal has uncertain original effect; preserve intent and never replay"
        } } finally { if(child.isAlive) child.destroyForcibly() }
        require(data(result,8192).contentEquals(json.encodeToString(planned).toByteArray()) &&
            verifyLocalAge(bundle,expected,agePlan) &&
            GenerationFreshBaoStage.address(pin,start.containerId,portable)==ip)
        if (modern) {
            if (portable != null) {
                val (after, afterBytes) = firstRestoredStart(bundle,pin,root,expected,portable,live = true)
                require(after == start && afterBytes.contentEquals(startBytes))
            }
            verifyInfrastructure(bundle,expected)
            return // no legacy serving env; no issuer or credential mutation on recovery
        }
        val token=data(Path.of(issuer.derivedKeykeeperToken.path),8192)
        require(ReleaseLocks.sha256(token)==issuer.derivedKeykeeperToken.sha256)
        val value=token.decodeToString(throwOnInvalidSequence=true).trimEnd('\n')
        require(value.length in 16..4096 && value.matches(Regex("[A-Za-z0-9._~+/-]+")))
        val env="KEYKEEPER_BAO_TOKEN=$value\n".toByteArray()
        val late=PrivateDeployment.BASE.resolve(pin.spec.name).resolve("keeper-bao-late.env")
        val bound=custody.resolve("${bundle.request.id}-keeper-late.result.json")
        require(!Files.exists(late,NOFOLLOW_LINKS) && !Files.exists(bound,NOFOLLOW_LINKS))
        ReleasePrivateFiles.save(late,env)
        ReleasePrivateFiles.save(bound,json.encodeToString(LateKeeperCredentialResult(bundle.request.id,expected,
            bundle.request.recoveredBaoOriginal.sha256,issuer.derivedKeykeeperToken.sha256,
            ReleaseLocks.sha256(env),"isolated-restore")).toByteArray())
        env.fill(0);token.fill(0)
        requireLate(bundle,expected)
    }
    private fun reopenPlan(bundle: GenerationBundle, expected: String, portable: PortableInstallContext,
        requireOriginalOwner: Boolean): Pair<java.nio.file.Path,PortableBaoReopenIntent> {
        PortablePrivateRoutes.requireContext(bundle,portable)
        val root = portable.generationRoot
        val entry = PortableOwnerEpisodes.current(root)
        require(entry.episode.ordinal > 1 && entry.episode.predecessor != null)
        val pin = bundle.members.single()
        val observed = PortableRouteOwnerProof(PortableHostRuntime.from(portable),bundle,expected)
            .requireServing("bao",requireOriginalOwner)
        val snapshot = bundle.recoverySourceKopia
        val sourceContext = if (snapshot == null) portable else PortablePrivateRoutes.originalContext(portable,snapshot.generation)
        val sourceRoot = sourceContext.generationRoot
        val sourceBundle = if (snapshot == null) bundle else json.decodeFromString<GenerationBundle>(
            data(sourceRoot.resolve("bundle.json"),4194304).decodeToString(throwOnInvalidSequence = true))
        val sourceExpected = snapshot?.bundleSha256 ?: expected
        val native = GenerationFreshBaoStage.verifyNative(sourceBundle,sourceExpected,verifyPrivateInputs=false,portable=sourceContext)
        require(native.scope == NativeBaoPrincipalCandidate.RECIPE && sourceBundle.request.id == sourceContext.generation)
        GenerationFreshBaoStage.verifyInfrastructureExport(sourceBundle,native,sourceContext)
        val id = sourceContext.generation
        val custody = sourceRoot.resolve("bao-custody")
        val sourceProofRaw = data(GenerationBaoInfrastructure.proofPath(sourceRoot,id),8192)
        val original = json.decodeFromString<BaoInfraProof>(sourceProofRaw.decodeToString(throwOnInvalidSequence = true))
        val first = if (snapshot == null) original else verifyInfrastructure(bundle,expected).first
        val exporter = json.decodeFromString<BaoEncryptedExportResult>(data(custody.resolve("$id-original-init-export.result.json"),8192)
            .decodeToString(throwOnInvalidSequence = true))
        val ca = pin.inputHashes.getValue("bao-ca.pem")
        val leaf = data(portable.memberRoot.resolve("bao-web.pem"),65536)
        require(ReleaseLocks.sha256(leaf) == pin.inputHashes.getValue("bao-web.pem") &&
            ReleaseLocks.sha256(data(portable.memberRoot.resolve("bao-ca.pem"),65536)) == ca)
        val cert = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(leaf.inputStream())
        val leafSha = ReleaseLocks.sha256(cert.encoded)
        val ip = GenerationFreshBaoStage.address(pin,observed.launch.containerId,portable)
        val target = GenerationBaoInfrastructure.target(pin,portable.generation,expected,observed.start,observed.startBytes,ip,ca,leafSha)
        require(target.cid != first.target.cid && first.clusterId == original.clusterId &&
            target.caSha256 == first.target.caSha256 && target.leafSha256 == first.target.leafSha256)
        return entry.directory to PortableBaoReopenIntent(entry.episode,target,id,exporter.originalIssuerResultSha256,
            native.originalInit.sha256,ReleaseLocks.sha256(sourceProofRaw),exporter.encryptedArchive,original.clusterId)
    }

    /** Ordinary restart: do not initialize, reissue grants, renew any token or rewrite the first proof. */
    fun reopenPortableBao(bundle: GenerationBundle, expected: String, controller: Path, context: PortableInstallContext) {
        val (root,plan) = reopenPlan(bundle,expected,context,true)
        val raw = json.encodeToString(plan).encodeToByteArray()
        val hosts = root.resolve("bao-reopen.hosts")
        require(listOf("bao-reopen.hosts","bao-reopen.intent.json","bao-reopen.attempt.json","bao-reopen.result.json")
            .none { Files.exists(root.resolve(it),NOFOLLOW_LINKS) }) { "Portable Bao restart already attempted" }
        ReleasePrivateFiles.save(root.resolve("bao-reopen.intent.json"),raw)
        ReleasePrivateFiles.save(hosts,"${plan.target.webIPv4} bao\n".encodeToByteArray())
        val pin = bundle.members.single()
        val child = GenerationFreshBaoStage.issuerChild(controller,requireNotNull(pin.spec.fragmentBinding?.controllerSha256),
            "generation-portable-bao-reopen-in-child",context.generation,expected,context).apply {
            environment()["JAVA_TOOL_OPTIONS"] = "-Djdk.net.hosts.file=$hosts"
            redirectOutput(ProcessBuilder.Redirect.DISCARD)
            redirectError(ProcessBuilder.Redirect.DISCARD)
        }.start()
        try {
            require(child.waitFor(120,TimeUnit.SECONDS) && child.exitValue() == 0) {
                "Portable Bao restart has no original unseal ACK; retain the attempt"
            }
        } finally { if (child.isAlive) child.destroyForcibly() }
        val result = json.decodeFromString<PortableBaoReopenResult>(data(root.resolve("bao-reopen.result.json"),8192)
            .decodeToString(throwOnInvalidSequence = true))
        require(result == reopenResult(plan,ReleaseLocks.sha256(raw)) && reopenPlan(bundle,expected,context,true).second == plan)
    }

    private fun reopenResult(intent: PortableBaoReopenIntent,digest: String) =
        PortableBaoReopenResult(digest,intent.target,intent.clusterId,listOf(1),403)

    fun reopenPortableBaoInChild(context: PortableInstallContext, expected: String) {
        val bundle = json.decodeFromString<GenerationBundle>(data(context.generationRoot.resolve("bundle.json"),4194304)
            .decodeToString(throwOnInvalidSequence = true))
        val (root,plan) = reopenPlan(bundle,expected,context,false)
        require(ProcessHandle.current().parent().orElseThrow().pid() == plan.episode.ownerPid) { "Foreign Bao restart child" }
        val raw = data(root.resolve("bao-reopen.intent.json"),16384)
        val hosts = root.resolve("bao-reopen.hosts")
        require(raw.contentEquals(json.encodeToString(plan).encodeToByteArray()) &&
            System.getProperty("jdk.net.hosts.file") == hosts.toString() &&
            data(hosts,256).contentEquals("${plan.target.webIPv4} bao\n".encodeToByteArray()) &&
            !Files.exists(root.resolve("bao-reopen.result.json"),NOFOLLOW_LINKS))
        val sourceContext = if (plan.sourceGeneration == context.generation) context
            else PortablePrivateRoutes.originalContext(context,plan.sourceGeneration)
        val client = GenerationFreshBaoStage.pinnedClient(bundle.members.single(),plan.target.caSha256,plan.target.leafSha256,
            plan.target.webIPv4,context)
        ReleasePrivateFiles.save(root.resolve("bao-reopen.attempt.json"),raw)
        val plaintext = GenerationBaoLocalAgeDecrypt.decryptOriginal(plan.sourceGeneration,plan.ciphertext,
            plan.originalInitSha256,plan.originalIssuerSha256,sourceContext)
        try {
            proveReopened(GenerationBaoInfrastructure.transport(client),plan.clusterId,plaintext,
                mark = { step -> ReleasePrivateFiles.save(root.resolve("bao-reopen-unseal-$step.intent.json"),raw) })
        } catch (_: Exception) {
            error("Portable Bao restart did not acknowledge original state; retain the attempt")
        } finally { plaintext.fill(0) }
        require(reopenPlan(bundle,expected,context,false).second == plan)
        ReleasePrivateFiles.save(root.resolve("bao-reopen.result.json"),json.encodeToString(reopenResult(plan,
            ReleaseLocks.sha256(raw))).encodeToByteArray())
    }

    internal fun proveReopened(api: GenerationBaoInfrastructure.Exchange, clusterId: String,
        originalInit: ByteArray, mark: (Int) -> Unit) {
        fun read(path: String) = api.call("GET",path,null,null).also { require(it.status == 200) }.objectBody()
        fun seal(json: JsonObject, sealed: Boolean, progress: Int) {
            require(json.getValue("initialized") == JsonPrimitive(true) && json.getValue("sealed") == JsonPrimitive(sealed) &&
                json.getValue("progress") == JsonPrimitive(progress) && json.getValue("t") == JsonPrimitive(2) &&
                json.getValue("n") == JsonPrimitive(3))
        }
        require(read("sys/init").getValue("initialized") == JsonPrimitive(true))
        val boot = read("sys/seal-status")
        seal(boot,true,0)
        require(boot["type"] == JsonPrimitive("shamir") && boot["storage_type"] == JsonPrimitive("raft"))
        val init = json.parseToJsonElement(originalInit.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val shares = init.getValue("keys_base64").jsonArray.map { it.jsonPrimitive.content }
        val retired = init.getValue("root_token").jsonPrimitive.content
        require(shares.size == 3 && shares.toSet().size == 3 && shares.all { it.matches(Regex("[A-Za-z0-9+/=]{16,1024}")) } &&
            retired.matches(Regex("[A-Za-z0-9._~+/-]{1,4096}")))
        for (index in 0..1) {
            mark(index + 1)
            val response = api.call("PUT","sys/unseal",buildJsonObject { put("key",shares[index]) },null)
            require(response.status == 200)
            val body = response.objectBody()
            require(body.getValue("sealed") == JsonPrimitive(index == 0))
            if (index == 0) require(body.getValue("progress") == JsonPrimitive(1) &&
                body.getValue("t") == JsonPrimitive(2) && body.getValue("n") == JsonPrimitive(3))
        }
        val serving = read("sys/seal-status")
        seal(serving,false,0)
        require(serving["type"] == JsonPrimitive("shamir") && serving["storage_type"] == JsonPrimitive("raft") &&
            serving["cluster_id"] == JsonPrimitive(clusterId))
        require(api.call("GET","auth/token/lookup-self",null,retired).status == 403)
    }

    fun unsealInChild(generation:String,expected:String,portable: PortableInstallContext? = null) {
        require(portable == null || portable.generation == generation)
        val root=generationRoot(generation,portable)
        val bundle=json.decodeFromString<GenerationBundle>(data(root.resolve("bundle.json"),4194304)
            .decodeToString(throwOnInvalidSequence=true))
        val (pin,_,issuer)=scope(bundle,expected,portable)
        val planned=json.decodeFromString<BaoRestoredUnsealResult>(data(root.resolve("bao-custody")
            .resolve("$generation-restore-transport.intent.json"),8192).decodeToString(throwOnInvalidSequence=true))
        val (start,startRaw) = firstRestoredStart(bundle,pin,root,expected,portable,live = true,requireOriginalOwner = false)
        val localPlan=localPlan(bundle,issuer)
        val originalContext=original(portable,localPlan.sourceGeneration)
        val planBytes=data(root.resolve("bao-custody/$generation-local-age-decrypt.intent.json"),8192)
        require(planBytes.contentEquals(json.encodeToString(localPlan).toByteArray()) &&
            planned.generation==generation && planned.bundleSha256==expected &&
            planned.localAgePlanSha256==ReleaseLocks.sha256(planBytes) &&
            planned.originalIssuerResultSha256==bundle.request.recoveredBaoOriginal!!.sha256 &&
            planned.originalBaoCid==start.containerId && planned.originalBaoStartSha256==ReleaseLocks.sha256(startRaw))
        val ip=GenerationFreshBaoStage.address(pin,planned.originalBaoCid,portable)
        require(System.getProperty("jdk.net.hosts.file")==root.resolve("bao-custody")
            .resolve("$generation-restore-bao.hosts").toString() && data(root.resolve("bao-custody")
            .resolve("$generation-restore-bao.hosts"),256).contentEquals("$ip bao\n".toByteArray()))
        val client=GenerationFreshBaoStage.pinnedClient(pin,planned.effectiveCaSha256,
            planned.servedLeafDerSha256,ip,portable)
        fun call(method:String,path:String,payload:String?=null,bearer:String?=null): JsonObject {
            val request=HttpRequest.newBuilder(URI.create("https://bao:8200/v1/$path"))
                .timeout(Duration.ofSeconds(20)).header("Accept","application/json")
            if(payload!=null) request.header("Content-Type","application/json")
            if(bearer!=null) request.header("X-Vault-Token",bearer)
            val reply=client.send(request.method(method,if(payload==null) HttpRequest.BodyPublishers.noBody()
                else HttpRequest.BodyPublishers.ofString(payload)).build(),HttpResponse.BodyHandlers.ofByteArray())
            require(reply.statusCode()==200 && reply.body().size in 1..16384)
            return json.parseToJsonElement(reply.body().decodeToString(throwOnInvalidSequence=true)).jsonObject
        }
        if (GenerationBaoInfrastructure.supportedScope(issuer.scope)) {
            val original = infrastructureSource(root,pin,localPlan)
            val target = GenerationBaoInfrastructure.target(pin,generation,expected,start,startRaw,ip,
                planned.effectiveCaSha256,planned.servedLeafDerSha256)
            val ownerRaw = data(root.resolve("bao-custody/$generation-infra-restore-owner.intent.json"),8192)
            val owner = json.decodeFromString<BaoInfraRestoreOwnerIntent>(ownerRaw.decodeToString())
            require(owner.target == target && owner.recovery == original.recovery && target.startSha256 == planned.originalBaoStartSha256 &&
                owner.ownerPid != ProcessHandle.current().pid() && ProcessHandle.of(owner.ownerPid).orElseThrow().isAlive &&
                (portable == null || owner.ownerPid == firstRecoveredEpisode(portable,expected).episode.ownerPid))
            ReleasePrivateFiles.save(root.resolve("bao-custody/$generation-infra-restore-child.intent.json"),ownerRaw)
            val proof = GenerationBaoInfrastructure.restore(target,GenerationBaoInfrastructure.transport(client),original.proof,
                original.recovery, { action -> ReleasePrivateFiles.save(root.resolve(
                    "bao-custody/$generation-infra-restore-$action.intent.json"),ownerRaw) },
                { GenerationBaoLocalAgeDecrypt.decryptOriginal(localPlan.sourceGeneration,localPlan.ciphertext,
                    localPlan.originalInitSha256,localPlan.originalIssuerResultSha256,originalContext) },
                { data(Path.of(issuer.derivedKeykeeperToken.path),8192) })
            if (portable != null) {
                val (after, afterRaw) = firstRestoredStart(bundle,pin,root,expected,portable,live = true,requireOriginalOwner = false)
                require(after == start && afterRaw.contentEquals(startRaw))
            }
            require(GenerationFreshBaoStage.address(pin,planned.originalBaoCid,portable) == target.webIPv4)
            ReleasePrivateFiles.save(root.resolve("bao-custody/$generation-local-age-decrypt.result.json"),
                json.encodeToString(original.age).encodeToByteArray())
            ReleasePrivateFiles.save(GenerationBaoInfrastructure.proofPath(root,generation),json.encodeToString(proof).encodeToByteArray())
            ReleasePrivateFiles.save(root.resolve("bao-custody/$generation-restore-unseal.result.json"),
                json.encodeToString(planned).encodeToByteArray())
            return
        }
        require(call("GET","sys/init").getValue("initialized").jsonPrimitive.boolean &&
            call("GET","sys/seal-status").getValue("sealed").jsonPrimitive.boolean)
        val plaintext=GenerationBaoLocalAgeDecrypt.decryptOriginal(localPlan.sourceGeneration,
            localPlan.ciphertext,localPlan.originalInitSha256,localPlan.originalIssuerResultSha256,originalContext)
        try {
            val originalInit=json.parseToJsonElement(plaintext.decodeToString(throwOnInvalidSequence=true)).jsonObject
            val shares=originalInit.getValue("keys_base64").jsonArray.map { it.jsonPrimitive.content }
            require(shares.size>=2 && shares.take(2).toSet().size==2 && shares.take(2).all {
                it.matches(Regex("[A-Za-z0-9+/=]{16,1024}")) })
            for ((index,share) in shares.take(2).withIndex()) {
                val shareIntent=root.resolve("bao-custody/$generation-restore-unseal-${index+1}.intent.json")
                ReleasePrivateFiles.save(shareIntent,json.encodeToString(mapOf("generation" to generation,
                    "bundle" to expected,"shareSha256" to ReleaseLocks.sha256(share.toByteArray()),
                    "step" to (index+1).toString())).toByteArray())
                val reply=call("PUT","sys/unseal",buildJsonObject { put("key",share) }.toString())
                require(reply.getValue("sealed").jsonPrimitive.boolean==(index==0))
            }
            require(!call("GET","sys/seal-status").getValue("sealed").jsonPrimitive.boolean)
            val original=data(Path.of(issuer.derivedKeykeeperToken.path),8192)
            try {
                require(ReleaseLocks.sha256(original)==issuer.derivedKeykeeperToken.sha256)
                val token=original.decodeToString(throwOnInvalidSequence=true).trimEnd('\n')
                val readback=call("GET","auth/token/lookup-self",bearer=token).getValue("data").jsonObject
                require(readback.getValue("policies").jsonArray.map { it.jsonPrimitive.content }==
                    listOf("p0v3-keykeeper") && readback.getValue("orphan").jsonPrimitive.boolean)
            } finally { original.fill(0) }
            val evidence=BaoLocalAgeDecryptResult(sourceGeneration=localPlan.sourceGeneration,
                targetGeneration=localPlan.targetGeneration,snapshotSha256=localPlan.snapshotSha256,
                encryptedArchiveSha256=localPlan.ciphertext.sha256,originalInitSha256=localPlan.originalInitSha256,
                decryptedOriginalInitSha256=ReleaseLocks.sha256(plaintext),
                localAgeIdentitySha256=localPlan.localAgeIdentitySha256,
                recipientSha256=localPlan.recipientSha256,
                originalIssuerResultSha256=localPlan.originalIssuerResultSha256)
            require(evidence.originalInitSha256==evidence.decryptedOriginalInitSha256)
            ReleasePrivateFiles.save(root.resolve("bao-custody/$generation-local-age-decrypt.result.json"),
                json.encodeToString(evidence).toByteArray())
            ReleasePrivateFiles.save(root.resolve("bao-custody/$generation-restore-unseal.result.json"),
                json.encodeToString(planned).toByteArray())
        } finally { plaintext.fill(0) }
    }
    private fun verifyLocalAge(bundle:GenerationBundle,expected:String,plan:BaoLocalAgeGrantPlan):Boolean {
        val generationRoot=generationRoot(bundle.request.id,context(bundle))
        val root=generationRoot.resolve("bao-custody")
        val intent=data(root.resolve("${bundle.request.id}-local-age-decrypt.intent.json"),8192)
        require(intent.contentEquals(json.encodeToString(plan).toByteArray()) &&
            plan.snapshotSha256==KopiaGenerationStore.receiptHash(requireNotNull(bundle.recoverySourceKopia)) &&
            plan.originalIssuerResultSha256==bundle.request.recoveredBaoOriginal?.sha256)
        val evidence=json.decodeFromString<BaoLocalAgeDecryptResult>(data(root.resolve(
            "${bundle.request.id}-local-age-decrypt.result.json"),8192).decodeToString(throwOnInvalidSequence=true))
        require(evidence==BaoLocalAgeDecryptResult(sourceGeneration=plan.sourceGeneration,
            targetGeneration=plan.targetGeneration,snapshotSha256=plan.snapshotSha256,
            encryptedArchiveSha256=plan.ciphertext.sha256,originalInitSha256=plan.originalInitSha256,
            decryptedOriginalInitSha256=plan.originalInitSha256,
            localAgeIdentitySha256=plan.localAgeIdentitySha256,recipientSha256=plan.recipientSha256,
            originalIssuerResultSha256=plan.originalIssuerResultSha256) &&
            expected==ReleaseLocks.sha256(data(generationRoot.resolve("bundle.json"),4194304))) {
            "Local original age decryption was not authenticated by the target native result"
        }
        return true
    }
    fun verifyInfrastructure(bundle: GenerationBundle, expected: String): Pair<BaoInfraProof,BaoInfraProof> {
        val (pin,root,issuer) = scope(bundle,expected)
        require(GenerationBaoInfrastructure.supportedScope(issuer.scope))
        val id = bundle.request.id
        val plan = localPlan(bundle,issuer)
        val original = infrastructureSource(root,pin,plan)
        require(verifyLocalAge(bundle,expected,plan))
        val raw = data(GenerationBaoInfrastructure.proofPath(root,id),8192)
        val proof = json.decodeFromString<BaoInfraProof>(raw.decodeToString())
        val portable = context(bundle)
        val (start,startRaw) = firstRestoredStart(bundle,pin,root,expected,portable)
        val address = if (portable == null) GenerationFreshBaoStage.address(pin,start.containerId) else {
            val owner = json.decodeFromString<BaoInfraRestoreOwnerIntent>(data(root.resolve(
                "bao-custody/$id-infra-restore-owner.intent.json"),8192).decodeToString())
            require(owner.target == proof.target && owner.recovery == original.recovery)
            owner.target.webIPv4
        }
        val target = GenerationBaoInfrastructure.target(pin,id,expected,start,startRaw,
            address,pin.inputHashes.getValue("bao-ca.pem"),proof.target.leafSha256)
        GenerationBaoInfrastructure.validate(proof,target,original.proof)
        val result = BaoRestoredUnsealResult(id,expected,original.recovery.originalIssuerSha256,original.recovery.agePlanSha256,
            target.cid,target.startSha256,target.caSha256,target.leafSha256)
        require(raw.contentEquals(json.encodeToString(proof).encodeToByteArray()) && proof.recovery == original.recovery &&
            data(root.resolve("bao-custody/$id-restore-unseal.result.json"),8192)
                .contentEquals(json.encodeToString(result).encodeToByteArray()))
        return proof to original.proof
    }
    /** RESTORE uses verified original setup only. This never reloads the review or any setup credentials. */
    fun verifyRestoredPrincipalSetup(bundle: GenerationBundle, expected: String): BaoPrincipalSetupResult {
        val (_,_,issuer) = scope(bundle,expected)
        require(issuer.scope == NativeBaoPrincipalCandidate.RECIPE)
        verifyInfrastructure(bundle,expected)
        val snapshot = requireNotNull(bundle.recoverySourceKopia)
        val sourceContext=original(context(bundle),snapshot.generation)
        val sourceRoot=generationRoot(snapshot.generation,sourceContext)
        val original = json.decodeFromString<GenerationBundle>(data(sourceRoot.resolve("bundle.json"),4194304).decodeToString())
        return GenerationFreshBaoStage.verifyPrincipalSetup(original,snapshot.bundleSha256,sourceContext)
    }
    fun requireLate(bundle:GenerationBundle,expected:String) {
        val (pin,root,issuer)=scope(bundle,expected,null)
        require(issuer.scope == "original-install")
        val result=json.decodeFromString<BaoRestoredUnsealResult>(data(root.resolve("bao-custody")
            .resolve("${bundle.request.id}-restore-unseal.result.json"),8192).decodeToString(throwOnInvalidSequence=true))
        require(result.bundleSha256==expected && result.originalIssuerResultSha256==bundle.request.recoveredBaoOriginal!!.sha256 &&
            result.localAgePlanSha256==ReleaseLocks.sha256(data(root.resolve("bao-custody")
                .resolve("${bundle.request.id}-local-age-decrypt.intent.json"),8192)) &&
            verifyLocalAge(bundle,expected,localPlan(bundle,issuer)))
        val late=json.decodeFromString<LateKeeperCredentialResult>(data(root.resolve("bao-custody")
            .resolve("${bundle.request.id}-keeper-late.result.json"),8192).decodeToString(throwOnInvalidSequence=true))
        val env=data(PrivateDeployment.BASE.resolve(pin.spec.name).resolve("keeper-bao-late.env"),8192)
        val original=data(Path.of(issuer.derivedKeykeeperToken.path),8192)
        require(late.generation==bundle.request.id && late.bundleSha256==expected &&
            late.phase=="isolated-restore" && late.issuerResultSha256==result.originalIssuerResultSha256 &&
            late.tokenSha256==issuer.derivedKeykeeperToken.sha256 && late.envSha256==ReleaseLocks.sha256(env) &&
            env.contentEquals("KEYKEEPER_BAO_TOKEN=${original.decodeToString(throwOnInvalidSequence=true).trimEnd('\n')}\n".toByteArray()))
        env.fill(0);original.fill(0)
    }
}
