package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Source issuer for the attended coordinator selection of this one fresh namespace.
 * The candidate digest identifies real input bytes; this is not a signed ReleaseLock,
 * a receipt of enrollment, or permission to activate any public route. */
internal object GenerationPrincipalV2Source {
    const val generation = "q-554881a7efb0"
    private const val controller = "962b3858376322a7dbfcde47b6e64a74b5d1765778d280ded2cdaaa65de32b00"
    private const val inventorySha = "df54f6f94aab9807806e6453467abdcf4f586d7bae5eb2eb3bd2129a9f399671"
    private const val identitySha = "b3bcdaefd6f443b946d9d08475632d74fe641f3f65e27d9c6a98504a8c9c75d9"
    private val anchor = Path.of("/mnt/media/p0-v3/release-bootstrap-anchors")
    private val root = anchor.resolve("assembly/$generation")
    private val current = GenerationFreshRetainedSuccessorSource.currentPin
    private val json = Json { ignoreUnknownKeys = false }
    private val unbudgeted = root.resolve("assembly-request.principal-v2.unbudgeted.json")
    private val budgeted = root.resolve("assembly-request.principal-v2.budgeted.json")

    private fun read(path: Path, max: Int = 1048576) = ReleasePrivateFiles.read(path,max)
    private fun pin(path: Path, data: ByteArray) = ActivationInput(path.toString(),ReleaseLocks.sha256(data))
    private fun pin(path: Path) = pin(path,read(path))
    private fun bytes(path: Path, digest: String, max: Int) = read(path,max).also {
        require(ReleaseLocks.sha256(it) == digest) { "Accepted source bytes changed" }
    }
    private fun inventoryBytes() = bytes(root.resolve("inventory.json"),inventorySha,2097152)
    private fun identity(): FreshIdentityBootstrap = json.decodeFromString<FreshIdentityBootstrap>(
        bytes(anchor.resolve("identity/fresh/$generation.json"),identitySha,16384).decodeToString(throwOnInvalidSequence = true))
        .also { it.validate() }
    private fun requireSelected(value: String) {
        require(value == generation && !Files.exists(GenerationRuntime.BASE.resolve(value),NOFOLLOW_LINKS)) {
            "Attended principal selection is scoped to the original absent generation"
        }
        PinnedBackupController.verifyDistribution(Path.of("/mnt/media/p0-v3/runtime-supervision/releases",controller),
            controller,"p0-v3-platform")
        inventoryBytes()
    }
    internal fun selection(value: String, identity: FreshIdentityBootstrap): BaoPrincipalSetupReview {
        require(value == generation)
        identity.validate()
        return BaoPrincipalSetupReview(generation = value,enrolled = listOf(
            BaoPrincipalEnrollment(identity.ownerUuid,NativeBaoCandidate.HUMAN_MOUNT),
            BaoPrincipalEnrollment(identity.outsiderUuid,NativeBaoCandidate.HUMAN_MOUNT)),
            memberSubjects = listOf(identity.ownerUuid))
    }
    fun issueReview(value: String): ActivationInput {
        requireSelected(value)
        val file = GenerationBaoPrincipalSetup.assemblyReviewPath(value)
        val data = GenerationBaoInfrastructure.json.encodeToString(selection(value,identity())).encodeToByteArray()
        return ReleasePrivateFiles.locked(root) {
            ReleasePrivateFiles.save(file,data)
            val input = pin(file,data)
            require(GenerationBaoPrincipalSetup.readReview(GenerationFreshBaoOperation.principals(value,input)) == selection(value,identity()))
            input
        }
    }
    fun issueCi(value: String): ActivationInput {
        requireSelected(value)
        return GenerationR10CiExecutableSource.issueAfterPreUnit(value,current)
    }
    private fun historicalFence(): AbandonedPreparationLineage {
        val terminal = Q74ImportedImageInstalledUnitTerminal.verify(GenerationAfterQ74Lineage.predecessor)
        val originalFile = GenerationRuntime.BASE.resolve(terminal.generation).resolve("bundle.json")
        val old = json.decodeFromString<GenerationBundle>(bytes(originalFile,terminal.bundleSha256,4194304)
            .decodeToString(throwOnInvalidSequence = true))
        val source = Path.of("/home/gerald/p0_v3/platform/src/main/kotlin/net/datamancy/platform/SiteOwnership.kt")
        val ancestry = requireNotNull(old.request.abandonedPreparation).copy(
            correctedOwnershipSourceSha256 = ReleaseLocks.sha256(Files.readAllBytes(source)))
        AbandonedPreparationLineages.inspect(generation,controller,ancestry)
        return ancestry
    }
    fun issueUnbudgeted(value: String): ActivationInput {
        requireSelected(value)
        val inventory = inventoryBytes()
        val decoded = json.decodeFromString<AcquiredInventory>(inventory.decodeToString(throwOnInvalidSequence = true))
        val physical = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(decoded,"$generation-v2")
        val binding = requireNotNull(physical.fragmentBinding)
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(binding)
        val routesFile = root.resolve("graph-portal-routes.principal-v2.json")
        val routes = json.decodeFromString<List<SiteRouteOwner>>(read(routesFile).decodeToString(throwOnInvalidSequence = true))
        require(routes == CanonicalGraphCaddyfile.siteRoutes(manifest,physical) && physical.ingress == null && physical.nativeIngress == null)
        val review = pin(GenerationBaoPrincipalSetup.assemblyReviewPath(value))
        val operation = GenerationFreshBaoOperation.principals(value,review)
        require(GenerationBaoPrincipalSetup.readReview(operation) == selection(value,identity()))
        val ciFile = root.resolve("forgejo-ci-source.r4-vfs-budget.json")
        val ciRaw = read(ciFile,65536)
        val ci = json.decodeFromString<ForgejoCiSourcePlan>(ciRaw.decodeToString(throwOnInvalidSequence = true))
        ci.validate(value)
        val managedFile = anchor.resolve("managed-lanes/$generation/managed-plan.json")
        val managedRaw = read(managedFile,65536)
        val managed = json.decodeFromString<ManagedLanePlan>(managedRaw.decodeToString(throwOnInvalidSequence = true))
        managed.validate(value)
        require(managed.native.broker?.controllerSha256 == controller)
        val planka = pin(anchor.resolve("planka/$generation/grant.json"))
        val scripts = pin(anchor.resolve("mastodon/$generation/rendered-scripts.json"))
        val rss = pin(root.resolve("rss-source-artifact-closure.principal-v2.json"))
        val ancestry = historicalFence()
        // The candidate digest binds the actual selected artifacts and all original source pin inputs.
        val preimage = buildJsonObject {
            put("schemaVersion",1); put("scope","private-normal-install-source-not-signed-or-native-ack")
            put("generation",value); put("controllerSha256",controller)
            put("inventorySha256",inventorySha); put("identitySha256",identitySha)
            put("diskReservationMiB",131072); put("memoryFloorMiB",16384); put("diskFloorMiB",10240)
            put("graph",json.encodeToJsonElement<Map<String,String>>(binding.resources.toSortedMap()))
            put("review",json.encodeToJsonElement(review)); put("retainedCurrent",json.encodeToJsonElement(current))
            put("sources",json.encodeToJsonElement(listOf(pin(routesFile),pin(ciFile,ciRaw),pin(managedFile,managedRaw),planka,scripts,rss)))
            put("failedPreparation",json.encodeToJsonElement(ancestry))
        }.toString().encodeToByteArray()
        val candidate = ReleaseLocks.sha256(preimage)
        val request = AssemblyRequest(id = value,candidateSha256 = candidate,releaseCandidateSha256 = candidate,
            inventorySha256 = inventorySha,selections = listOf(AssemblySelection(CanonicalSharedYamlGraph.PRINCIPAL_BAO_ASSEMBLY_RECIPE)),
            diskReservationMiB = 131072,store = RuntimeStore.CANONICAL_V2,
            rssPlan = GenerationRssPlan(controllerSha256 = controller,artifactClosure = rss,mastodonOrigin = "https://social.datamancy.net"),
            managedLanes = managed,quadletControllerSha256 = controller,freshIdentity = identity(),forgejoCi = ci,
            baoBootstrapOperation = operation,mastodonRedisScripts = scripts,portalRoutes = routes,
            q07CurrentAfterQ74 = current,abandonedPreparation = ancestry,freshPlankaActorGrant = planka,
            gatewayDenialProducer = OriginalGatewayDenialProducer())
        GenerationAssembly().canonicalPlan(request,inventory)
        val data = json.encodeToString(request).encodeToByteArray()
        return ReleasePrivateFiles.locked(root) {
            val candidateFile = root.resolve("candidate.principal-v2.source.json")
            require(!Files.exists(unbudgeted,NOFOLLOW_LINKS) && !Files.exists(candidateFile,NOFOLLOW_LINKS))
            ReleasePrivateFiles.save(candidateFile,preimage)
            ReleasePrivateFiles.save(unbudgeted,data)
            pin(unbudgeted,data)
        }
    }
    private val revisionLabel = "principal-v2.capacity-r3"
    private val revisedUnbudgeted = root.resolve("assembly-request.$revisionLabel.unbudgeted.json")
    private val revisedCandidate = root.resolve("candidate.$revisionLabel.source.json")
    private val revisedBudgeted = root.resolve("assembly-request.$revisionLabel.budgeted.json")
    private val originalBudgetedSha = "ddac0f975a0397f8ec3c0d63691c9f778c513c1dba414e288c859fecaffff7a7"

    private fun originalBudgeted(): AssemblyRequest = json.decodeFromString<AssemblyRequest>(
        bytes(budgeted,originalBudgetedSha,1048576).decodeToString(throwOnInvalidSequence = true)).also {
        require(it.id == generation && it.quadletControllerSha256 == controller && it.workingBudget != null)
    }
    private fun requireNoEffect() {
        val runtime = PrivateDeployment.BASE
        val recipients = anchor.resolve("bao/owner-recipients")
        require(listOf(runtime.resolve("$generation-v2"),runtime.resolve("$generation-v2.json"),
            recipients.resolve("$generation.agepub"),recipients.resolve("$generation.inventory.json"),
            Path.of("/home/gerald/.local/share/p0-v3-recovery/age",generation)).none { Files.exists(it,NOFOLLOW_LINKS) }) {
            "Cannot revise a namespace after attempted member or recipient effects"
        }
    }
    fun issueCapacityRevision(value: String, newController: String): ActivationInput {
        requireSelected(value)
        requireNoEffect()
        require(newController != controller && newController.matches(Regex("[a-f0-9]{64}")))
        val installed = Path.of("/mnt/media/p0-v3/runtime-supervision/releases",newController)
        PinnedBackupController.verifyDistribution(installed,newController,"p0-v3-platform")
        val previous = originalBudgeted()
        val oldManaged = requireNotNull(previous.managedLanes)
        val managedDir = anchor.resolve("managed-lanes/$generation")
        val originalManaged = managedDir.resolve("managed-plan.json")
        require(oldManaged == json.decodeFromString<ManagedLanePlan>(read(originalManaged,65536).decodeToString(throwOnInvalidSequence = true)))
        val oldBroker = requireNotNull(oldManaged.native.broker)
        require(oldBroker.controllerSha256 == controller)
        val newManaged = oldManaged.copy(native = oldManaged.native.copy(broker = oldBroker.copy(
            controllerSha256 = newController,executableSha256 = RecoveryCapsule.fileHash(installed.resolve("bin/p0-v3-platform")))))
        newManaged.validate(value)
        val newManagedBytes = json.encodeToString(newManaged).encodeToByteArray()
        val newManagedFile = GenerationR9ManagedPlan.principalControllerRevisionPath(originalManaged,oldManaged,newManaged)
        require(newManagedFile.parent == managedDir)
        val preimage = buildJsonObject {
            put("schemaVersion",1); put("scope","prospective-capacity-registry-controller-revision-before-prepare")
            put("generation",value); put("originalCandidateSha256",previous.candidateSha256)
            put("originalBudgetedRequest",json.encodeToJsonElement(pin(budgeted)))
            put("originalControllerSha256",controller); put("controllerSha256",newController)
            put("managedPlan",json.encodeToJsonElement(pin(newManagedFile,newManagedBytes)))
        }.toString().encodeToByteArray()
        val candidate = ReleaseLocks.sha256(preimage)
        val revised = previous.copy(candidateSha256 = candidate,releaseCandidateSha256 = candidate,
            quadletControllerSha256 = newController,managedLanes = newManaged,workingBudget = null,
            rssPlan = requireNotNull(previous.rssPlan).copy(controllerSha256 = newController))
        GenerationAssembly().canonicalPlan(revised,inventoryBytes())
        val data = json.encodeToString(revised).encodeToByteArray()
        return ReleasePrivateFiles.locked(root) {
            requireNoEffect()
            require(listOf(newManagedFile,revisedCandidate,revisedUnbudgeted).none { Files.exists(it,NOFOLLOW_LINKS) })
            ReleasePrivateFiles.save(newManagedFile,newManagedBytes)
            ReleasePrivateFiles.save(revisedCandidate,preimage)
            ReleasePrivateFiles.save(revisedUnbudgeted,data)
            pin(revisedUnbudgeted,data)
        }
    }
    fun issueCapacityRevisionEnvelope(value: String): ActivationInput {
        requireSelected(value)
        requireNoEffect()
        val old = GenerationAssembly().plan(originalBudgeted(),inventoryBytes())
        val revised = GenerationAssembly().plan(GenerationAssembly.readRequest(revisedUnbudgeted),inventoryBytes())
        require(revised.generation.candidateSha256 == pin(revisedCandidate).sha256)
        return GenerationWorkingEnvelopeIssuer.issuePrincipalControllerRevision(old,revised)
    }
    fun issueBudgetedOwner(value: String, revised: Boolean = false): ActivationInput {
        requireSelected(value)
        val request = GenerationAssembly.readRequest(if (revised) revisedUnbudgeted else unbudgeted)
        require(request.id == generation && request.workingBudget == null &&
            (if (revised) request.quadletControllerSha256 != controller else request.quadletControllerSha256 == controller) &&
            request.candidateSha256 == pin(if (revised) revisedCandidate else root.resolve("candidate.principal-v2.source.json")).sha256 &&
            request.selections == listOf(AssemblySelection(CanonicalSharedYamlGraph.PRINCIPAL_BAO_ASSEMBLY_RECIPE)))
        val envelope = anchor.resolve("workload/$generation").resolve(if (revised) "envelope-v3.json" else "envelope.json")
        val raw = read(envelope)
        val evidence = json.decodeFromString<GenerationFirstStartEnvelope>(raw.decodeToString(throwOnInvalidSequence = true))
        val withBudget = request.copy(workingBudget = GenerationWorkingBudget(pin(envelope,raw),
            evidence.prospectiveRows.associate { it.process to it.prospectiveMiB },"r10-full-private-incremental-first-start"))
        val plan = GenerationAssembly().canonicalPlan(withBudget,inventoryBytes())
        GenerationWorkingEnvelopeIssuer.verify(plan.assembly.generation,plan.assembly.specs)
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(plan.assembly.specs.single().fragmentBinding))
        val hosts = requireNotNull(manifest.integratedReference).modules.flatMap { it.privateRoutes.map(CanonicalIngressRoute::host) }
            .distinct().sorted()
        val contract = CanonicalTopology.ownership(plan,"private-native-bao-v2",requireNotNull(request.portalRoutes),hosts.toSet())
        val data = json.encodeToString(withBudget).encodeToByteArray()
        val label = if (revised) revisionLabel else "principal-v2"
        val target = if (revised) revisedBudgeted else budgeted
        val files = linkedMapOf(root.resolve("approved-hosts.$label.json") to json.encodeToString(hosts).encodeToByteArray(),
            root.resolve("site-ownership.$label.json") to json.encodeToString(contract).encodeToByteArray(),target to data)
        return ReleasePrivateFiles.locked(root) {
            require(files.keys.none { Files.exists(it,NOFOLLOW_LINKS) })
            files.forEach { (path, value) -> ReleasePrivateFiles.save(path,value) }
            pin(target,data)
        }
    }
}
