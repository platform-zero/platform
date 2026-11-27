package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

@Serializable internal data class PortableFreshSubjects(val schemaVersion: Int = 1,
    val run: PortableRunBinding, val subjects: FreshIdentityBootstrap)

/** Normal source selection for the positively bound portable profile. No controller,
 * historical generation, checkout, live enrollment or native observer is opened here. */
internal object PortableInstallSource {
    private val json = PortableInstallContract.json
    private val ownerDir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

    fun requestPath(context: PortableInstallContext) = context.sourceRoot.resolve("assembly-request.json")
    fun identityPath(context: PortableInstallContext) = context.sourceRoot.resolve("run-identity.json")
    fun scriptsPath(context: PortableInstallContext) = context.sourceRoot.resolve("mastodon-rendered-scripts.json")
    fun rssPath(context: PortableInstallContext) = context.sourceRoot.resolve("rss-inert-source.json")
    fun managedPlanPath(context: PortableInstallContext) = context.sourceRoot.resolve("managed/managed-plan.json")
    private fun rssSource(context: PortableInstallContext) = PortableInstallContract.canonical(buildJsonObject {
        put("schemaVersion",1); put("scope","portable-inert-initial-checkpoint-no-scheduler")
        put("run",json.encodeToJsonElement(context.binding)); put("publication",false); put("enrollment",false)
    })

    internal fun readPin(path: Path, pin: ActivationInput, maximum: Int = 1048576): ByteArray {
        require(pin.path == path.toString() && PortableInstallContract.digest.matches(pin.sha256)) { "Foreign portable source path" }
        return ReleasePrivateFiles.read(path,maximum).also {
            require(ReleaseLocks.sha256(it) == pin.sha256) { "Changed portable source bytes" }
        }
    }
    fun subjects(context: PortableInstallContext): FreshIdentityBootstrap =
        json.decodeFromString<PortableFreshSubjects>(ReleasePrivateFiles.read(identityPath(context),16384)
            .decodeToString(throwOnInvalidSequence = true)).also {
            require(it.schemaVersion == 1 && it.run == context.binding) { "Foreign portable run subjects" }
            it.subjects.validate()
        }.subjects

    internal fun review(context: PortableInstallContext, subjects: FreshIdentityBootstrap): BaoPrincipalSetupReview {
        subjects.validate()
        return BaoPrincipalSetupReview(generation = context.generation, enrolled = listOf(
            BaoPrincipalEnrollment(subjects.ownerUuid,NativeBaoCandidate.HUMAN_MOUNT),
            BaoPrincipalEnrollment(subjects.outsiderUuid,NativeBaoCandidate.HUMAN_MOUNT)),
            memberSubjects = listOf(subjects.ownerUuid))
    }
    /** Original create-new issuance; no native user/login or credentials. Fixture
     * writers may supply deterministic test subjects only via the internal overload. */
    fun issueSubjects(context: PortableInstallContext): ActivationInput = issueSubjects(context,
        FreshIdentityBootstrap(ownerUuid = UUID.randomUUID().toString(),outsiderUuid = UUID.randomUUID().toString(),
            appNonMemberUuid = UUID.randomUUID().toString()))

    internal fun issueSubjects(context: PortableInstallContext, values: FreshIdentityBootstrap): ActivationInput {
        values.validate()
        val root = context.sourceRoot.parent
        val output = identityPath(context)
        return ReleasePrivateFiles.locked(root) {
            require(listOf(context.generationRoot,context.memberRoot,context.sourceRoot,
                context.memberBase.resolve("${context.member}.json")).none { Files.exists(it,NOFOLLOW_LINKS) }) {
                "Portable run already attempted; retain original source and effect intents"
            }
            Files.createDirectory(context.sourceRoot,ownerDir)
            ReleasePrivateFiles.sync(root)
            val bytes = json.encodeToString(PortableFreshSubjects.serializer(),PortableFreshSubjects(run = context.binding,subjects = values))
                .encodeToByteArray()
            ReleasePrivateFiles.save(output,bytes)
            val reviewPath = GenerationBaoPrincipalSetup.portableReviewPath(context)
            val reviewBytes = GenerationBaoInfrastructure.json.encodeToString(BaoPrincipalSetupReview.serializer(),review(context,values))
                .encodeToByteArray()
            ReleasePrivateFiles.save(reviewPath,reviewBytes)
            require(subjects(context) == values)
            ActivationInput(output.toString(),ReleaseLocks.sha256(bytes))
        }
    }
    private fun managed(context: PortableInstallContext, release: PortableReleaseInputs): ManagedLanePlan {
        if (!context.detachedFixture) return PortableManagedSource.read(context,release)
        // Detached is derived only by the fenced fixture reader; it is not serialized or
        // accepted by any effect path. Its synthetic plan exercises normal graph validation.
        return json.decodeFromString<ManagedLanePlan>(ReleasePrivateFiles.read(managedPlanPath(context),65536)
            .decodeToString(throwOnInvalidSequence = true)).also {
            PortableReleaseInputProducer.requireManagedPlan(context,release,it)
        }
    }

    /** Bind the normal owned assembly after genuine source inputs exist. No host
     * installation, enrollment or credential replay is performed by composition. */
    fun compose(context: PortableInstallContext): ActivationInput {
        val release = PortableReleaseInputs.open(context)
        val routes = PortablePrivateRoutes.from(context)
        val fresh = subjects(context)
        val ci = PortableReleaseInputProducer.readForgejoCi(context,release)
        val managed = managed(context,release)
        val graph = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(release.inventory,context.member,
            controllerSha256 = release.controllerSha256,controllerUid = context.bootstrap.ownerUid.toInt(),
            controllerGid = context.bootstrap.ownerGid.toInt(),portable = context)
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(graph.fragmentBinding))
        fun existing(path: Path, maximum: Int) = ActivationInput(path.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(path,maximum)))
        val review = existing(GenerationBaoPrincipalSetup.portableReviewPath(context),16384)
        val planka = existing(context.sourceRoot.resolve("planka/grant.json"),8192)
        val scripts = projectMastodonScripts(context,release)
        val rss = rssSource(context)
        val request = AssemblyRequest(id = context.generation,candidateSha256 = context.candidateSha256,
            inventorySha256 = release.inventorySha256,selections = listOf(AssemblySelection(CanonicalSharedYamlGraph.PRINCIPAL_BAO_ASSEMBLY_RECIPE)),
            diskReservationMiB = 131072,purpose = "portable-private-install",store = RuntimeStore.CANONICAL_V2,
            releaseCandidateSha256 = context.candidateSha256,quadletControllerSha256 = release.controllerSha256,
            freshIdentity = fresh, forgejoCi = ci, managedLanes = managed,
            baoBootstrapOperation = GenerationFreshBaoOperation.principals(context.generation,review,context),
            mastodonRedisScripts = ActivationInput(scriptsPath(context).toString(),ReleaseLocks.sha256(scripts)),
            rssPlan = GenerationRssPlan(controllerSha256 = release.controllerSha256,
                artifactClosure = ActivationInput(rssPath(context).toString(),ReleaseLocks.sha256(rss)),
                mastodonOrigin = routes.origin("social"),portableInert = true),
            portalRoutes = CanonicalGraphCaddyfile.siteRoutes(manifest,graph,routes),
            freshPlankaActorGrant = planka,gatewayDenialProducer = OriginalGatewayDenialProducer(),portable = context.binding)
        return ReleasePrivateFiles.locked(context.sourceRoot) {
            require(listOf(context.generationRoot,context.memberRoot,requestPath(context),scriptsPath(context),rssPath(context))
                .none { Files.exists(it,NOFOLLOW_LINKS) }) { "Portable source composition already attempted" }
            ReleasePrivateFiles.save(scriptsPath(context),scripts)
            ReleasePrivateFiles.save(rssPath(context),rss)
            CanonicalTopology.compile(GenerationAssembly().plan(request,release.inventoryBytes,context))
            val bytes = json.encodeToString(request).encodeToByteArray()
            ReleasePrivateFiles.save(requestPath(context),bytes)
            ActivationInput(requestPath(context).toString(),ReleaseLocks.sha256(bytes))
        }
    }
    fun assemble(context: PortableInstallContext): AssemblyPlan {
        val release = PortableReleaseInputs.open(context)
        val request = GenerationAssembly.readRequest(requestPath(context))
        return GenerationAssembly().plan(request,release.inventoryBytes,context)
    }
    fun validateAssembly(context: PortableInstallContext, request: AssemblyRequest, inventory: ByteArray) {
        val release = PortableReleaseInputs.open(context)
        require(request.portable == context.binding && request.id == context.generation &&
            request.candidateSha256 == context.candidateSha256 && request.releaseCandidateSha256 == context.candidateSha256 &&
            request.quadletControllerSha256 == release.controllerSha256 && request.inventorySha256 == release.inventorySha256 &&
            inventory.contentEquals(release.inventoryBytes) && request.store == RuntimeStore.CANONICAL_V2 &&
            request.selections == listOf(AssemblySelection(CanonicalSharedYamlGraph.PRINCIPAL_BAO_ASSEMBLY_RECIPE)) &&
            request.memoryHeadroomMiB >= 16384 && request.diskHeadroomMiB >= 10240) { "Foreign portable release/site/run selection" }
        require(listOf(request.predecessorDisposition,request.memberPredecessorDisposition,request.abandonedPreparation,
            request.preparedNoStartPredecessor,request.failedPreUnitStagePredecessor,request.uncertainNativeImportPredecessor,
            request.isolatedRootlessProbePredecessor,request.qc3PreparedNoStartPredecessor,request.q273UncertainImportPredecessor,
            request.q583PreparedNoStartPredecessor,request.isolatedFullWorklanePreparePredecessor,
            request.q9bColdPreparedUninstalledPredecessor,request.q07PartialInstalledPredecessor,
            request.q74ImportedInstalledPredecessor,request.q07CurrentAfterQ74,request.originalIdentity,
            request.originalMastodon,request.baoBootstrapToken).all { it == null }) { "Original lineage is not fresh portable authority" }
        val subjects = subjects(context)
        require(request.freshIdentity == subjects)
        val operation = requireNotNull(request.baoBootstrapOperation)
        operation.validate(context.generation,context)
        val reviewBytes = readPin(GenerationBaoPrincipalSetup.portableReviewPath(context),requireNotNull(operation.principalSetup),16384)
        val selected = GenerationBaoInfrastructure.json.decodeFromString<BaoPrincipalSetupReview>(reviewBytes.decodeToString(throwOnInvalidSequence = true))
        require(selected == review(context,subjects)) { "Wrong fresh OIDC principal membership selection" }
        require(request.forgejoCi == PortableReleaseInputProducer.readForgejoCi(context,release)) { "Foreign portable Forgejo CI source" }
        require(request.managedLanes == managed(context,release)) { "Changed selected portable managed plan" }
        requireNotNull(request.gatewayDenialProducer).validate()
        val scripts = readPin(scriptsPath(context),requireNotNull(request.mastodonRedisScripts),131072)
        require(scripts.contentEquals(projectMastodonScripts(context,release))) { "Wrong portable Mastodon original source projection" }
        GenerationFreshPlankaGrant.original(context.generation,requireNotNull(request.freshPlankaActorGrant),context)
        val rss = requireNotNull(request.rssPlan).also { it.validate() }
        require(rss.portableInert && rss.controllerSha256 == release.controllerSha256 &&
            rss.mastodonOrigin == PortablePrivateRoutes.from(context).origin("social") &&
            readPin(rssPath(context),rss.artifactClosure,8192).contentEquals(rssSource(context))) {
            "Portable private install must bind only its inert RSS source"
        }
    }
    fun validateSelectedGraph(context: PortableInstallContext, request: AssemblyRequest, spec: PrivateDeploymentSpec,
        release: PortableReleaseInputs = PortableReleaseInputs.openSelected(context)) {
        release.requireContext(context)
        val binding = requireNotNull(spec.fragmentBinding)
        require(binding.portable == context.binding && binding.resources == release.graphResources &&
            binding.controllerSha256 == release.controllerSha256 && spec.name == context.member)
        val routes = PortablePrivateRoutes.from(context)
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(binding)
        require(request.portalRoutes?.sortedBy { it.host } == CanonicalGraphCaddyfile.siteRoutes(manifest,spec,routes)) {
            "Portable approved routes differ from selected graph ownership"
        }
        listOf(context.generationRoot.resolve("managed/control/run/broker.sock"),
            context.generationRoot.resolve("notebooks/control.sock")).forEach { PortableInstallContract.socket(it.toString()) }
    }
    fun projectMastodonScripts(context: PortableInstallContext, release: PortableReleaseInputs): ByteArray {
        val pin = release.artifact("mastodon-rendered-lua")
        val path = Path.of(pin.path)
        val bytes = Files.newInputStream(path,NOFOLLOW_LINKS).use { it.readNBytes(131073) }
        require(bytes.size in 1..131072 && ReleaseLocks.sha256(bytes) == pin.sha256)
        val source = json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        require(source.keys == setOf("schemaVersion","imageManifestSha256","versions","renderedSha256") &&
            source.getValue("schemaVersion").jsonPrimitive.int == 1 && source.getValue("imageManifestSha256").jsonPrimitive.content ==
            release.inventory.images.single { it.product == "mastodon" }.selectedManifestDigest.removePrefix("sha256:"))
        require(source.getValue("renderedSha256").jsonObject.let { rows -> rows.size == 13 && rows.all { (sha1,value) ->
            sha1.matches(Regex("[a-f0-9]{40}")) && PortableInstallContract.digest.matches(value.jsonPrimitive.content)
        } }) { "Unbound portable Mastodon rendered scripts" }
        return PortableInstallContract.canonical(JsonObject(source + ("generation" to JsonPrimitive(context.generation))))
    }
}
