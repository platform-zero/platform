package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.json.Json

/** Produce typed, actual source pins with no artifact import, token generation, account
 * enrollment or store probe. An expected pending token is not a credential or an ACK. */
internal object PortableReleaseInputProducer {
    internal data class ManagedSources(val worklane: ActivationInput, val podman: ActivationInput,
        val image: ManagedLaneImageBinding)

    fun forgejoCi(context: PortableInstallContext, inputs: PortableReleaseInputs): ForgejoCiSourcePlan {
        inputs.requireContext(context)
        val run = PortableForgejoCiRun.from(context)
        val account = if (context.detachedFixture) null else PortableHostRuntime.from(context).ciAccount()
        val workflow = inputs.artifact("ci-workflow")
        val job = inputs.image("ci-job-image")
        val enrollment = TrustedForgejoWorkflowEnrollment(inputs.ci.repository, workflow.sha256,
            inputs.ci.trustedCommit, job.sourceImageReference, job.expectedImageId.removePrefix("sha256:"),
            account?.uid?.toInt() ?: 784, 2048, 8192)
        val plan = ForgejoCiSourcePlan(enrollment = enrollment, workflow = workflow,
            runnerBinary = inputs.artifact("ci-runner"),
            rootlessPodman = PortableHostRuntime.from(context).pinnedTool("podman"),
            registrationToken = ActivationInput(run.tokenPath, "0".repeat(64)), jobArchive = job,
            runnerImage = inputs.image("ci-runner-image"), transportImage = inputs.image("ci-transport-image"),
            graphOwnedLateUpstream = true, freshIssuerBootstrap = true, generation = context.generation,
            trustedRepositoryBundle = inputs.repository(), portableRun = run,
            dedicatedAccount = account?.name ?: "webservices-lab-ci-runner", dedicatedUid = account?.uid?.toInt() ?: 784,
            dedicatedGid = account?.gid?.toInt() ?: 784)
        plan.validate(context.generation)
        ForgejoWorkflowSource.inspect(enrollment, enrollment.trustedCommit, inputs.workflowBytes(workflow))
        return plan
    }

    private val ciWire = Json { encodeDefaults = true; ignoreUnknownKeys = false }

    private fun requireInstalledCiTools(context: PortableInstallContext, inputs: PortableReleaseInputs) {
        if (context.detachedFixture) return // Projection only; real materialization rejects detached contexts.
        val host = PortableHostRuntime.from(context)
        host.requireOwner()
        inputs.controllerLauncher(context)
        host.tool("podman")
        hostArtifact(context, "python3")
    }

    internal fun hostArtifact(context: PortableInstallContext, role: String): ActivationInput {
        require(!context.detachedFixture && role in setOf("python3", "git", "node", "ci-account"))
        val pin = requireNotNull(context.bootstrap.tools[role]) { "Missing trusted portable host role: $role" }
        val path = PortableHostRuntime.cleanPath(pin.path)
        require(!path.startsWith(context.releaseRoot) && !path.startsWith(context.dataRoot) && !path.startsWith(context.runRoot))
        PortableHostRuntime.requireRootAncestors(path.parent)
        val attrs = Files.readAttributes(path, "unix:uid,mode,nlink", NOFOLLOW_LINKS)
        val executable = role != "ci-account"
        require(Files.isRegularFile(path, NOFOLLOW_LINKS) && path.toRealPath() == path &&
            (attrs.getValue("uid") as Number).toLong() == 0L && (attrs.getValue("nlink") as Number).toLong() == 1L &&
            (attrs.getValue("mode") as Number).toInt() and 0xE12 == 0 && Files.isExecutable(path) == executable &&
            Files.size(path) in 1..(if (executable) 268435456L else 8192L) && PortableInstallContract.digest.matches(pin.sha256) &&
            RecoveryCapsule.fileHash(path) == pin.sha256) { "Unsafe or changed pinned portable host role: $role" }
        return ActivationInput(path.toString(), pin.sha256)
    }
    private fun ciPath(context: PortableInstallContext) = context.sourceRoot.resolve("forgejo-ci-source.json")
    private fun ciBytes(plan: ForgejoCiSourcePlan) = PortableInstallContract.canonical(
        ciWire.encodeToJsonElement(ForgejoCiSourcePlan.serializer(), plan))

    /** One protected create-new source record beneath the already-authorized run source root.
     * Never provisions the account, writes the pending token or resumes a prior attempt. */
    fun issueForgejoCi(context: PortableInstallContext, inputs: PortableReleaseInputs): ActivationInput {
        val path = ciPath(context)
        return ReleasePrivateFiles.locked(context.sourceRoot) {
            require(listOf(path, context.generationRoot, context.memberRoot, PortableInstallSource.requestPath(context),
                context.memberBase.resolve("${context.member}.json")).all { Files.notExists(it, NOFOLLOW_LINKS) }) {
                "Portable CI source or target already exists or is uncertain"
            }
            requireInstalledCiTools(context, inputs)
            val bytes = ciBytes(forgejoCi(context, inputs))
            ReleasePrivateFiles.save(path, bytes)
            require(ReleasePrivateFiles.read(path, 1048576).contentEquals(bytes)) { "Portable CI source readback changed" }
            ActivationInput(path.toString(), ReleaseLocks.sha256(bytes))
        }
    }

    /** Recompute exact selected source against verified installed assets; the run record
     * cannot be used to redirect local paths or adopt a token or native effect. */
    fun readForgejoCi(context: PortableInstallContext, inputs: PortableReleaseInputs): ForgejoCiSourcePlan {
        val original = ReleasePrivateFiles.read(ciPath(context), 1048576)
        requireInstalledCiTools(context, inputs)
        val selected = forgejoCi(context, inputs)
        require(original.contentEquals(ciBytes(selected))) { "Foreign or changed portable CI source record" }
        return selected
    }

    /** These materializers can only consume the normal owner assembly intent; a
     * detached deck, rendered unit or preexisting generation directory isn't authority. */
    internal fun requireFreshAssemblyIntent(context: PortableInstallContext, inputs: PortableReleaseInputs): AssemblyRequest {
        require(!context.detachedFixture) { "Detached rendering is not original assembly authority" }
        inputs.requireContext(context)
        PortableHostRuntime.from(context).requireOwner()
        val root = context.generationRoot
        ReleasePrivateFiles.directory(root)
        require(Files.notExists(root.resolve("assembly.result.json"), NOFOLLOW_LINKS) &&
            Files.notExists(root.resolve("bundle.json"), NOFOLLOW_LINKS)) { "Assembly finished or is uncertain; keep original inputs" }
        val intent = ReleasePrivateFiles.read(root.resolve("assembly.intent.json"))
        val summary = ciWire.decodeFromString<AssemblySummary>(intent.decodeToString(throwOnInvalidSequence = true))
        val ownership = ciWire.decodeFromString<BoundSiteOwnership>(ReleasePrivateFiles.read(root.resolve("ownership.intent.json"))
            .decodeToString(throwOnInvalidSequence = true))
        require(ownership.assembly == summary && ownership.contract.assemblySha256 == ReleaseLocks.sha256(intent) &&
            ownership.contract.site == context.policy.siteId) { "Foreign portable assembly ownership intent" }
        val original = summary.request
        val selected = ciWire.decodeFromString<AssemblyRequest>(ReleasePrivateFiles.read(PortableInstallSource.requestPath(context))
            .decodeToString(throwOnInvalidSequence = true))
        require(original == selected && original.id == context.generation && original.portable == context.binding &&
            original.candidateSha256 == context.candidateSha256 && original.releaseCandidateSha256 == context.candidateSha256 &&
            original.inventorySha256 == inputs.inventorySha256 && original.quadletControllerSha256 == inputs.controllerSha256) {
            "Foreign portable original assembly intent"
        }
        return original
    }

    fun managed(context: PortableInstallContext, inputs: PortableReleaseInputs): ManagedSources {
        inputs.requireContext(context)
        return ManagedSources(inputs.artifact("worklane"), PortableHostRuntime.from(context).pinnedTool("podman"),
            inputs.image("worklane-image"))
    }

    fun requireManagedPlan(context: PortableInstallContext, inputs: PortableReleaseInputs, plan: ManagedLanePlan) {
        plan.validate(context.generation, context)
        val exact = managed(context, inputs)
        require(plan.native.brokerHost?.portable == context.binding && plan.native.worklane == exact.worklane && plan.native.podman == exact.podman &&
            plan.native.imageArchive == exact.image &&
            Path.of(plan.native.manifest.path) == context.generationRoot.resolve("managed/inputs/target-lane.toml") &&
            Path.of(plan.native.storageConfig.path) == context.generationRoot.resolve("managed/control/storage.conf") &&
            Path.of(requireNotNull(plan.native.broker).configuration.path) == context.generationRoot.resolve("managed/inputs/broker.json") &&
            plan.native.broker.controllerSha256 == inputs.controllerSha256) { "Foreign portable managed source selection" }
    }

    fun caddyTool(context: PortableInstallContext, inputs: PortableReleaseInputs): ActivationInput {
        inputs.requireContext(context)
        return inputs.artifact("caddy-tool")
    }
}
