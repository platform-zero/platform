package net.datamancy.platform

import java.nio.file.Path
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.READ
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.Json

/** Sealed source requirements for one repository-scoped, one-job runner. This
 * does NOT register a runner, create a Podman job or endorse a caller's claim
 * that a workflow actually executed. All native job effects need a separate
 * rootless owner and effective create/stop evidence before Actions is enabled.
 */
@Serializable internal data class ForgejoCiGraphUpstreamPending(val generation: String,
    val hostname: String, val network: String)

/** Only the portable source producer can project this from an authenticated context.
 * The wire values are not authority: checkPortable re-opens the release and recomputes the plan. */
@Serializable internal data class PortableForgejoCiRun(val siteId: String, val generation: String,
    val candidateSha256: String, val releaseManifestSha256: String, val sitePolicySha256: String,
    val releaseRoot: String, val generationRoot: String, val runtimeRoot: String, val forgejoHost: String,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val dedicatedHome: String? = null) {
    val tokenPath: String get() = "$generationRoot/ci/fresh-registration.token"
    val unitPrefix: String get() = "p0v3-$siteId-ci-$generation"
    val accountRoot: String get() = dedicatedHome?.let { "$it/.local/share/p0v3-ci/$siteId/$generation" } ?: "$generationRoot/ci/account"
    val guardSocket: String get() = if (dedicatedHome == null) "$runtimeRoot/ci/$generation.sock" else "$accountRoot/guard.sock"

    fun validate(generation: String) {
        val release = Path.of(releaseRoot); val target = Path.of(generationRoot); val runtime = Path.of(runtimeRoot)
        require(generation == this.generation && generation.matches(Regex("q-[a-f0-9]{12}")) &&
            siteId.matches(Regex("[a-z](?:[a-z0-9-]{0,10}[a-z0-9])?")) &&
            listOf(candidateSha256, releaseManifestSha256, sitePolicySha256).all { it.matches(Regex("[a-f0-9]{64}")) } &&
            forgejoHost.startsWith("forgejo.") && forgejoHost.length <= 253 &&
            forgejoHost.split('.').size >= 3 && forgejoHost.split('.').all { it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) } &&
            listOf(release, target, runtime).let { roots -> roots.all { r ->
                r.isAbsolute && r.normalize() == r && r.toString().matches(Regex("/[A-Za-z0-9_./-]+")) &&
                    roots.none { other -> r != other && r.startsWith(other) }
            } && roots.distinct().size == roots.size } && target.fileName.toString() == generation &&
            (dedicatedHome == null || PortableHostRuntime.cleanPath(dedicatedHome).let { home ->
                listOf(release,target,runtime).none { home.startsWith(it) || it.startsWith(home) }
            }) && guardSocket.encodeToByteArray().size <= 107) { "Foreign or unsafe portable CI scope" }
    }

    companion object {
        fun from(context: PortableInstallContext) = PortableForgejoCiRun(context.policy.siteId, context.generation,
            context.candidateSha256, context.bootstrap.releaseManifestSha256, context.bootstrap.sitePolicySha256,
            context.releaseRoot.toString(), context.generationRoot.toString(), context.runRoot.toString(),
            "forgejo.${context.policy.privateDomain}",
            if (context.detachedFixture) null else PortableHostRuntime.from(context).ciAccount().home)
            .also { it.validate(context.generation) }
    }
}

@Serializable internal data class ForgejoCiSourcePlan(val schemaVersion: Int = 1,
    val enrollment: TrustedForgejoWorkflowEnrollment, val workflow: ActivationInput,
    val runnerBinary: ActivationInput, val rootlessPodman: ActivationInput,
    val registrationToken: ActivationInput, val jobArchive: ManagedLaneImageBinding,
    val runnerImage: ManagedLaneImageBinding? = null,
    val transportImage: ManagedLaneImageBinding? = null,
    val upstreamCa: ActivationInput? = null,
    val privateUpstream: String? = null,
    /** Original r9 graph issuer is sealed only after Caddy starts. Declare its
     * exact late native adoption, never a fixture CA or invented future ACK. */
    val graphOwnedLateUpstream: Boolean = false,
    val generation: String, val freshIssuerBootstrap: Boolean = false,
    val freshRegistrationIssued: Boolean = false,
    val trustedRepositoryBundle: ActivationInput? = null,
    val dedicatedAccount: String = "webservices-lab-ci-runner",
    val dedicatedUid: Int = 784, val dedicatedGid: Int = 784,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val portableRun: PortableForgejoCiRun? = null) {
    fun validate(generation: String) {
        val hash = Regex("[a-f0-9]{64}")
        require(schemaVersion == 1 && this.generation == generation &&
            generation.matches(Regex("q-[a-f0-9]{12}")) &&
            enrollment.concurrency == 1 && enrollment.privateRepository &&
            enrollment.rootlessUid == dedicatedUid &&
            ((enrollment.checkoutActionCommit == null && enrollment.uploadActionCommit == null) ||
                (enrollment.checkoutActionCommit?.matches(Regex("[a-f0-9]{40}")) == true &&
                    enrollment.uploadActionCommit?.matches(Regex("[a-f0-9]{40}")) == true &&
                    enrollment.checkoutActionCommit != enrollment.uploadActionCommit)) &&
            (if (portableRun?.dedicatedHome == null) dedicatedAccount == "webservices-lab-ci-runner" && dedicatedUid == 784 && dedicatedGid == 784
             else dedicatedAccount.matches(Regex("[a-z][a-z0-9_-]{0,30}")) && dedicatedUid in 1..65534 && dedicatedGid in 1..65534) &&
            workflow.sha256 == enrollment.workflowSha256 &&
            runnerBinary.sha256.matches(hash) && rootlessPodman.sha256.matches(hash) &&
            (!freshIssuerBootstrap || !freshRegistrationIssued))
        if (portableRun != null) {
            portableRun.validate(generation)
            val release = Path.of(portableRun.releaseRoot)
            require(freshIssuerBootstrap && graphOwnedLateUpstream && !freshRegistrationIssued &&
                registrationToken == ActivationInput(portableRun.tokenPath, "0".repeat(64)) &&
                listOf(workflow, runnerBinary, jobArchive.archive, requireNotNull(runnerImage).archive,
                    requireNotNull(transportImage).archive, requireNotNull(trustedRepositoryBundle)).all {
                    Path.of(it.path).startsWith(release) && Path.of(it.path) != release && it.sha256.matches(hash)
                }) { "Portable CI requires the closed release and its exact run-local pending credential" }
        } else require(
            (if (freshIssuerBootstrap) registrationToken == ActivationInput(
                "/mnt/media/p0-v3/release-generations/$generation/ci/fresh-registration.token", "0".repeat(64))
            else registrationToken.sha256.matches(hash) &&
                (if (freshRegistrationIssued) registrationToken.path ==
                    "/mnt/media/p0-v3/release-generations/$generation/ci/fresh-registration.token" &&
                    registrationToken.sha256 != "0".repeat(64)
                else registrationToken.path.startsWith(
                    "/mnt/media/p0-v3/release-bootstrap-anchors/forgejo-ci/"))) &&
            workflow.path.startsWith("/mnt/media/p0-v3/release-bootstrap-anchors/forgejo-ci/"))
        if (freshIssuerBootstrap && portableRun == null) requireNotNull(trustedRepositoryBundle).also {
            require(it.path.startsWith("/mnt/media/p0-v3/release-bootstrap-anchors/forgejo-ci/repository/") &&
                it.sha256.matches(hash))
        }
        for (input in listOfNotNull(workflow, runnerBinary, rootlessPodman, registrationToken,
            jobArchive.archive, requireNotNull(runnerImage).archive,
            requireNotNull(transportImage).archive, upstreamCa)) {
            val path = Path.of(input.path)
            require(input.sha256.matches(hash) && path.isAbsolute && path.normalize() == path)
        }
        val runner = requireNotNull(runnerImage) {
            "Dedicated rootless runner image must be acquired separately from the job image"
        }
        require(runner.expectedImageId.matches(Regex("sha256:[a-f0-9]{64}")) &&
            runner.expectedImageId != jobArchive.expectedImageId &&
            runner.sourceImageReference.matches(Regex("[a-z0-9./_-]+@sha256:[a-f0-9]{64}")) &&
            runner.archive.path != jobArchive.archive.path &&
            runner.archive.sha256 != jobArchive.archive.sha256 &&
            runner.expectedLayerDiffIds.isNotEmpty() &&
            runner.archiveBytes in 1024..RecoveryCapsule.MAX_TOTAL &&
            runner.maximumUnpackedBytes in 1024..RecoveryCapsule.MAX_TOTAL)
        val transport = requireNotNull(transportImage) { "Authenticated CI transport image missing" }
        require(transport.expectedImageId.matches(Regex("sha256:[a-f0-9]{64}")) &&
            transport.expectedImageId !in setOf(runner.expectedImageId, jobArchive.expectedImageId) &&
            transport.archive.path != runner.archive.path && transport.archive.path != jobArchive.archive.path &&
            transport.archiveBytes in 1024..RecoveryCapsule.MAX_TOTAL &&
            transport.maximumUnpackedBytes in 1024..RecoveryCapsule.MAX_TOTAL &&
            transport.expectedLayerDiffIds.isNotEmpty())
        if (graphOwnedLateUpstream) require(!freshRegistrationIssued &&
            upstreamCa == null && privateUpstream == null) {
            "Only a fresh r9 graph-owned original Caddy issuer may be adopted after native readiness"
        } else {
            val ca = requireNotNull(upstreamCa)
            require(ca.path.startsWith("/mnt/media/p0-v3/release-bootstrap-anchors/forgejo-ci/") &&
                ForgejoCiTransportSource.validUpstream(requireNotNull(privateUpstream)))
        }
        require(jobArchive.expectedImageId == "sha256:${enrollment.jobImageId}" &&
            jobArchive.sourceImageReference == enrollment.jobImage &&
            jobArchive.archiveBytes in 1024..RecoveryCapsule.MAX_TOTAL &&
            jobArchive.maximumUnpackedBytes in 1024..RecoveryCapsule.MAX_TOTAL &&
            jobArchive.expectedLayerDiffIds.isNotEmpty())
    }

    companion object {
        /** Render only source-known files. A pending transport does not give a real CA,
         * socket, registration, unit publication or CI job observation. */
        fun previewPortable(context: PortableInstallContext, inputs: PortableReleaseInputs,
            plan: ForgejoCiSourcePlan): Map<String, String> {
            val units = ForgejoCiNativeUnits.renderPortable(plan, context, inputs)
            val run = requireNotNull(plan.portableRun)
            val workflow = inputs.workflowBytes(plan.workflow)
            val review = ForgejoWorkflowSource.inspect(plan.enrollment, plan.enrollment.trustedCommit, workflow)
            return units.mapKeys { (name, _) -> "unit-$name" } + mapOf(
                "runner-config.yaml" to ForgejoRunnerConfigSource.configPortable(plan, review, context),
                "transport-upstream.pending.json" to Json.encodeToString(
                    ForgejoCiGraphUpstreamPending(run.generation, run.forgejoHost, "ingress-control")))
        }

        private fun portableSource(context: PortableInstallContext, inputs: PortableReleaseInputs,
            plan: ForgejoCiSourcePlan): Map<String, ByteArray> {
            require(!context.detachedFixture) { "Detached CI rendering is not installed source custody" }
            inputs.controllerLauncher(context)
            require(PortableHostRuntime.from(context).tool("podman") == plan.rootlessPodman)
            require(PortableReleaseInputProducer.readForgejoCi(context, inputs) == plan) { "Foreign original CI source" }
            val files = previewPortable(context, inputs, plan).mapValues { (_, text) -> text.encodeToByteArray() } + mapOf(
                "workflow.yml" to inputs.workflowBytes(plan.workflow),
                "workflow.sha256" to (plan.workflow.sha256 + "\n").encodeToByteArray())
            require(files.keys.all { it.matches(Regex("[a-z0-9][a-z0-9.\\-]{0,127}")) })
            val definition = PortableInstallContract.canonical(buildJsonObject {
                put("schemaVersion", 1)
                put("scope", "portable-ci-source-only")
                put("run", PortableInstallContract.json.encodeToJsonElement(PortableRunBinding.serializer(), context.binding))
                put("files", buildJsonObject { files.forEach { (name, data) -> put(name, ReleaseLocks.sha256(data)) } })
            })
            return files + ("source-manifest.json" to definition)
        }

        /** Create-new within the original owned INSTALL assembly, without writing
         * any usable token, guard configuration, TLS material, account or systemd state. */
        fun preparePortable(context: PortableInstallContext, inputs: PortableReleaseInputs, plan: ForgejoCiSourcePlan) {
            require(PortableReleaseInputProducer.requireFreshAssemblyIntent(context, inputs).forgejoCi == plan)
            val files = portableSource(context, inputs, plan)
            val ci = context.generationRoot.resolve("ci")
            require(Files.notExists(ci, NOFOLLOW_LINKS)) { "Portable CI source materialization already attempted" }
            Files.createDirectory(ci, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(context.generationRoot)
            for ((name, bytes) in files) ReleasePrivateFiles.save(ci.resolve(name), bytes)
            requirePreparedBytes(ci, files)
        }

        private fun requirePreparedBytes(ci: Path, files: Map<String, ByteArray>) {
            ReleasePrivateFiles.directory(ci)
            require(Files.list(ci).use { it.limit((files.size + 1).toLong()).map { p -> p.fileName.toString() }.toList().toSet() } == files.keys) {
                "Incomplete or unselected portable CI source outputs"
            }
            for ((name, bytes) in files) require(ReleasePrivateFiles.read(ci.resolve(name), 1048576).contentEquals(bytes)) {
                "Changed materialized portable CI source: $name"
            }
        }

        fun requirePreparedPortable(context: PortableInstallContext, inputs: PortableReleaseInputs, plan: ForgejoCiSourcePlan) {
            requirePreparedBytes(context.generationRoot.resolve("ci"), portableSource(context, inputs, plan))
        }

        /** None of the source above is a native admission receipt. The existing
         * historical account/guard/transport are never portable defaults. */
        fun requireNativeAdmission(plan: ForgejoCiSourcePlan) {
            require(plan.portableRun == null) {
                "Portable CI native admission requires the selected dedicated account, guard/backend and original transport/token custody"
            }
        }

        /** Historical source-only sealed CI inputs. No live registration or runner effect. */
        fun prepare(root: Path, plan: ForgejoCiSourcePlan) {
            requireNativeAdmission(plan)
            ReleasePrivateFiles.directory(root)
            plan.validate(root.fileName.toString())
            val workflow = GenerationRuntime.privateInput(Path.of(plan.workflow.path))
            require(ReleaseLocks.sha256(workflow) == plan.workflow.sha256)
            val review = ForgejoWorkflowSource.inspect(plan.enrollment, plan.enrollment.trustedCommit, workflow)
            val config = ForgejoRunnerConfigSource.config(plan.enrollment, review,
                "/home/webservices-lab-ci-runner/.local/share/p0v3-ci/${plan.generation}/.runner")
            val caSource = plan.upstreamCa?.let { input ->
                GenerationRuntime.privateInput(Path.of(input.path)).also { bytes ->
                    require(ReleaseLocks.sha256(bytes) == input.sha256 &&
                        bytes.size in 512..65536 && bytes.decodeToString().contains("BEGIN CERTIFICATE"))
                }
            }
            val tls = PrivateWebPki.generate("forgejo-ci", listOf("forgejo-ci", "forgejo.datamancy.net"))
            require(tls.keys == setOf("ca.pem", "web.pem", "web-key.pem"))
            val ci = root.resolve("ci")
            Files.createDirectory(ci, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            FileChannel.open(root, READ).use { it.force(true) }
            ReleasePrivateFiles.save(ci.resolve("runner-config.yaml"), config.toByteArray())
            ReleasePrivateFiles.save(ci.resolve("transport-ca.pem"), tls.getValue("ca.pem").toByteArray())
            ReleasePrivateFiles.save(ci.resolve("transport-leaf.pem"), tls.getValue("web.pem").toByteArray())
            ReleasePrivateFiles.save(ci.resolve("transport-leaf-key.pem"), tls.getValue("web-key.pem").toByteArray())
            if (plan.graphOwnedLateUpstream) {
                ReleasePrivateFiles.save(ci.resolve("transport-upstream.pending.json"),
                    Json.encodeToString(ForgejoCiGraphUpstreamPending(plan.generation,
                        "forgejo.datamancy.net", "ingress-control")).toByteArray())
            } else {
                ReleasePrivateFiles.save(ci.resolve("transport-upstream-ca.pem"), requireNotNull(caSource))
                ReleasePrivateFiles.save(ci.resolve("transport-Caddyfile"), ForgejoCiTransportSource.config(
                    plan.generation, "/etc/ci/forgejo-ca.pem", requireNotNull(plan.privateUpstream)).toByteArray())
            }
            val guardBytes = requireNotNull(ForgejoCiSourcePlan::class.java.getResourceAsStream(
                "/runtime/forgejo_ci_socket_guard.py")) { "Packaged CI guard is missing" }.use { it.readBytes() }
            require(guardBytes.size in 1024..131072)
            val accountRoot = "/home/webservices-lab-ci-runner/.local/share/p0v3-ci/${plan.generation}"
            val guardConfig = buildJsonObject {
                put("schemaVersion", 1); put("generation", plan.generation)
                put("state", "$accountRoot/guard-state")
                put("listen", "$accountRoot/guard.sock")
                put("backend", "/run/user/784/podman/podman.sock")
                put("image", plan.enrollment.jobImage)
                put("imageId", plan.enrollment.jobImageId)
                put("network", "p0v3-ci-${plan.generation}-internal")
                put("caMount", "$accountRoot/transport-ca.pem:/etc/ssl/certs/p0v3-ci-forgejo-ca.pem:ro")
                put("memoryMiB", plan.enrollment.memoryMiB)
            }
            ReleasePrivateFiles.save(ci.resolve("guard-config.json"),
                (Json.encodeToString(kotlinx.serialization.json.JsonObject.serializer(), guardConfig) + "\n").toByteArray())
            ReleasePrivateFiles.save(ci.resolve("guard.py"), guardBytes)
            val staging = requireNotNull(ForgejoCiSourcePlan::class.java.getResourceAsStream(
                "/runtime/forgejo_ci_account_stage.py")) { "Packaged CI account handoff is missing" }.use { it.readBytes() }
            require(staging.size in 1024..32768)
            ReleasePrivateFiles.save(ci.resolve("account-stage.py"), staging)
            ReleasePrivateFiles.save(ci.resolve("guard.sha256"), (ReleaseLocks.sha256(guardBytes) + "\n").toByteArray())
            for ((unit, source) in ForgejoCiNativeUnits.render(plan))
                ReleasePrivateFiles.save(ci.resolve("unit-$unit"), source.toByteArray())
            ReleasePrivateFiles.save(ci.resolve("workflow.sha256"), (plan.workflow.sha256 + "\n").toByteArray())
        }

        /** Retain original registration lineage as inert metadata only. No
         * restored worker may claim the original token or replay an old job. */
        fun coldRecoveryTarget(source: GenerationRequest, projected: GenerationRequest): GenerationRequest {
            val original = source.forgejoCi ?: source.recoveredForgejoCiTarget ?: source.recoveredForgejoCi
                ?: error("Missing authenticated original CI plan")
            require(source.forgejoCi == null || source.recoveredForgejoCi == null &&
                source.recoveredForgejoCiTarget == null)
            require(projected.id != source.id && projected.forgejoCi == source.forgejoCi &&
                projected.recoveredForgejoCi == source.recoveredForgejoCi &&
                projected.recoveredForgejoCiTarget == source.recoveredForgejoCiTarget)
            original.validate(original.generation)
            return projected.copy(forgejoCi = null, recoveredForgejoCi = original,
                recoveredForgejoCiTarget = null, ciRecoveryGrant = null)
        }
    }
}
