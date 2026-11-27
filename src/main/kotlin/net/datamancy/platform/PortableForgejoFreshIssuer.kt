package net.datamancy.platform

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URI
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.SecureDirectoryStream
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.channels.FileChannel
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.Base64
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import com.sun.security.auth.module.UnixSystem
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

internal data class PortableForgejoFreshUpstream(val endpoint: String, val host: String, val ca: ByteArray,
    val leafSha256: String, val caddyCid: String, val forgejoCid: String)
internal data class PortableForgejoFreshProof(val repositoryId: Long, val repository: String, val commit: String,
    val proofSha256: String)
@Serializable internal data class PortableForgejoFreshRegistration(val repositoryId: Long, val runnerId: Long, val runnerUuid: String)
internal data class PortableForgejoFreshIssued(val registrationToken: ActivationInput, val proof: PortableForgejoFreshProof) {
    val repositoryId get() = proof.repositoryId
}
internal data class PortableForgejoFreshOriginal(val proof: PortableForgejoFreshProof, val registration: PortableForgejoFreshRegistration) {
    val repositoryId get() = proof.repositoryId
}

/** Only the first fresh owner can create the local repository or mint runner authority. No
 * mutation is retried, no secret is used for restart, and RESTORE has a distinct admission. */
internal object PortableForgejoFreshIssuer {
    @Serializable private data class Source(val binding: PortableRunBinding, val bundleSha256: String,
        val repository: String, val commit: String, val archiveSha256: String, val workflowSha256: String,
        val account: PortableCiAccountDescriptor)
    @Serializable private data class Authority(val source: Source, val episode: PortableOwnerEpisode,
        val caddyCid: String, val forgejoCid: String, val caSha256: String, val leafSha256: String)
    @Serializable private data class OriginalRepo(val authoritySha256: String, val organizationId: Long,
        val repositoryId: Long, val repository: String, val commit: String, val pushAckSha256: String,
        val nativeReadbackSha256: Map<String, String>)
    @Serializable private data class Step(val authoritySha256: String, val action: String, val requestSha256: String)
    @Serializable private data class Ack(val intentSha256: String, val status: Int, val responseSha256: String)
    @Serializable private data class Issued(val intentSha256: String, val repositoryProofSha256: String, val seedSha256: String)
    @Serializable private data class Bound(val issueSha256: String, val repositoryProofSha256: String,
        val registration: PortableForgejoFreshRegistration)

    private const val BOOTSTRAP = "p0v3-bootstrap"
    private const val RESPONSE_MAX = 131072
    private val sha = Regex("[a-f0-9]{64}")
    private val gitSha = Regex("[a-f0-9]{40}")
    private val repoSegment = Regex("[a-z0-9][a-z0-9_.-]{0,63}")
    private val privateDir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val sterile = mapOf("LANG" to "C", "LC_ALL" to "C")

    fun prospectivePath(host: PortableHostRuntime): Path = host.generationRoot.resolve("forgejo-ci-fresh")
    private fun seed(host: PortableHostRuntime) = host.generationRoot.resolve("ci/fresh-registration.token")
    private fun hash(bytes: ByteArray) = ReleaseLocks.sha256(bytes)
    private fun digest(path: Path, limit: Int = RESPONSE_MAX) = hash(ReleasePrivateFiles.read(path, limit))
    private fun wire(obj: JsonObject) = obj.toString().encodeToByteArray()
    private fun payload(bytes: ByteArray) = Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun nameParts(full: String) = full.split('/').also {
        require(it.size == 2 && it.all(repoSegment::matches) && it.none { n -> n.endsWith(".git") || n.endsWith('.') })
    }

    private fun source(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle): Source {
        host.requireOwner()
        val context = host.context
        PortablePrivateRoutes.requireContext(bundle, context)
        release.requireContext(context)
        require(!context.detachedFixture && bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null &&
            bundle.ownedUpdate == null)
        val plan = requireNotNull(bundle.request.forgejoCi)
        require(plan == PortableReleaseInputProducer.forgejoCi(context, release) && plan.freshIssuerBootstrap &&
            !plan.freshRegistrationIssued && plan.registrationToken.path == seed(host).toString() &&
            plan.enrollment.checkoutActionCommit == null && plan.enrollment.uploadActionCommit == null)
        nameParts(release.ci.repository)
        require(release.ci.trustedCommit.matches(gitSha) && release.ci.trustedCommit.any { it != '0' })
        val raw = ReleasePrivateFiles.read(host.generationRoot.resolve("bundle.json"), 4194304)
        require(PortableOwnerEpisodes.json.decodeFromString<GenerationBundle>(raw.decodeToString(throwOnInvalidSequence = true)) == bundle)
        val account = host.ciAccount()
        val archive = release.repository()
        require(plan.trustedRepositoryBundle == archive)
        release.workflowBytes(plan.workflow).let { ForgejoWorkflowSource.inspect(plan.enrollment, release.ci.trustedCommit, it) }
        host.tool("git")
        return Source(context.binding, hash(raw), release.ci.repository, release.ci.trustedCommit, archive.sha256,
            plan.workflow.sha256, account)
    }

    /** No credential, repository, Git write or live store prerequisite. */
    fun requireInitialAdmission(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle) {
        source(host, release, bundle)
        require(listOf(prospectivePath(host), seed(host)).all { Files.notExists(it, NOFOLLOW_LINKS) }) {
            "Fresh Forgejo admission cannot replay an original issuer attempt"
        }
    }

    /** Call under the owner locks before graph START, not on restart or RESTORE. */
    fun prepare(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle) {
        host.requireOwnerLocks()
        requireInitialAdmission(host, release, bundle)
        val selected = source(host, release, bundle)
        val root = prospectivePath(host)
        Files.createDirectory(root, privateDir)
        ReleasePrivateFiles.sync(root.parent)
        PortableOwnerEpisodes.save(root.resolve("source.intent.json"), selected)
        val work = Files.createDirectory(root.resolve("review.git"), privateDir)
        val pin = release.repository()
        val gitEnv = sterile + mapOf("GIT_CONFIG_SYSTEM" to "/dev/null", "GIT_CONFIG_GLOBAL" to "/dev/null",
            "GIT_TERMINAL_PROMPT" to "0", "GIT_ALLOW_PROTOCOL" to "file")
        fun git(vararg args: String) = PortableHostCommand(listOf(host.tool("git").path, "-C", work.toString()) + args,
            gitEnv).run(120, RESPONSE_MAX).also { require(it.exitCode == 0) { "Reviewed CI Git bundle verification failed" } }.output
        git("init", "--bare", "--quiet", "--object-format=sha1", "--template=")
        git("bundle", "verify", pin.path)
        git("fetch", "--no-tags", "--no-auto-gc", "--quiet", pin.path, "refs/heads/main:refs/heads/main")
        require(git("rev-parse", "--verify", "refs/heads/main^{commit}").trimEnd('\n', '\r') == selected.commit)
        val entry = Regex("100644 blob [a-f0-9]{40}\\t(\\.forgejo/workflows/[a-z0-9_-]+\\.ya?ml)")
            .matchEntire(git("ls-tree", "-r", selected.commit, "--", ".forgejo/workflows/", ".github/workflows/").trimEnd('\n', '\r'))
            ?: error("Reviewed commit must include precisely the approved workflow, with no alternate GitHub workflow")
        val workflow = git("cat-file", "blob", "${selected.commit}:${entry.groupValues[1]}").encodeToByteArray()
        val plan = requireNotNull(bundle.request.forgejoCi)
        require(workflow.contentEquals(release.workflowBytes(plan.workflow)) && release.repository() == pin)
        ForgejoWorkflowSource.inspect(plan.enrollment, selected.commit, workflow)
        host.requireOwnerLocks()
        PortableOwnerEpisodes.save(root.resolve("source.result.json"), selected)
    }

    private fun prepared(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle): Source {
        val selected = source(host, release, bundle)
        val root = prospectivePath(host)
        require(PortableOwnerEpisodes.read<Source>(root.resolve("source.intent.json"), 16384) == selected &&
            PortableOwnerEpisodes.read<Source>(root.resolve("source.result.json"), 16384) == selected)
        return selected
    }

    private fun firstLive(host: PortableHostRuntime, bundle: GenerationBundle, episode: String, expected: String): PortableOwnerEpisodes.Entry {
        val entry = PortableOwnerEpisodes.current(host.generationRoot)
        val owned = entry.episode
        host.requireOwnerLocks(owned.ownerPid, owned.ownerStartTicks)
        require(owned.ownerPid == ProcessHandle.current().pid() && owned.ordinal == 1 && !owned.recovered &&
            owned.episodeId == episode && owned.binding == host.context.binding && owned.bundleSha256 == expected &&
            Files.notExists(entry.directory.resolve("stop.intent.json"), NOFOLLOW_LINKS) &&
            RuntimeMaintenance.read(host.memberRoot, bundle.members.single().runtimeFingerprint) == null)
        return entry
    }

    private fun liveUpstream(host: PortableHostRuntime, bundle: GenerationBundle, entry: PortableOwnerEpisodes.Entry): PortableForgejoFreshUpstream {
        val context = host.context
        val expected = entry.episode.bundleSha256
        val pin = bundle.members.single()
        val spec = pin.spec
        val forgejo = spec.processes.single { it.id == "forgejo" && !it.oneShot }
        val effects = entry.effects(host.generationRoot)
        val main = PortableOwnerEpisodes.read<List<RuntimeStatus>>(effects.resolve("${spec.name}.stage.result.json"), 65536)
        require(main.size == spec.processes.size && main.map { it.id }.toSet() == spec.processes.map { it.id }.toSet() &&
            listOf("caddy", "forgejo").all { RuntimeStatus(it, "running", null) in main })
        val forgejoLaunch = PortableOwnerEpisodes.read<QuadletLaunchResult>(effects.resolve("quadlet-launch-${spec.name}-forgejo.result.json"), 8192)
        val forgejoAck = PortableOwnerEpisodes.read<QuadletMemberStart>(effects.resolve("quadlet-member-${spec.name}-forgejo.result.json"), 8192)
        require(forgejoAck.schemaVersion == 1 && forgejoAck.bundleSha256 == expected && forgejoAck.member == spec.name &&
            forgejoAck.process == forgejo.id && forgejoAck.containerId == forgejoLaunch.containerId &&
            forgejoAck.status == RuntimeStatus("forgejo", "running", null))
        PortableOwnerReadback(host).requireServing(spec, forgejo, forgejoLaunch, pin.runtimeFingerprint)
        val caddy = PortableRouteOwnerProof(host, bundle, expected).requireServing("caddy")
        val routes = PortablePrivateRoutes.from(context)
        val name = routes.host("forgejo")
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
        val reader = CanonicalCaddyServedLeafReadback.portable(context, bundle, expected, manifest)
        val leaf = reader.verify(name)
        val recordBytes = ReleasePrivateFiles.read(Path.of(leaf.path), 8192)
        require(hash(recordBytes) == leaf.sha256)
        val record = PortableOwnerEpisodes.json.decodeFromString<CaddyServedLeafReadback>(recordBytes.decodeToString(throwOnInvalidSequence = true))
        val route = CanonicalPrivateIngressTrust.project(manifest, spec, routes).getValue(name)
        val caPath = if (route.mode == PrivateIngressTrustMode.POST_START_CADDY_CA)
            Path.of(CanonicalCaddyInternalCaCustody.portable(context, bundle, expected, manifest).activationInput().path)
        else host.memberRoot.resolve("inputs").resolve(requireNotNull(route.caInput))
        val ca = ReleasePrivateFiles.read(caPath, 65536)
        require(hash(ca) == record.caSha256 && record.servedLeafDerSha256.matches(sha))
        return PortableForgejoFreshUpstream(reader.verifiedPrivateEndpoint(name), name, ca, record.servedLeafDerSha256,
            caddy.start.containerId, forgejoAck.containerId)
    }

    fun issue(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle,
        episode: String): PortableForgejoFreshIssued = issue(host, release, bundle, episode, null)

    fun issue(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle,
        episode: String, upstream: PortableForgejoFreshUpstream?): PortableForgejoFreshIssued {
        val source = prepared(host, release, bundle)
        val entry = firstLive(host, bundle, episode, source.bundleSha256)
        val selected = liveUpstream(host, bundle, entry)
        if (upstream != null) require(upstream.endpoint == selected.endpoint && upstream.host == selected.host &&
            upstream.ca.contentEquals(selected.ca) && upstream.leafSha256 == selected.leafSha256 &&
            upstream.caddyCid == selected.caddyCid && upstream.forgejoCid == selected.forgejoCid)
        val root = prospectivePath(host)
        val authorityPath = root.resolve("authority.intent.json")
        require(listOf(authorityPath, seed(host)).all { Files.notExists(it, NOFOLLOW_LINKS) }) {
            "Original Forgejo issuance already attempted; do not retry"
        }
        val authority = Authority(source, entry.episode, selected.caddyCid, selected.forgejoCid, hash(selected.ca), selected.leafSha256)
        PortableOwnerEpisodes.save(authorityPath, authority)
        val authorityHash = digest(authorityPath)
        val password = bootstrap(host, bundle, episode, source.bundleSha256, authorityHash)
        try {
            val remote = Wire(host, selected, password) { firstLive(host, bundle, episode, source.bundleSha256) }
            val (org, repo) = nameParts(source.repository)
            fun step(name: String, method: String, target: String, type: String, body: ByteArray,
                status: Int, responseType: String? = null): ByteArray =
                commitStep(root, authorityHash, name, body, status, responseType) { remote.request(method, target, type, body) }
            val orgRequest = wire(buildJsonObject { put("username", org); put("visibility", "private") })
            val orgBytes = step("create-org", "POST", "/api/v1/orgs", "application/json", orgRequest, 201)
            val organization = payload(orgBytes)
            val organizationId = organization.getValue("id").jsonPrimitive.long
            require(organizationId > 0 && organization.getValue("username").jsonPrimitive.content == org &&
                organization.getValue("visibility").jsonPrimitive.content == "private")
            val repoRequest = wire(buildJsonObject {
                put("name", repo); put("private", true); put("auto_init", false); put("default_branch", "main")
            })
            val repoBytes = step("create-repo", "POST", "/api/v1/orgs/$org/repos", "application/json", repoRequest, 201)
            val nativeRepoId = requireRepository(payload(repoBytes), source.repository, organizationId, empty = true)
            val repositoryPath = "/api/v1/repos/${source.repository}"
            val gitPath = "/${source.repository}.git"
            val advert = remote.request("GET", "$gitPath/info/refs?service=git-receive-pack")
            require(advert.status == 200 && advert.contentType == "application/x-git-receive-pack-advertisement")
            requireEmptyAdvertisement(advert.body)
            val archive = release.repository()
            val bytes = Files.newInputStream(Path.of(archive.path), NOFOLLOW_LINKS).use { it.readNBytes(134217729) }
            require(bytes.size in 1..134217728 && hash(bytes) == archive.sha256 && archive.sha256 == source.archiveSha256)
            val request = receivePack(source.commit, bytes)
            val pushResult = step("push-main", "POST", "$gitPath/git-receive-pack", "application/x-git-receive-pack-request",
                request, 200, "application/x-git-receive-pack-result")
            requirePushAck(pushResult)
            val readback = sortedMapOf<String, String>()
            fun read(role: String, path: String): JsonObject = remote.request("GET", path).let {
                require(it.status == 200)
                readback[role] = hash(it.body)
                payload(it.body)
            }
            require(requireRepository(read("repo", repositoryPath), source.repository, organizationId, empty = false) == nativeRepoId &&
                read("main", "$repositoryPath/branches/main").getValue("commit").jsonObject.getValue("id").jsonPrimitive.content == source.commit &&
                read("commit", "$repositoryPath/git/commits/${source.commit}").getValue("sha").jsonPrimitive.content == source.commit) {
                "Independent private Forgejo readback did not prove the exact original repository and commit"
            }
            val proofPath = root.resolve("repository.result.json")
            PortableOwnerEpisodes.save(proofPath, OriginalRepo(authorityHash, organizationId, nativeRepoId, source.repository,
                source.commit, digest(root.resolve("push-main.ack.json")), readback))
            val proof = PortableForgejoFreshProof(nativeRepoId, source.repository, source.commit, digest(proofPath))
            // This repository GET can mint. Give it its own durable write-ahead and never retry it.
            val tokenResponse = step("issue-repo-seed", "GET", "$repositoryPath/actions/runners/registration-token",
                "application/json", byteArrayOf(), 200)
            try {
                val token = payload(tokenResponse).also { require(it.keys == setOf("token")) }.getValue("token").jsonPrimitive.content.encodeToByteArray()
                try {
                    require(token.size in 20..4096 && token.all { it.toInt() in 33..126 })
                    val seedPath = seed(host)
                    ReleasePrivateFiles.directory(seedPath.parent)
                    ReleasePrivateFiles.save(seedPath, token)
                    val pin = ActivationInput(seedPath.toString(), hash(token))
                    PortableOwnerEpisodes.save(root.resolve("issue.result.json"), Issued(digest(root.resolve("issue-repo-seed.intent.json")),
                        proof.proofSha256, pin.sha256))
                    return PortableForgejoFreshIssued(pin, proof)
                } finally { token.fill(0) }
            } finally { tokenResponse.fill(0) }
        } finally { password.fill(0) }
    }

    /** Also the filesystem-only no-replay fixture seam. */
    internal fun commitStep(root: Path, authorityHash: String, name: String, request: ByteArray,
        status: Int, responseType: String? = null, effect: () -> Response): ByteArray {
        require(name in setOf("create-org", "create-repo", "push-main", "issue-repo-seed") && authorityHash.matches(sha))
        val intent = root.resolve("$name.intent.json")
        PortableOwnerEpisodes.save(intent, Step(authorityHash, name, hash(request)))
        val response = effect()
        try {
            val ack = Ack(digest(intent), response.status, hash(response.body))
            if (response.status != status || (responseType != null && response.contentType != responseType)) {
                PortableOwnerEpisodes.save(root.resolve("$name.failure.observation.json"), ack)
                error("Original Forgejo $name response did not acknowledge the selected operation; never replay")
            }
            PortableOwnerEpisodes.save(root.resolve("$name.ack.json"), ack)
            return response.body
        } catch (failure: Exception) {
            response.body.fill(0)
            throw failure
        }
    }

    private fun readIssued(host: PortableHostRuntime, source: Source): Pair<PortableForgejoFreshIssued, Authority> {
        val root = prospectivePath(host)
        val authority = PortableOwnerEpisodes.read<Authority>(root.resolve("authority.intent.json"), 16384)
        val first = PortableOwnerEpisodes.list(host.generationRoot).first().episode
        require(authority.source == source && authority.episode == first && first.ordinal == 1 && !first.recovered &&
            first.binding == source.binding && first.bundleSha256 == source.bundleSha256)
        val proofPath = root.resolve("repository.result.json")
        val repo = PortableOwnerEpisodes.read<OriginalRepo>(proofPath, 8192)
        val issue = PortableOwnerEpisodes.read<Issued>(root.resolve("issue.result.json"), 8192)
        fun checkAck(step: String, code: Int) {
            val intent = root.resolve("$step.intent.json")
            val original = PortableOwnerEpisodes.read<Step>(intent, 8192)
            val ack = PortableOwnerEpisodes.read<Ack>(root.resolve("$step.ack.json"), 8192)
            require(original.action == step && original.authoritySha256 == repo.authoritySha256 && original.requestSha256.matches(sha) &&
                ack.intentSha256 == digest(intent) && ack.status == code && ack.responseSha256.matches(sha))
        }
        checkAck("create-org", 201); checkAck("create-repo", 201); checkAck("push-main", 200); checkAck("issue-repo-seed", 200)
        require(repo.authoritySha256 == digest(root.resolve("authority.intent.json")) && repo.organizationId > 0 && repo.repositoryId > 0 &&
            repo.repository == source.repository && repo.commit == source.commit && repo.pushAckSha256 == digest(root.resolve("push-main.ack.json")) &&
            repo.nativeReadbackSha256.keys == setOf("repo", "main", "commit") && repo.nativeReadbackSha256.values.all(sha::matches) &&
            issue.intentSha256 == digest(root.resolve("issue-repo-seed.intent.json")) && issue.repositoryProofSha256 == digest(proofPath) &&
            issue.seedSha256.matches(sha))
        return PortableForgejoFreshIssued(ActivationInput(seed(host).toString(), issue.seedSha256),
            PortableForgejoFreshProof(repo.repositoryId, repo.repository, repo.commit, issue.repositoryProofSha256)) to authority
    }

    /** The callback owner supplies native server-side registration readback, not CLI flags or a local file alone. */
    fun completeRegistration(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle, episode: String,
        issued: PortableForgejoFreshIssued, registration: PortableForgejoFreshRegistration): PortableForgejoFreshOriginal {
        val source = prepared(host, release, bundle)
        val entry = firstLive(host, bundle, episode, source.bundleSha256)
        val (original, authority) = readIssued(host, source)
        require(issued == original && authority.episode == entry.episode)
        requireRegistration(issued.repositoryId, registration)
        val upstream = liveUpstream(host, bundle, entry)
        require(upstream.forgejoCid == authority.forgejoCid && upstream.caddyCid == authority.caddyCid &&
            upstream.leafSha256 == authority.leafSha256 && hash(upstream.ca) == authority.caSha256)
        val root = prospectivePath(host)
        val token = seed(host)
        // Once handed across, the original can only be completed, never issued again.
        PortableOwnerEpisodes.save(root.resolve("registration.intent.json"), registration)
        val originalSeed = ReleasePrivateFiles.read(token, 4096)
        try {
            require(hash(originalSeed) == issued.registrationToken.sha256)
            Files.delete(token)
            ReleasePrivateFiles.sync(token.parent)
        } finally { originalSeed.fill(0) }
        PortableOwnerEpisodes.save(root.resolve("registration.result.json"), Bound(digest(root.resolve("issue.result.json")),
            issued.proof.proofSha256, registration))
        return PortableForgejoFreshOriginal(issued.proof, registration)
    }

    fun requireOriginal(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle): PortableForgejoFreshOriginal {
        val (issued, _) = readIssued(host, prepared(host, release, bundle))
        val root = prospectivePath(host)
        val bound = PortableOwnerEpisodes.read<Bound>(root.resolve("registration.result.json"), 8192)
        require(bound.issueSha256 == digest(root.resolve("issue.result.json")) && bound.repositoryProofSha256 == issued.proof.proofSha256 &&
            bound.registration == PortableOwnerEpisodes.read<PortableForgejoFreshRegistration>(root.resolve("registration.intent.json"), 8192) &&
            Files.notExists(seed(host), NOFOLLOW_LINKS))
        requireRegistration(issued.repositoryId, bound.registration)
        return PortableForgejoFreshOriginal(issued.proof, bound.registration)
    }

    internal fun requireRegistration(repoId: Long, original: PortableForgejoFreshRegistration) {
        require(repoId > 0 && original.repositoryId == repoId && original.runnerId > 0 &&
            UUID.fromString(original.runnerUuid).toString() == original.runnerUuid)
    }

    internal fun requireRepository(repo: JsonObject, fullName: String, orgId: Long, empty: Boolean): Long {
        val (org, name) = nameParts(fullName)
        val owner = repo.getValue("owner").jsonObject
        val id = repo.getValue("id").jsonPrimitive.long
        require(id > 0 && orgId > 0 && owner.getValue("id").jsonPrimitive.long == orgId &&
            owner.getValue("login").jsonPrimitive.content == org && repo.getValue("name").jsonPrimitive.content == name &&
            repo.getValue("full_name").jsonPrimitive.content == fullName && repo.getValue("private") == JsonPrimitive(true) &&
            repo.getValue("empty") == JsonPrimitive(empty) && repo.getValue("default_branch").jsonPrimitive.content == "main")
        return id
    }

    private fun bootstrap(host: PortableHostRuntime, bundle: GenerationBundle, episode: String, expected: String, intent: String): ByteArray {
        val controller = requireNotNull(bundle.members.single().spec.fragmentBinding?.controllerSha256)
        val lib = PinnedBackupController.portableLauncher(host, controller).parent.parent.resolve("lib")
        val jars = Files.list(lib).use { paths -> paths.filter { it.fileName.toString().endsWith(".jar") }.sorted().toList() }
        require(jars.size in 1..31 && lib.resolve("p0-v3-platform.jar") in jars)
        val result = PortableHostCommand(listOf(host.tool("sudo").path, "-n", host.tool("java").path, "-cp", jars.joinToString(":"),
            "net.datamancy.platform.MainKt", "runtime", "forgejo-fresh-bootstrap-portable", host.context.policy.siteId,
            host.context.generation, expected, episode, intent, controller), sterile).run(20, 256)
        require(result.exitCode == 0 && result.output.length == 64 && result.output.all { it.code in 33..126 }) {
            "Selected original Forgejo bootstrap authority unavailable"
        }
        return result.output.encodeToByteArray()
    }

    private fun rootReadOwner(host: PortableHostRuntime, path: Path, limit: Int): ByteArray {
        val trusted = host.context.dataRoot.parent
        require(path.startsWith(host.generationRoot) && path.normalize() == path)
        val attrs = Files.readAttributes(path, "unix:uid,gid,mode,nlink,dev,ino,size", NOFOLLOW_LINKS)
        require(path.toRealPath() == path && (attrs.getValue("mode") as Int) and 0xFFFF == 0x8180 &&
            (attrs.getValue("uid") as Number).toLong() == host.ownerUid &&
            (attrs.getValue("gid") as Number).toLong() == host.ownerGid && (attrs.getValue("nlink") as Number).toLong() == 1L)
        fun read(dir: SecureDirectoryStream<Path>, parts: List<Path>): ByteArray = if (parts.size == 1)
            dir.newByteChannel(parts.single(), setOf(READ, NOFOLLOW_LINKS)).use {
                java.nio.channels.Channels.newInputStream(it).readNBytes(limit + 1)
            } else dir.newDirectoryStream(parts.first(), NOFOLLOW_LINKS).use { read(it, parts.drop(1)) }
        return Files.newDirectoryStream(trusted).use { dir ->
            require(dir is SecureDirectoryStream<Path>)
            read(dir, trusted.relativize(path).toList())
        }.also { require(it.size in 1..limit && it.size.toLong() == (attrs.getValue("size") as Number).toLong() &&
            Files.readAttributes(path, "unix:uid,gid,mode,nlink,dev,ino,size", NOFOLLOW_LINKS) == attrs) }
    }
    private inline fun <reified T> decode(bytes: ByteArray): T = PortableOwnerEpisodes.json.run {
        decodeFromString<T>(bytes.decodeToString(throwOnInvalidSequence = true)).also {
            require(encodeToString(kotlinx.serialization.serializer<T>(), it).encodeToByteArray().contentEquals(bytes))
        }
    }

    /** Root dispatcher only. B reopens the site, verifies its pinned controller and supplies the
     * exact bound-bundle verifier. Root reads only fixed, descriptor-relative records and owner.result. */
    fun readBootstrap(host: PortableHostRuntime, expected: String, episode: String, intent: String,
        requireBoundBundle: (GenerationBundle) -> Unit): ByteArray {
        require(UnixSystem().uid == 0L && expected.matches(sha) && intent.matches(sha) && episode.matches(Regex("e-[a-f0-9]{12}")))
        val generation = host.generationRoot
        val root = prospectivePath(host)
        val trusted = host.context.dataRoot.parent
        PortableHostRuntime.requireRootAncestors(trusted)
        val episodes = generation.resolve("portable-owner-episodes")
        val entry = episodes.resolve("0001-$episode")
        for (dir in listOf(host.context.dataRoot, generation.parent, generation, episodes, entry, root))
            GenerationCapacityRegistry.portableDirectory(dir, host.ownerUid, host.ownerGid)
        require(Files.list(episodes).use { it.limit(2).toList() } == listOf(entry))
        fun read(path: Path, limit: Int = 8192): ByteArray = rootReadOwner(host, path, limit)
        val rawBundle = read(generation.resolve("bundle.json"), 4194304)
        require(hash(rawBundle) == expected)
        val bundle = decode<GenerationBundle>(rawBundle)
        requireBoundBundle(bundle)
        val original = decode<PortableOwnerEpisode>(read(entry.resolve("owner.intent.json")))
        host.requireOwnerLocks(original.ownerPid, original.ownerStartTicks)
        require(original.schemaVersion == 1 && original.ordinal == 1 && !original.recovered && original.predecessor == null &&
            original.episodeId == episode && original.bundleSha256 == expected && original.binding == host.context.binding &&
            bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null && bundle.ownedUpdate == null &&
            Files.notExists(entry.resolve("stop.intent.json"), NOFOLLOW_LINKS))
        val authorityPath = root.resolve("authority.intent.json")
        val authorityBytes = read(authorityPath, 16384)
        val authority = decode<Authority>(authorityBytes)
        require(hash(authorityBytes) == intent && authority.episode == original && authority.source.bundleSha256 == expected &&
            authority.source.binding == original.binding && Files.notExists(root.resolve("create-org.intent.json"), NOFOLLOW_LINKS))
        val pin = bundle.members.single()
        val spec = pin.spec
        host.requireMember(spec)
        require(listOf(RuntimeMaintenance.FILE, RuntimeMaintenance.TEMP).all { Files.notExists(host.memberRoot.resolve(it), NOFOLLOW_LINKS) })
        val initializer = spec.processes.single { it.id == "forgejo-owner-init" && it.oneShot }
        require(initializer.volumes.single { it.target == "/bootstrap" }.volume == "forgejo-bootstrap" &&
            spec.processes.none { !it.oneShot && it.volumes.any { v -> v.volume == "forgejo-bootstrap" } })
        val stage = decode<GenerationIntent>(read(generation.resolve("stage.intent.json")))
        require(stage.action == "stage" && stage.bundleSha256 == expected)
        for ((id, cid) in listOf("forgejo" to authority.forgejoCid, "caddy" to authority.caddyCid)) {
            val ack = decode<QuadletMemberStart>(read(generation.resolve("quadlet-member-${spec.name}-$id.result.json")))
            require(ack.schemaVersion == 1 && ack.bundleSha256 == expected && ack.member == spec.name && ack.process == id &&
                ack.containerId == cid && cid.matches(sha) && ack.status == RuntimeStatus(id, "running", null))
        }
        val launchStem = generation.resolve("quadlet-launch-${spec.name}-${initializer.id}")
        val launched = decode<QuadletLaunchResult>(read(launchStem.resolveSibling("${launchStem.fileName}.result.json")))
        val launchIntentBytes = read(launchStem.resolveSibling("${launchStem.fileName}.intent.json"))
        val launch = decode<QuadletLaunchIntent>(launchIntentBytes)
        val initBytes = read(generation.resolve("quadlet-${initializer.id}.intent.json"))
        val completed = decode<QuadletInitializerResult>(read(generation.resolve("quadlet-${initializer.id}.result.json")))
        val delegationPath = generation.resolve("quadlet-delegate-${spec.name}-${initializer.id}-start.intent.json")
        val delegationBytes = read(delegationPath)
        val delegation = decode<QuadletDelegationIntent>(delegationBytes)
        val ack = decode<QuadletDelegationAck>(read(generation.resolve("quadlet-delegate-${spec.name}-${initializer.id}-start.ack.json")))
        require(launched.schemaVersion == 1 && launched.nativeAcknowledged && launched.containerId.matches(sha) &&
            launched.imageId == initializer.imageId && launched.intentSha256 == hash(launchIntentBytes) &&
            launch.schemaVersion == 1 && launch.member == spec.name && launch.process == initializer.id && launch.fingerprint == pin.runtimeFingerprint &&
            launch.delegationSha256 == hash(delegationBytes) && delegation.ownerPid == original.ownerPid &&
            delegation.ownerStartTicks == original.ownerStartTicks && delegation.bundleSha256 == expected && delegation.action == "start" &&
            delegation.generation == host.context.generation && delegation.member == spec.name && delegation.process == initializer.id &&
            delegation.fingerprint == pin.runtimeFingerprint && ack.schemaVersion == 1 && ack.action == "start" &&
            ack.intentSha256 == launch.delegationSha256 && ack.installedAuditSha256 == delegation.installedAuditSha256 &&
            completed.schemaVersion == 1 && completed.exitCode == 0 && completed.stopped && completed.containerId == launched.containerId &&
            completed.observedImageId == initializer.imageId && completed.observedFingerprint == pin.runtimeFingerprint &&
            completed.intentSha256 == hash(initBytes))
        val volume = "p0v3-live-${spec.name}-volume-forgejo-bootstrap"
        val store = RuntimeStore.CANONICAL_V2
        store.verifyConfiguration(host)
        fun inspect(kind: String, name: String): JsonObject {
            val result = PortableHostCommand(listOf(host.tool("podman").path) + store.globals(host) +
                listOf(kind, "inspect", name), sterile).run(15, 65536)
            require(result.exitCode == 0)
            return Json.parseToJsonElement(result.output).jsonArray.single().jsonObject
        }
        val metadata = inspect("volume", volume)
        val volumes = host.canonicalGraphRoot.resolve("volumes")
        val mount = volumes.resolve(volume).resolve("_data")
        PortableHostRuntime.requireRootAncestors(volumes)
        val labels = metadata.getValue("Labels").jsonObject
        require(metadata.getValue("Name").jsonPrimitive.content == volume &&
            metadata.getValue("Mountpoint").jsonPrimitive.content == mount.toString() &&
            labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
            labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == pin.runtimeFingerprint)
        val initContainer = inspect("container", launched.containerId)
        val state = initContainer.getValue("State").jsonObject
        val initConfig = initContainer.getValue("Config").jsonObject
        val observedMount = initContainer.getValue("Mounts").jsonArray.map { it.jsonObject }.single {
            it.getValue("Destination").jsonPrimitive.content == "/bootstrap"
        }
        require(initContainer.getValue("Id").jsonPrimitive.content == launched.containerId &&
            initContainer.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == initializer.imageId &&
            initConfig.getValue("Labels").jsonObject.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == pin.runtimeFingerprint &&
            state.getValue("Status").jsonPrimitive.content == "exited" && state.getValue("ExitCode").jsonPrimitive.int == 0 &&
            observedMount.getValue("Name").jsonPrimitive.content == volume && observedMount.getValue("Source").jsonPrimitive.content == mount.toString())
        val file = mount.resolve("owner.result")
        val attributes = Files.readAttributes(file, "unix:mode,nlink,uid,dev,ino,size", NOFOLLOW_LINKS)
        require((attributes.getValue("mode") as Int) and 0xFFFF == 0x8180 &&
            (attributes.getValue("uid") as Number).toInt() == initializer.userId &&
            (attributes.getValue("nlink") as Number).toLong() == 1L)
        // Root-owned, generation-qualified CREATE_NEW marker comes before the secret open.
        // Losing the pipe ACK cannot permit a second helper invocation for this generation.
        val marker = volumes.parent.parent.resolve("forgejo-bootstrap-${host.context.generation}.read-intent")
        PortableHostRuntime.requireRootAncestors(marker.parent)
        host.requireOwnerLocks(original.ownerPid, original.ownerStartTicks)
        FileChannel.open(marker, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { channel ->
            val raw = java.nio.ByteBuffer.wrap((intent + "\n").encodeToByteArray())
            while (raw.hasRemaining()) channel.write(raw)
            channel.force(true)
        }
        ReleasePrivateFiles.sync(marker.parent)
        val bytes = Files.newDirectoryStream(volumes).use { dir ->
            require(dir is SecureDirectoryStream<Path>)
            dir.newDirectoryStream(Path.of(volume), NOFOLLOW_LINKS).use { v ->
                v.newDirectoryStream(Path.of("_data"), NOFOLLOW_LINKS).use { data ->
                    data.newByteChannel(Path.of("owner.result"), setOf(READ, NOFOLLOW_LINKS)).use {
                        java.nio.channels.Channels.newInputStream(it).readNBytes(8193)
                    }
                }
            }
        }
        try {
            require(bytes.size in 1..8192 && bytes.size.toLong() == (attributes.getValue("size") as Number).toLong() &&
                Files.readAttributes(file, "unix:mode,nlink,uid,dev,ino,size", NOFOLLOW_LINKS) == attributes &&
                read(authorityPath, 16384).contentEquals(authorityBytes) &&
                decode<PortableOwnerEpisode>(read(entry.resolve("owner.intent.json"))) == original &&
                Files.notExists(entry.resolve("stop.intent.json"), NOFOLLOW_LINKS))
            host.requireOwnerLocks(original.ownerPid, original.ownerStartTicks)
            val match = Regex("generated random password is '([^'\\r\\n]{64})'").findAll(bytes.decodeToString(throwOnInvalidSequence = true)).single()
            return match.groupValues[1].encodeToByteArray().also { require(it.size == 64 && it.all { b -> b.toInt() in 33..126 }) }
        } finally { bytes.fill(0) }
    }

    /** No proxy, DNS, redirects, JVM automatic retry, or secrets in argv/env. Finish SNI/PKIX and
     * compare the original leaf before writing any credential or request bytes. */
    private class Wire(host: PortableHostRuntime, private val upstream: PortableForgejoFreshUpstream,
        private val secret: ByteArray, private val checkOwner: () -> Unit) {
        private val socketFactory: PrivatePinnedSocketFactory
        init {
            val endpoint = URI(upstream.endpoint)
            require(endpoint.scheme == "https" && endpoint.port == 443 && endpoint.rawPath in setOf("", "/") &&
                endpoint.rawUserInfo == null && endpoint.rawQuery == null && endpoint.rawFragment == null)
            val ca = CertificateFactory.getInstance("X.509").generateCertificate(upstream.ca.inputStream())
            val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("selected-forgejo", ca) })
            }
            val ssl = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
            socketFactory = PrivatePinnedSocketFactory(ssl.socketFactory, upstream.host, endpoint.host, PortablePrivateRoutes.from(host.context))
        }
        fun request(method: String, target: String, type: String = "application/json", body: ByteArray = byteArrayOf()): Response {
            require(method in setOf("GET", "POST") && target.matches(Regex("/[A-Za-z0-9_./?=\\-]{1,400}")))
            checkOwner()
            val response = (socketFactory.createSocket(upstream.host, 443) as SSLSocket).use { socket ->
                // SO_TIMEOUT does not bound writes. Close this one socket at the monotonic
                // deadline; a timed-out mutation remains uncertain, with no redial.
                val timer = Executors.newSingleThreadScheduledExecutor { task -> Thread(task, "forgejo-fresh-wire-deadline").apply { isDaemon = true } }
                val deadline = timer.schedule({ socket.close() }, if (body.size > 65536) 120L else 25L, TimeUnit.SECONDS)
                try {
                    socket.soTimeout = 15000
                    socket.startHandshake()
                    require(hash(socket.session.peerCertificates.first().encoded) == upstream.leafSha256)
                    checkOwner()
                    val credentials = "$BOOTSTRAP:".encodeToByteArray() + secret
                    val encoded = try { Base64.getEncoder().encode(credentials) } finally { credentials.fill(0) }
                    try {
                        val output = socket.outputStream
                        output.write(("$method $target HTTP/1.1\r\nHost: ${upstream.host}\r\nConnection: close\r\n" +
                            "Content-Type: $type\r\nContent-Length: ${body.size}\r\nAuthorization: Basic ").encodeToByteArray())
                        output.write(encoded)
                        output.write("\r\n\r\n".encodeToByteArray())
                        output.write(body)
                        output.flush()
                        readResponse(socket.inputStream.buffered())
                    } finally { encoded.fill(0) }
                } finally {
                    deadline.cancel(false)
                    timer.shutdownNow()
                }
            }
            checkOwner()
            return response
        }
    }

    internal data class Response(val status: Int, val contentType: String?, val body: ByteArray)
    internal fun readResponse(input: InputStream): Response {
        fun line(): String {
            val bytes = ByteArrayOutputStream()
            while (bytes.size() <= 8192) {
                val c = input.read()
                if (c == 13) { require(input.read() == 10); return bytes.toString(Charsets.US_ASCII) }
                require(c in 32..126 || c == 9) { "Malformed private Forgejo HTTP framing" }
                bytes.write(c)
            }
            error("Oversized private Forgejo HTTP header")
        }
        fun exact(size: Int): ByteArray = input.readNBytes(size).also { require(it.size == size) }
        val status = Regex("HTTP/1\\.[01] ([2-5][0-9]{2}) [ -~]*").matchEntire(line())?.groupValues?.get(1)?.toInt()
            ?: error("Missing private Forgejo HTTP status; never retry")
        val headers = mutableMapOf<String, String>()
        var ended = false
        for (index in 0 until 80) {
            val entry = line()
            if (entry.isEmpty()) { ended = true; break }
            val key = entry.substringBefore(':').lowercase(java.util.Locale.ROOT)
            require(':' in entry && key.matches(Regex("[a-z0-9-]+")))
            if (key in setOf("content-length", "transfer-encoding", "content-type"))
                require(headers.put(key, entry.substringAfter(':').trim()) == null)
        }
        require(ended)
        val length = headers["content-length"]
        val transfer = headers["transfer-encoding"]
        require(transfer == null || (transfer.equals("chunked", true) && length == null))
        val body = when {
            transfer != null -> {
                val bytes = ByteArrayOutputStream()
                while (true) {
                    val size = line().takeIf { it.matches(Regex("[0-9a-fA-F]{1,8}")) }?.toLong(16)
                        ?: error("Malformed chunk in private Forgejo response")
                    require(size <= RESPONSE_MAX - bytes.size())
                    if (size == 0L) { require(line().isEmpty()); break }
                    bytes.write(exact(size.toInt())); require(input.read() == 13 && input.read() == 10)
                }
                bytes.toByteArray()
            }
            length != null -> exact(length.toInt().also { require(it in 0..RESPONSE_MAX) })
            else -> input.readNBytes(RESPONSE_MAX + 1).also { require(it.size <= RESPONSE_MAX) }
        }
        return Response(status, headers["content-type"]?.substringBefore(';'), body)
    }

    private fun packets(bytes: ByteArray): List<String> {
        val packets = mutableListOf<String>()
        var offset = 0
        while (offset < bytes.size) {
            require(offset + 4 <= bytes.size && packets.size < 100)
            val length = bytes.decodeToString(offset, offset + 4).takeIf { it.matches(Regex("[0-9a-f]{4}")) }?.toInt(16)
                ?: error("Malformed Git packet")
            if (length == 0) { packets += ""; offset += 4; continue }
            require(length >= 4 && offset + length <= bytes.size)
            packets += bytes.decodeToString(offset + 4, offset + length, throwOnInvalidSequence = true)
            offset += length
        }
        return packets
    }

    internal fun requireEmptyAdvertisement(bytes: ByteArray) {
        val p = packets(bytes)
        require(p.size == 4 && p[0] == "# service=git-receive-pack\n" && p[1].isEmpty() && p[3].isEmpty())
        val capabilities = p[2].trimEnd('\n').split('\u0000')
        require(capabilities.size == 2 && capabilities[0] == "${"0".repeat(40)} capabilities^{}" &&
            "report-status" in capabilities[1].split(' ') && capabilities[1].split(' ').none { it.startsWith("object-format=") && it != "object-format=sha1" })
    }

    internal fun receivePack(commit: String, bundle: ByteArray): ByteArray {
        require(commit.matches(gitSha) && commit.any { it != '0' })
        val end = (1 until minOf(bundle.size, 65536)).firstOrNull { bundle[it - 1] == 10.toByte() && bundle[it] == 10.toByte() }
            ?: error("Invalid sealed Git bundle header")
        val rows = bundle.decodeToString(0, end - 1, throwOnInvalidSequence = true).split('\n')
        require(rows.firstOrNull() in setOf("# v2 git bundle", "# v3 git bundle"))
        val refs = rows.drop(1).let { if (it.firstOrNull() == "@object-format=sha1") it.drop(1) else it }
        require("$commit refs/heads/main" in refs && refs.size == refs.toSet().size && refs.all { it in setOf("$commit refs/heads/main", "$commit HEAD") } &&
            end + 5 < bundle.size && bundle.decodeToString(end + 1, end + 5) == "PACK")
        val update = "${"0".repeat(40)} $commit refs/heads/main\u0000 report-status\n"
        val command = ((update.length + 4).toString(16).padStart(4, '0') + update + "0000").encodeToByteArray()
        return ByteArray(command.size + bundle.size - end - 1).also {
            command.copyInto(it); bundle.copyInto(it, command.size, end + 1)
        }
    }

    internal fun requirePushAck(response: ByteArray) {
        require(packets(response) == listOf("unpack ok\n", "ok refs/heads/main\n", "")) {
            "Original receive-pack did not acknowledge the exact main update; never replay"
        }
    }
}
