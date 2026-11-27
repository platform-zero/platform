package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.encodeToJsonElement

/** Operator input, not a bootstrap or credential. Source paths are private staged files;
 * installed paths are lexical destinations and are never opened by this producer. */
@Serializable internal data class PortableSiteProvisionRequest(
    val schemaVersion: Int = 1, val siteId: String, val privateDomain: String,
    val ownerUid: Long, val ownerGid: Long,
    val dataRoot: String, val runtimeRoot: String, val releaseRoot: String,
    val stagedRelease: String, val releaseManifestSha256: String,
    val stagedTools: String, val tools: Map<String, PortableProvisionTool>, val ciAccount: PortableCiAccountDescriptor)

@Serializable internal data class PortableProvisionTool(val installedPath: String, val stagedFile: String, val sha256: String)
@Serializable internal data class PortableProvisionNode(val path: String, val uid: Long, val gid: Long, val mode: String)
@Serializable internal data class PortableSiteProvisionPlan(
    val schemaVersion: Int = 1, val siteId: String, val candidateSha256: String,
    val bootstrapSha256: String, val policySha256: String, val releaseManifestSha256: String,
    val authorityDirectory: String, val stagedAuthorityFiles: Map<String, String>,
    val directories: List<PortableProvisionNode>, val storeConfigurationPath: String,
    val storeConfigurationSha256: String, val storeReadyPath: String,
    val ownerHome: String, val userRuntime: String,
    val quadletRoot: String, val systemdRoot: String,
    val scope: String = "detached-root-install-review-no-host-ack")

/** Stages public metadata and an exact root-install plan only. Nothing calls a shell,
 * opens an installed tool path, creates a store, or emits a native ready marker. */
internal object PortableSiteProvisioning {
    private const val SHAPE_RUN = "q-000000000000"
    private val json = PortableInstallContract.json
    private val roleSet = PortableHostRuntime.provisionedToolRoles
    private val name = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    internal data class Projection(val policy: PortableSitePolicy, val bootstrap: PortableHostBootstrap,
        val layout: PortableHostRuntime, val ciAccount: PortableCiAccountDescriptor)

    internal fun project(request: PortableSiteProvisionRequest, launcherSha256: String): Projection {
        require(request.schemaVersion == 1 && request.tools.keys == roleSet &&
            PortableInstallContract.digest.matches(launcherSha256)) { "Exact portable host tool roles and Platform launcher pin required" }
        val policy = PortableSitePolicy(siteId = request.siteId, profile = PortableInstallContract.PROFILE,
            privateDomain = request.privateDomain)
        val release = PortableHostRuntime.cleanPath(request.releaseRoot)
        require(request.tools.values.map { it.installedPath }.distinct().size == roleSet.size &&
            request.tools.values.map { it.stagedFile }.distinct().size == roleSet.size)
        val pins = request.tools.mapValues { (_, tool) ->
            require(name.matches(tool.stagedFile) && PortableInstallContract.digest.matches(tool.sha256))
            PortablePathDigest(PortableHostRuntime.cleanPath(tool.installedPath).toString(),tool.sha256)
        } + mapOf("platform-controller" to PortablePathDigest(release.resolve("controller/bin/p0-v3-platform").toString(),launcherSha256),
            "ci-account" to PortablePathDigest("/etc/p0-v3/sites/${policy.siteId}/ci-account.json",ReleaseLocks.sha256(
                PortableInstallContract.canonical(json.encodeToJsonElement(request.ciAccount)))))
        val boot = PortableHostBootstrap(siteId = policy.siteId, sitePolicySha256 = PortableInstallContract.policySha256(policy),
            releaseManifestSha256 = request.releaseManifestSha256, ownerUid = request.ownerUid, ownerGid = request.ownerGid,
            dataRoot = request.dataRoot, runtimeRoot = request.runtimeRoot, releaseRoot = request.releaseRoot, tools = pins)
        val context = PortableInstallContract.project(policy,boot,SHAPE_RUN)
        val host = PortableHostRuntime.from(context)
        host.javaHome
        val routes = PortablePrivateRoutes.from(context)
        listOf(context.runRoot.resolve(context.member).resolve("owner.sock"),
            routes.managedControlDirectory.resolve("broker.sock"),context.generationRoot.resolve("notebooks/control.sock"))
            .forEach { PortableInstallContract.socket(it.toString()) }
        require(pins.values.none { pin -> Path.of(pin.path).let { it.startsWith(host.persistentStore) || it.startsWith(host.ephemeralStore) } })
        return Projection(policy,boot,host,request.ciAccount.check(context))
    }

    private fun toolDigest(path: Path): String {
        require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath() == path && Files.isExecutable(path)) {
            "Expected an exact staged executable"
        }
        val attrs = Files.readAttributes(path,"unix:uid,mode,nlink,size,dev,ino",NOFOLLOW_LINKS)
        fun attr(k: String) = (attrs.getValue(k) as Number).toLong()
        require(attr("uid") == UnixSystem().uid && attr("mode") and 0xE12 == 0L && attr("nlink") == 1L &&
            attr("size") in 1..268435456) { "Unsafe staged tool ownership, mode or size" }
        return RecoveryCapsule.fileHash(path).also { require(Files.readAttributes(path,"unix:uid,mode,nlink,size,dev,ino",NOFOLLOW_LINKS) == attrs) }
    }

    fun stage(requestPath: Path, destination: Path): PortableSiteProvisionPlan {
        val identity = UnixSystem()
        require(identity.uid > 0) { "Stage metadata as an unprivileged release reviewer; do not apply it here" }
        val request = json.decodeFromString<PortableSiteProvisionRequest>(ReleasePrivateFiles.read(requestPath,65536)
            .decodeToString(throwOnInvalidSequence = true))
        val workspace = requestPath.parent
        ReleasePrivateFiles.directory(workspace)
        fun stagedChild(raw: String): Path = PortableInstallContract.absolute(raw).also {
            require(it.parent == workspace && it.toRealPath() == it) { "Staged inputs must be direct children of the private review directory" }
        }
        val release = stagedChild(request.stagedRelease)
        // The unsigned exporter emits a distributable 0755 tree. Its enclosing
        // workspace, not the release tree's mode, keeps review inputs private.
        val released = Files.readAttributes(release,"unix:uid,mode",NOFOLLOW_LINKS)
        require(Files.isDirectory(release,NOFOLLOW_LINKS) && (released.getValue("uid") as Number).toLong() == identity.uid &&
            (released.getValue("mode") as Number).toInt() and 0xFFF == 0x1ED) { "Expected the owned portable release export tree" }
        val toolRoot = stagedChild(request.stagedTools)
        ReleasePrivateFiles.directory(toolRoot)
        require(release != toolRoot && destination.parent == workspace && destination.isAbsolute &&
            destination.normalize() == destination && name.matches(destination.fileName.toString()) &&
            Files.notExists(destination,NOFOLLOW_LINKS)) { "Expected a new private staging destination" }
        require(request.tools.keys == roleSet)
        request.tools.values.forEach { tool ->
            require(name.matches(tool.stagedFile) && toolDigest(toolRoot.resolve(tool.stagedFile)) == tool.sha256) {
                "Staged host tool checksum differs"
            }
        }
        val launcher = release.resolve("controller/bin/p0-v3-platform")
        val projected = project(request,toolDigest(launcher))
        // Verify the staged release with its current owner and staged launcher path. This
        // context is only a byte verifier; it is not discoverable through open(site,run).
        val reviewBootstrap = projected.bootstrap.copy(ownerUid = identity.uid, ownerGid = identity.gid,
            releaseRoot = release.toString(),tools = projected.bootstrap.tools +
                ("platform-controller" to PortablePathDigest(launcher.toString(),projected.bootstrap.tools.getValue("platform-controller").sha256)))
        val review = PortableInstallContract.project(projected.policy,reviewBootstrap,SHAPE_RUN)
        PortableReleaseInputs.open(review).verifyInstalled(review)
        return emit(projected,destination)
    }

    internal fun emit(projection: Projection, destination: Path): PortableSiteProvisionPlan {
        ReleasePrivateFiles.directory(destination.parent)
        require(destination.isAbsolute && destination.normalize() == destination && name.matches(destination.fileName.toString()))
        val (policy,bootstrap,host,ciAccount) = projection
        val bootBytes = PortableInstallContract.canonical(json.encodeToJsonElement(bootstrap))
        val policyBytes = PortableInstallContract.policyBytes(policy)
        val configuration = host.configuration.encodeToByteArray()
        val root = host.context
        val authority = Path.of("/etc/p0-v3/sites").resolve(policy.siteId)
        fun rootDir(path: Path) = PortableProvisionNode(path.toString(),0,0,"0755")
        fun ownerDir(path: Path) = PortableProvisionNode(path.toString(),host.ownerUid,host.ownerGid,"0700")
        val dirs = listOf(rootDir(authority), rootDir(root.releaseRoot), rootDir(host.persistentStore),
            rootDir(host.canonicalModule.parent),rootDir(host.canonicalGraphRoot),rootDir(host.canonicalNetworkRoot),
            rootDir(host.ephemeralStore),rootDir(host.canonicalRunRoot),rootDir(PortableHostRuntime.QUADLET_ROOT),
            ownerDir(root.dataRoot),ownerDir(root.generationBase),ownerDir(root.memberBase),ownerDir(root.dataRoot.resolve("sources")),
            ownerDir(root.custodyRoot),ownerDir(root.runRoot),ownerDir(host.ownerHome),
            ownerDir(host.ownerHome.resolve(".config")),ownerDir(host.ownerHome.resolve(".config/systemd")),ownerDir(host.userUnits))
        require(dirs.map { it.path }.distinct().size == dirs.size) { "Colliding portable installation directory roles" }
        val plan = PortableSiteProvisionPlan(siteId = policy.siteId,candidateSha256 = root.candidateSha256,
            bootstrapSha256 = ReleaseLocks.sha256(bootBytes),policySha256 = ReleaseLocks.sha256(policyBytes),
            releaseManifestSha256 = bootstrap.releaseManifestSha256,authorityDirectory = authority.toString(),
            stagedAuthorityFiles = mapOf("policy.json" to authority.resolve("policy.json").toString(),
                "bootstrap.json" to authority.resolve("bootstrap.json").toString(),
                "ci-account.json" to authority.resolve("ci-account.json").toString()),
            directories = dirs,storeConfigurationPath = host.canonicalModule.toString(),
            storeConfigurationSha256 = ReleaseLocks.sha256(configuration),storeReadyPath = host.canonicalReady.toString(),
            ownerHome = host.ownerHome.toString(),userRuntime = host.userRuntime.toString(),
            quadletRoot = PortableHostRuntime.QUADLET_ROOT.toString(),systemdRoot = PortableHostRuntime.SYSTEMD_ROOT.toString())
        Files.createDirectory(destination,mode)
        ReleasePrivateFiles.sync(destination.parent)
        ReleasePrivateFiles.save(destination.resolve("policy.json"),policyBytes)
        ReleasePrivateFiles.save(destination.resolve("bootstrap.json"),bootBytes)
        ReleasePrivateFiles.save(destination.resolve("ci-account.json"),PortableInstallContract.canonical(json.encodeToJsonElement(ciAccount)))
        ReleasePrivateFiles.save(destination.resolve("containers.conf"),configuration)
        // Written last; an interrupted stage is retained and not replayable at this destination.
        ReleasePrivateFiles.save(destination.resolve("install-plan.json"),PortableInstallContract.canonical(json.encodeToJsonElement(plan)))
        return plan
    }
}
