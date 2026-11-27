package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable

@Serializable internal data class PortableCiAccountDescriptor(val schemaVersion: Int = 1, val siteId: String,
    val name: String, val uid: Long, val gid: Long, val home: String, val runtimeDir: String, val backendSocket: String) {
    fun check(context: PortableInstallContext): PortableCiAccountDescriptor {
        require(schemaVersion == 1 && siteId == context.policy.siteId && name.matches(Regex("[a-z][a-z0-9_-]{0,30}")) &&
            uid in 1..65534 && uid != context.bootstrap.ownerUid && gid in 1..65534 && gid != context.bootstrap.ownerGid)
        val ownedHome = PortableHostRuntime.cleanPath(home)
        require(listOf(context.dataRoot,context.runRoot,context.releaseRoot,Path.of("/etc"),Path.of("/usr"),Path.of("/proc"),Path.of("/sys"),Path.of("/dev"))
            .none { ownedHome.startsWith(it) || it.startsWith(ownedHome) })
        require(runtimeDir == "/run/user/$uid" && backendSocket == "$runtimeDir/podman/podman.sock")
        PortableInstallContract.socket(backendSocket)
        return this
    }
}

/** Host-only projection of an already authenticated site/run binding. Not an argv/env override. */
internal class PortableHostRuntime private constructor(internal val context: PortableInstallContext) {
    val ownerUid = context.bootstrap.ownerUid
    val ownerGid = context.bootstrap.ownerGid
    internal val persistentStore = context.dataRoot.resolveSibling("p0v3-${context.policy.siteId}-store")
    internal val ephemeralStore = context.runRoot.resolveSibling("p0v3-${context.policy.siteId}-podman")
    val canonicalGraphRoot = persistentStore.resolve("canonical-v2/graph")
    val canonicalRunRoot = ephemeralStore.resolve("store")
    val canonicalNetworkRoot = canonicalGraphRoot.resolveSibling("networks")
    val canonicalModule = canonicalGraphRoot.resolveSibling("containers.conf")
    val canonicalReady = canonicalGraphRoot.resolveSibling("ready")
    val javaHome: Path get() = Path.of(pinnedTool("java").path).also {
        require(it.fileName.toString() == "java" && it.parent.fileName.toString() == "bin")
    }.parent.parent
    val ownerHome: Path get() = context.dataRoot.resolve("owner-home")
    val userUnits: Path get() = ownerHome.resolve(".config/systemd/user")
    val userRuntime: Path get() = Path.of("/run/user/$ownerUid")
    val generationRoot: Path get() = context.generationRoot
    val memberRoot: Path get() = context.memberRoot
    val member: String get() = context.member
    val qualifiedClientRoot: Path get() = context.releaseRoot.resolve("qualified-clients")
    val issuer: String get() = "https://auth.${context.policy.privateDomain}/realms/p0v3"

    fun unitName(processId: String): String {
        require(processId.matches(Regex("[a-z][a-z0-9-]{0,39}")))
        return "p0v3-${context.policy.siteId}-$member-$processId"
    }

    fun quadletDestination(relative: String): Path {
        val base = Regex.escape(unitName("proc").removeSuffix("proc")) + "[a-z][a-z0-9-]{0,39}"
        return when {
            relative.matches(Regex("$base\\.container")) -> QUADLET_ROOT.resolve(relative)
            relative.matches(Regex("$base\\.service\\.d/50-p0-lifecycle\\.conf")) -> SYSTEMD_ROOT.resolve(relative)
            else -> error("Foreign portable Quadlet destination")
        }
    }

    fun requireOwner() {
        val current = com.sun.security.auth.module.UnixSystem()
        require(current.uid == ownerUid && current.gid == ownerGid) { "Wrong portable runtime owner" }
    }

    internal fun requireMember(spec: PrivateDeploymentSpec) {
        val binding = requireNotNull(spec.fragmentBinding)
        require(spec.name == member && spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            spec.store == RuntimeStore.CANONICAL_V2 && binding.portable == context.binding &&
            binding.controllerUid?.toLong() == ownerUid && binding.controllerGid?.toLong() == ownerGid) {
            "Foreign portable owner member"
        }
    }

    internal fun requireOwnerLocks(pid: Long = ProcessHandle.current().pid(),
        ticks: Long = QuadletNativeLockProof.startTicks(pid)) {
        require(QuadletNativeLockProof.classifyForUid(pid, ticks, context.generationBase.resolve("generation.lock"),
            memberRoot.resolve("runtime.lock"), ownerUid) == QuadletOwnerProof.VERIFIED) {
            "Portable original owner must hold both exact native locks"
        }
    }

    fun requireOwnerHome() {
        requireRootAncestors(context.dataRoot.parent)
        ownerDirectory(context.dataRoot)
        ownerDirectory(ownerHome)
        val passwd = Path.of("/etc/passwd")
        requireRootAncestors(passwd.parent)
        val attrs = Files.readAttributes(passwd, "unix:uid,mode,nlink", NOFOLLOW_LINKS)
        require(Files.isRegularFile(passwd, NOFOLLOW_LINKS) &&
            (attrs.getValue("uid") as Number).toLong() == 0L &&
            (attrs.getValue("mode") as Number).toInt() and 0xE12 == 0 &&
            (attrs.getValue("nlink") as Number).toLong() == 1L)
        val bytes = Files.newInputStream(passwd, NOFOLLOW_LINKS).use { it.readNBytes(1048577) }
        require(bytes.size in 1..1048576)
        val user = com.sun.security.auth.module.UnixSystem().username
        val record = bytes.decodeToString(throwOnInvalidSequence = true).lineSequence().map { it.split(':') }
            .filter { it.size == 7 && (it[0] == user || it[2].toLongOrNull() == ownerUid) }.single()
        require(record[0] == user && record[2].toLongOrNull() == ownerUid && record[3].toLongOrNull() == ownerGid &&
            record[5] == ownerHome.toString()) { "Portable owner-home does not match trusted passwd entry" }
    }

    fun requireUserUnits() {
        requireOwnerHome()
        requireRootAncestors(userRuntime.parent)
        ownerDirectory(userRuntime)
        ownerDirectory(ownerHome.resolve(".config"))
        ownerDirectory(ownerHome.resolve(".config/systemd"))
        ownerDirectory(userUnits)
    }

    private fun ownerDirectory(path: Path) {
        val attrs = Files.readAttributes(path, "unix:uid,gid,mode", NOFOLLOW_LINKS)
        require(Files.isDirectory(path, NOFOLLOW_LINKS) && path.toRealPath() == path &&
            (attrs.getValue("uid") as Number).toLong() == ownerUid &&
            (attrs.getValue("gid") as Number).toLong() == ownerGid &&
            (attrs.getValue("mode") as Number).toInt() and 0xFFF == 0x1C0) { "Unsafe portable user unit boundary" }
    }

    internal fun pinnedTool(role: String): ActivationInput {
        require(role in TOOL_ROLES)
        val pin = requireNotNull(context.bootstrap.tools[role]) { "Missing pinned host tool: $role" }
        val path = cleanPath(pin.path)
        require(pin.sha256.matches(Regex("[a-f0-9]{64}")))
        return ActivationInput(path.toString(), pin.sha256)
    }

    fun ciAccount(): PortableCiAccountDescriptor {
        val pin = requireNotNull(context.bootstrap.tools["ci-account"]) { "Missing selected CI account authority" }
        val path = Path.of("/etc/p0-v3/sites").resolve(context.policy.siteId).resolve("ci-account.json")
        require(pin.path == path.toString() && PortableInstallContract.digest.matches(pin.sha256))
        requireRootAncestors(path.parent)
        val before = Files.readAttributes(path,"unix:uid,mode,nlink,size,dev,ino",NOFOLLOW_LINKS)
        fun attr(key: String) = (before.getValue(key) as Number).toLong()
        require(path.toRealPath() == path && Files.isRegularFile(path,NOFOLLOW_LINKS) && attr("uid") == 0L &&
            attr("nlink") == 1L && attr("mode") and 0xFFF == 0x124L && attr("size") in 1..16384) {
            "Unsafe selected CI account authority"
        }
        val raw = Files.newInputStream(path,NOFOLLOW_LINKS).use { it.readNBytes(16385) }
        require(raw.size.toLong() == attr("size") && ReleaseLocks.sha256(raw) == pin.sha256 &&
            Files.readAttributes(path,"unix:uid,mode,nlink,size,dev,ino",NOFOLLOW_LINKS) == before)
        return PortableInstallContract.decodeCanonical<PortableCiAccountDescriptor>(raw).check(context)
    }

    fun tool(role: String): ActivationInput {
        val pin = pinnedTool(role)
        val path = Path.of(pin.path)
        requireRootAncestors(path.parent)
        val attrs = Files.readAttributes(path, "unix:uid,nlink,mode", NOFOLLOW_LINKS)
        require(Files.isRegularFile(path, NOFOLLOW_LINKS) && path.toRealPath() == path &&
            (attrs.getValue("uid") as Number).toLong() == 0L &&
            (attrs.getValue("nlink") as Number).toLong() == 1L &&
            (attrs.getValue("mode") as Number).toInt() and (if (role == "sudo") 0x612 else 0xE12) == 0 &&
            Files.isExecutable(path) &&
            Files.size(path) in 1..268435456 && RecoveryCapsule.fileHash(path) == pin.sha256) {
            "Unsafe or changed pinned host tool: $role"
        }
        return pin
    }

    internal fun controllerPath(): Path = Path.of(pinnedTool("platform-controller").path).also {
        require(it.fileName.toString() == "p0-v3-platform" && it.parent.fileName.toString() == "bin" &&
            it.parent.parent != context.releaseRoot && it.parent.parent.startsWith(context.releaseRoot))
    }

    val configuration: String get() = """[engine]
lock_type = "file"
tmp_dir = "${ephemeralStore.resolve("libpod")}"
static_dir = "${canonicalGraphRoot.resolve("libpod")}"
volume_path = "${canonicalGraphRoot.resolve("volumes")}"
[network]
default_subnet = "10.204.0.0/24"
default_subnet_pools = [{base = "10.203.0.0/16", size = 24}]
"""
    val ready: String get() = ReleaseLocks.sha256(configuration.encodeToByteArray()) + "\n"

    fun requireDestination(relative: String, destination: Path) {
        require(quadletDestination(relative) == destination)
    }

    companion object {
        val QUADLET_ROOT: Path = Path.of("/etc/containers/systemd/p0-v3")
        val SYSTEMD_ROOT: Path = Path.of("/etc/systemd/system")
        internal val provisionedToolRoles = setOf("java", "podman", "sudo", "systemctl", "setpriv", "quadlet-generator",
            "age", "age-keygen", "openssl", "conmon", "timeout", "prlimit", "stat", "getfacl", "getfattr",
            "readlink", "realpath", "chown", "chmod", "touch", "setfacl", "setfattr", "node", "python3", "git")
        private val TOOL_ROLES = provisionedToolRoles + "platform-controller"
        private val protected = listOf("/etc", "/usr", "/proc", "/sys", "/dev").map(Path::of)

        internal fun cleanPath(value: String): Path = Path.of(value).also {
            require(it.isAbsolute && it.normalize() == it && it.toString() == value && it.nameCount > 0 &&
                it.none { component -> component.toString().startsWith('.') } && value.matches(Regex("/[A-Za-z0-9_./-]+"))) { "Unsafe portable host path" }
        }

        internal fun requireRootAncestors(path: Path, anchor: Path = Path.of("/"), owner: Long = 0L) {
            require(path.isAbsolute && path.normalize() == path && path.startsWith(anchor))
            var cursor: Path? = path
            while (cursor != null) {
                val current = cursor
                val attrs = Files.readAttributes(current, "unix:uid,mode", NOFOLLOW_LINKS)
                require(Files.isDirectory(current, NOFOLLOW_LINKS) && current.toRealPath() == current &&
                    (attrs.getValue("uid") as Number).toLong() == owner &&
                    (attrs.getValue("mode") as Number).toInt() and 0x12 == 0) { "Unsafe privileged host ancestor" }
                cursor = if (current == anchor) null else current.parent
            }
        }

        fun from(context: PortableInstallContext): PortableHostRuntime {
            val policy = context.policy
            val boot = context.bootstrap
            require(boot.sitePolicySha256 == PortableInstallContract.policySha256(policy) &&
                context.candidateSha256 == PortableInstallContract.candidateSha256(policy, boot.releaseManifestSha256))
            require(boot.siteId == policy.siteId && policy.siteId.matches(Regex("[a-z](?:[a-z0-9-]{0,10}[a-z0-9])?")) &&
                context.generation.matches(Regex("q-[a-f0-9]{12}")) && boot.ownerUid in 1..65534 && boot.ownerGid in 1..65534)
            val roots = listOf(boot.dataRoot, boot.runtimeRoot, boot.releaseRoot).map(::cleanPath)
            require(roots.none { root -> protected.any { root.startsWith(it) || it.startsWith(root) } } &&
                roots.indices.all { i -> roots.indices.none { j -> i != j && roots[i].startsWith(roots[j]) } })
            return PortableHostRuntime(context).also { runtime ->
                val stores = listOf(runtime.persistentStore, runtime.ephemeralStore)
                require(stores.none { store -> roots.any { store.startsWith(it) || it.startsWith(store) } ||
                    protected.any { store.startsWith(it) || it.startsWith(store) } } &&
                    !stores[0].startsWith(stores[1]) && !stores[1].startsWith(stores[0]))
            }
        }
    }
}
