package net.datamancy.platform

import java.nio.file.Files
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.*
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import com.sun.security.auth.module.UnixSystem
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
@Serializable internal data class QuadletInstallIntent(val schemaVersion: Int = 1, val generation: String,
    val bundleSha256: String, val member: String, val specSha256: String, val filesSha256: Map<String, String>,
    val stagedDestinations: List<String>,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER) val ownerPid: Long? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER) val ownerStartTicks: Long? = null)
@Serializable internal data class QuadletInstallResult(val schemaVersion: Int = 1, val intentSha256: String,
    val installedAuditSha256: Map<String, String>)

internal const val PORTABLE_QUADLET_INSTALL_INTENT_MAX_BYTES = 262144

/** Native target state/effects only. The detached installer still owns every receipt. */
internal class PortableDetachedInstallTransport(
    val controller: (String) -> Unit,
    val exists: (Path) -> Boolean,
    val copyExclusive: (Path, ByteArray) -> Unit,
    val reload: () -> Unit,
)

/** Installs the complete *disabled* source/drop-in set. An interrupted install is never retried
 * under another operation ID. In particular daemon-reload, install and audit do not StartUnit.
 * The generation and member locks are held by the caller from preflight through the result.
 */
internal class RuntimeQuadletInstaller(
    private val sourceRoot: Path = Path.of("/etc/containers/systemd/p0-v3"),
    private val systemdRoot: Path = Path.of("/etc/systemd/system"),
    private val effect: (List<String>) -> Unit = ::quadletInstallEffect,
    private val audit: (PrivateDeploymentSpec, RuntimeProcess) -> String = { spec, p ->
        RuntimeQuadletInstalledAudit().audit(spec, p)
    },
    private val controller: (String) -> Unit = { hash ->
        PinnedBackupController.verifyDistribution(
            Path.of("/mnt/media/p0-v3/runtime-supervision/releases/$hash"), hash, "p0-v3-platform")
    },
    private val host: PortableHostRuntime? = null,
    private val detached: PortableDetachedInstallTransport? = null,
) {
    private val json = Json { encodeDefaults = true }
    fun install(root: Path, generation: String, bundleSha256: String, spec: PrivateDeploymentSpec): QuadletInstallResult {
        require(generation.matches(Regex("q-[a-f0-9]{12}")) &&
            bundleSha256.matches(Regex("[a-f0-9]{64}")) && spec.name.startsWith("$generation-"))
        require((host?.context?.detachedFixture == true) == (detached != null))
        val installed = if (detached == null) host?.let { RuntimeQuadletInstalledAudit(host = it) } else null
        val ownerPid = host?.let { ProcessHandle.current().pid() }
        val ownerTicks = ownerPid?.let(QuadletNativeLockProof::startTicks)
        fun requirePortableLocks() {
            if (host != null) host.requireOwnerLocks(requireNotNull(ownerPid), requireNotNull(ownerTicks))
        }
        if (host != null) {
            host.requireOwner()
            host.requireMember(spec)
            requirePortableLocks()
            require(root == host.generationRoot && generation == host.context.generation && spec.name == host.member &&
                sourceRoot == PortableHostRuntime.QUADLET_ROOT && systemdRoot == PortableHostRuntime.SYSTEMD_ROOT)
            val bytes = ReleasePrivateFiles.read(root.resolve("bundle.json"))
            val bundle = json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
            require(ReleaseLocks.sha256(bytes) == bundleSha256 && bundle.request.portable == host.context.binding &&
                bundle.request.id == generation && bundle.request.store == spec.store && bundle.members.single().spec == spec)
            if (detached == null) {
                if (spec.processes.any { !it.oneShot }) host.tool("conmon")
                spec.store.verifyConfiguration(host)
            }
        } else require(root == GenerationRuntime.BASE.resolve(generation) ||
            // Test-only isolated namespace, never the real installer entry point.
            (sourceRoot != PortableHostRuntime.QUADLET_ROOT && root.isAbsolute && root.normalize() == root))
        ReleasePrivateFiles.directory(root)
        require(sourceRoot.isAbsolute && systemdRoot.isAbsolute && sourceRoot.normalize() == sourceRoot &&
            systemdRoot.normalize() == systemdRoot && sourceRoot != systemdRoot)
        val rendered = if (host == null) RuntimeQuadlets.render(spec) else RuntimeQuadlets.render(spec, host)
        val hash = requireNotNull(spec.fragmentBinding?.controllerSha256)
        fun launcher(): String = when {
            detached != null -> {
                detached.controller(hash)
                requireNotNull(host).pinnedTool("platform-controller").path
            }
            host == null -> {
                controller(hash)
                "/mnt/media/p0-v3/runtime-supervision/releases/$hash/bin/p0-v3-platform"
            }
            else -> PinnedBackupController.portableLauncher(host, hash).toString()
        }
        val pinned = launcher()
        val portableCommands = if (detached == null) host?.let(::PortableOwnerCommands) else null
        val reload = portableCommands?.reload()
        val paths = rendered.files.mapKeys { (relative, _) ->
            if (host != null) return@mapKeys host.quadletDestination(relative)
            val name = relative.substringBefore('.')
            require(name.matches(Regex("p0v3-[a-z0-9-]+")))
            val destination = if (relative.endsWith(".container")) sourceRoot.resolve(relative)
                else systemdRoot.resolve(relative)
            require(destination.normalize() == destination && destination.startsWith(if (relative.endsWith(".container")) sourceRoot else systemdRoot))
            destination
        }
        require(paths.size == rendered.files.size && paths.size == spec.processes.size * 2)
        val intentPath = root.resolve("quadlet-install-${spec.name}.intent.json")
        val resultPath = root.resolve("quadlet-install-${spec.name}.result.json")
        require(!Files.exists(intentPath, NOFOLLOW_LINKS) && !Files.exists(resultPath, NOFOLLOW_LINKS)) {
            "Quadlet installation already attempted; reconcile original, never reinstall"
        }
        // All target conflicts are checked before the first effect. Never replace even identical
        // bytes: another installer may own the inode and partial attempts require reconciliation.
        require(paths.keys.none { detached?.exists?.invoke(it) ?: Files.exists(it, NOFOLLOW_LINKS) }) { "Existing Quadlet source or drop-in" }
        val intent = QuadletInstallIntent(generation = generation, bundleSha256 = bundleSha256,
            member = spec.name, specSha256 = rendered.specSha256,
            filesSha256 = paths.map { (path, value) -> path.toString() to ReleaseLocks.sha256(value.toByteArray()) }.toMap().toSortedMap(),
            stagedDestinations = paths.keys.map(Path::toString), ownerPid = ownerPid, ownerStartTicks = ownerTicks)
        val intentBytes = json.encodeToString(intent).toByteArray()
        if (host != null) require(intentBytes.size <= PORTABLE_QUADLET_INSTALL_INTENT_MAX_BYTES) {
            "Portable Quadlet install intent exceeds the root-copy wire bound"
        }
        ReleasePrivateFiles.save(intentPath, intentBytes)
        // Stage exact bytes with CREATE_NEW before privileged copies. Staging files and the intent
        // are retained on failure; neither an absent result nor an installed file permits replay.
        val staging = root.resolve("quadlet-install-${spec.name}")
        Files.createDirectory(staging, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        ReleasePrivateFiles.sync(root)
        for ((index, value) in paths.values.withIndex()) ReleasePrivateFiles.save(staging.resolve("$index.source"), value.toByteArray())
        paths.keys.forEachIndexed { index, path ->
            val expected = intent.filesSha256.getValue(path.toString())
            when {
                detached != null -> {
                    val staged = ReleasePrivateFiles.read(staging.resolve("$index.source"), 65536)
                    requirePortableLocks()
                    require(ReleaseLocks.sha256(staged) == expected)
                    detached.copyExclusive(path, staged)
                }
                portableCommands == null -> effect(listOf("/usr/bin/sudo", "-n", pinned, "runtime", "quadlet-copy",
                    staging.resolve("$index.source").toString(), path.toString(), expected, hash))
                else -> {
                    val command = portableCommands.installerCopy(hash, index, expected)
                    requirePortableLocks()
                    require(command.run(40, 8192).exitCode == 0) { "Portable copy uncertain; retain original install intent" }
                }
            }
        }
        when {
            detached != null -> { requirePortableLocks(); detached.reload() }
            reload == null -> effect(listOf("/usr/bin/sudo", "-n", "/usr/bin/systemctl", "daemon-reload"))
            else -> {
                requirePortableLocks()
                require(reload.run(40, 8192).exitCode == 0) { "Portable daemon-reload uncertain; retain original install intent" }
            }
        }
        val audits = spec.processes.associate { p -> p.id to (installed?.audit(spec, p) ?: audit(spec, p)) }
        require(audits.values.all { it.matches(Regex("[a-f0-9]{64}")) }) { "Incomplete installed unit audit" }
        require(launcher() == pinned)
        requirePortableLocks()
        val result = QuadletInstallResult(intentSha256 = ReleaseLocks.sha256(intentBytes), installedAuditSha256 = audits)
        ReleasePrivateFiles.save(resultPath, json.encodeToString(result).toByteArray())
        return result
    }
}

internal fun quadletInstallEffect(args: List<String>, timeoutSeconds: Long = 40) {
    // Never wait for a pipe read before the deadline: a stalled privileged child can keep
    // stdout open forever. Child output is not authority and is deliberately discarded.
    val process = ProcessBuilder(args).redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .redirectError(ProcessBuilder.Redirect.DISCARD).apply { environment().clear() }.start()
    try {
        require(process.waitFor(timeoutSeconds, TimeUnit.SECONDS) && process.exitValue() == 0) {
            "Quadlet install effect uncertain or failed; retain original intent"
        }
    } finally {
        if (process.isAlive) { process.destroyForcibly(); process.waitFor(5, TimeUnit.SECONDS) }
    }
}

/** Narrow root-side exclusive copy. The pinned root executable, not `install -T`, owns the
 * destination open. Existing directories are observed, never chmod/chowned or replaced.
 */
internal object RuntimeQuadletRootCopy {
    /** Root dispatcher independently opens the site bootstrap and supplies the exact
     * release/run bundle verifier; no privileged path is received from the owner. */
    fun copyPortable(host: PortableHostRuntime, member: String, index: Int, expected: String,
        controller: String, requireBoundBundle: (GenerationBundle) -> Unit) {
        require(UnixSystem().uid == 0L && expected.matches(Regex("[a-f0-9]{64}")) &&
            member == host.member && index in 0..4095)
        PinnedBackupController.verify(host, controller)
        host.tool("java"); host.tool("setpriv"); host.tool("podman")
        val root = host.generationRoot
        val trusted = host.context.dataRoot.parent
        PortableHostRuntime.requireRootAncestors(trusted)
        GenerationCapacityRegistry.portableDirectory(host.context.dataRoot, host.ownerUid, host.ownerGid)
        GenerationCapacityRegistry.portableDirectory(root.parent, host.ownerUid, host.ownerGid)
        GenerationCapacityRegistry.portableDirectory(root, host.ownerUid, host.ownerGid)
        val staging = root.resolve("quadlet-install-$member")
        GenerationCapacityRegistry.portableDirectory(staging, host.ownerUid, host.ownerGid)
        val result = root.resolve("quadlet-install-$member.result.json")
        val intentPath = root.resolve("quadlet-install-$member.intent.json")
        val bundlePath = root.resolve("bundle.json")
        val stage = staging.resolve("$index.source")
        fun original(path: Path, limit: Int): ByteArray {
            val attrs = Files.readAttributes(path, "unix:uid,gid,mode,nlink,dev,ino", NOFOLLOW_LINKS)
            require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
                (attrs.getValue("uid") as Number).toLong() == host.ownerUid &&
                (attrs.getValue("gid") as Number).toLong() == host.ownerGid &&
                (attrs.getValue("nlink") as Number).toLong() == 1L &&
                (attrs.getValue("mode") as Number).toInt() and 0xFFF == 0x180)
            // Resolve each unprivileged-controlled component against an open directory
            // descriptor. Never follow a path-component symlink between checks and open.
            fun read(dir: java.nio.file.SecureDirectoryStream<Path>, components: List<Path>): ByteArray =
                if (components.size == 1) dir.newByteChannel(components.single(), setOf(READ, NOFOLLOW_LINKS)).use {
                    java.nio.channels.Channels.newInputStream(it).readNBytes(limit + 1)
                } else dir.newDirectoryStream(components.first(), NOFOLLOW_LINKS).use { read(it, components.drop(1)) }
            val bytes = Files.newDirectoryStream(trusted).use { dir ->
                require(dir is java.nio.file.SecureDirectoryStream<Path>) { "Descriptor-relative reads required" }
                read(dir, trusted.relativize(path).toList())
            }
            require(bytes.size in 1..limit &&
                Files.readAttributes(path, "unix:uid,gid,mode,nlink,dev,ino", NOFOLLOW_LINKS) == attrs)
            return bytes
        }
        val json = Json { encodeDefaults = true }
        val intentBytes = original(intentPath, PORTABLE_QUADLET_INSTALL_INTENT_MAX_BYTES)
        val intent = json.decodeFromString<QuadletInstallIntent>(intentBytes.decodeToString(throwOnInvalidSequence = true))
        val bundleBytes = original(bundlePath, 4194304)
        val bundle = json.decodeFromString<GenerationBundle>(bundleBytes.decodeToString(throwOnInvalidSequence = true))
        requireBoundBundle(bundle)
        require(intent.schemaVersion == 1 && intent.generation == host.context.generation && intent.member == member &&
            bundle.request.portable == host.context.binding && bundle.request.id == intent.generation &&
            intent.bundleSha256 == ReleaseLocks.sha256(bundleBytes) &&
            json.encodeToString(intent).encodeToByteArray().contentEquals(intentBytes) && !Files.exists(result, NOFOLLOW_LINKS))
        val spec = bundle.members.single { it.spec.name == member }.spec
        require(spec.fragmentBinding?.controllerSha256 == controller)
        val pid = requireNotNull(intent.ownerPid)
        val ticks = requireNotNull(intent.ownerStartTicks)
        host.requireOwnerLocks(pid, ticks)
        val rendered = RuntimeQuadlets.render(spec, host)
        val destinations = rendered.files.mapKeys { (relative, _) -> host.quadletDestination(relative).toString() }
        val hashes = destinations.mapValues { (_, value) -> ReleaseLocks.sha256(value.encodeToByteArray()) }
        val destination = requireNotNull(destinations.keys.elementAtOrNull(index))
        require(intent.stagedDestinations == destinations.keys.toList() && hashes == intent.filesSha256 &&
            intent.specSha256 == rendered.specSha256 && hashes.getValue(destination) == expected)
        val bytes = original(stage, 65536)
        require(bytes.contentEquals(destinations.getValue(destination).encodeToByteArray()) &&
            !Files.exists(result, NOFOLLOW_LINKS) &&
            original(intentPath, PORTABLE_QUADLET_INSTALL_INTENT_MAX_BYTES).contentEquals(intentBytes) &&
            original(bundlePath, 4194304).contentEquals(bundleBytes))
        host.requireOwnerLocks(pid, ticks)
        createExclusive(Path.of(destination), bytes)
    }

    fun copy(source: Path, destination: Path, expected: String, controller: String) {
        require(UnixSystem().uid == 0L && expected.matches(Regex("[a-f0-9]{64}")))
        PinnedBackupController.verify(controller)
        val stagingPattern = Regex("/mnt/media/p0-v3/release-generations/(q-[a-f0-9]{12})/quadlet-install-(q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,39})/([0-9]+)\\.source")
        val match = requireNotNull(stagingPattern.matchEntire(source.toString())) { "Foreign Quadlet staging path" }
        val (generation, member, indexText) = match.destructured
        require(member.startsWith("$generation-") && source.isAbsolute && source.normalize() == source)
        val name = "p0v3-q-[a-f0-9]{12}-[a-z0-9-]+"
        require(destination.toString().matches(Regex("/etc/containers/systemd/p0-v3/$name\\.container|/etc/systemd/system/$name\\.service\\.d/50-p0-lifecycle\\.conf")) &&
            destination.normalize() == destination)
        val originalRoot = GenerationRuntime.BASE.resolve(generation)
        val owner = (Files.getAttribute(originalRoot, "unix:uid", NOFOLLOW_LINKS) as Number).toLong()
        require(owner in 1..65534)
        fun original(path: Path, limit: Int): ByteArray {
            require(Files.isRegularFile(path, NOFOLLOW_LINKS) &&
                (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                Files.getPosixFilePermissions(path) == PosixFilePermissions.fromString("rw-------") &&
                Files.isDirectory(path.parent, NOFOLLOW_LINKS) &&
                (Files.getAttribute(path.parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                Files.getPosixFilePermissions(path.parent) == PosixFilePermissions.fromString("rwx------")) {
                "Untrusted original Quadlet record"
            }
            return Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(limit + 1) }.also {
                require(it.size in 1..limit) { "Invalid original Quadlet record size" }
            }
        }
        val intentBytes = original(originalRoot.resolve("quadlet-install-$member.intent.json"), 65536)
        val json = Json { encodeDefaults = true }
        val intent = json.decodeFromString<QuadletInstallIntent>(intentBytes.decodeToString(throwOnInvalidSequence = true))
        val bundleBytes = original(originalRoot.resolve("bundle.json"), 4 * 1024 * 1024)
        val bundle = json.decodeFromString<GenerationBundle>(bundleBytes.decodeToString(throwOnInvalidSequence = true))
        require(ReleaseLocks.sha256(bundleBytes) == intent.bundleSha256 &&
            authorizes(intent, bundle, generation, member, indexText.toIntOrNull() ?: -1,
                destination, expected, controller) &&
            json.encodeToString(intent).toByteArray().contentEquals(intentBytes) &&
            !Files.exists(originalRoot.resolve("quadlet-install-$member.result.json"), NOFOLLOW_LINKS)) {
            "Foreign or completed original Quadlet installation"
        }
        val bytes = original(source, 65536)
        require(ReleaseLocks.sha256(bytes) == expected) { "Staged Quadlet source changed" }
        createExclusive(destination, bytes)
    }

    internal fun authorizes(intent: QuadletInstallIntent, bundle: GenerationBundle,
        generation: String, member: String, index: Int, destination: Path, expected: String,
        controller: String): Boolean {
        if (intent.schemaVersion != 1 || intent.generation != generation || intent.member != member ||
            intent.ownerPid != null || intent.ownerStartTicks != null || bundle.request.portable != null ||
            bundle.request.id != generation || index !in intent.stagedDestinations.indices ||
            intent.stagedDestinations[index] != destination.toString() ||
            intent.filesSha256[destination.toString()] != expected) return false
        val spec = bundle.members.singleOrNull { it.spec.name == member }?.spec ?: return false
        if (spec.fragmentBinding?.controllerSha256 != controller ||
            spec.executionBackend != RuntimeExecutionBackend.QUADLET_V2) return false
        val rendered = RuntimeQuadlets.render(spec)
        return rendered.specSha256 == intent.specSha256 &&
            rendered.files.mapKeys { entry ->
                val relative = entry.key
                (if (relative.endsWith(".container")) Path.of("/etc/containers/systemd/p0-v3")
                 else Path.of("/etc/systemd/system")).resolve(relative).toString()
            }.mapValues { ReleaseLocks.sha256(it.value.toByteArray()) } == intent.filesSha256
    }

    /** Root-owned ancestors cannot be replaced by the unprivileged controller between
     * check and O_EXCL. [anchor] and [owner] permit isolated adversarial unit tests only. */
    internal fun createExclusive(destination: Path, bytes: ByteArray, anchor: Path = Path.of("/"), owner: Long = 0L) {
        require(destination.isAbsolute && destination.normalize() == destination &&
            anchor.isAbsolute && anchor.normalize() == anchor && destination.startsWith(anchor) &&
            destination != anchor && bytes.isNotEmpty() && bytes.size <= 65536)
        fun safeDirectory(path: Path) {
            require(Files.isDirectory(path, NOFOLLOW_LINKS) &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                Files.getPosixFilePermissions(path).none { it.name == "GROUP_WRITE" || it.name == "OTHERS_WRITE" }) {
                "Untrusted Quadlet destination ancestor"
            }
        }
        var parent = destination.parent
        val missing = mutableListOf<Path>()
        while (!Files.exists(parent, NOFOLLOW_LINKS)) {
            missing.add(parent)
            require(parent != anchor) { "Missing trusted destination root" }
            parent = parent.parent ?: error("Missing trusted destination root")
        }
        var ancestor: Path? = parent
        while (ancestor != null && ancestor.startsWith(anchor)) {
            safeDirectory(ancestor)
            ancestor = if (ancestor == anchor) null else ancestor.parent
        }
        for (dir in missing.asReversed()) {
            safeDirectory(dir.parent)
            Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x")))
            // sudo's inherited umask may be 077. Root owns this NEW inode,
            // so set the exact traversable mode before the non-root installed
            // audit; never chmod a pre-existing directory or another release.
            Files.setPosixFilePermissions(dir,PosixFilePermissions.fromString("rwxr-xr-x"))
            safeDirectory(dir)
            FileChannel.open(dir.parent, READ).use { it.force(true) }
        }
        safeDirectory(destination.parent)
        FileChannel.open(destination, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--"))).use { channel ->
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) channel.write(buffer)
            // Do not inherit sudo's umask: the non-root audit must read the root-owned
            // sources, while no non-root actor may change them.
            Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString("rw-r--r--"))
            channel.force(true)
        }
        FileChannel.open(destination.parent, READ).use { it.force(true) }
    }
}
