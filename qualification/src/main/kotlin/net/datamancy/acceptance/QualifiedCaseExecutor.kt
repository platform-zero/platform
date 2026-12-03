package net.datamancy.acceptance

import com.sun.security.auth.module.UnixSystem
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

@Serializable enum class ExecutionPhase { INSTALL, RESTORE }
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class ExecutionBinding(val trialId: String, val generationId: String,
    val phase: ExecutionPhase, val candidate: CandidateIdentity,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val portableSite: PortableAcceptanceBinding? = null) {
    internal fun selectedSite(): PortableAcceptanceSite? = portableSite?.read(generationId, candidate.sitePolicySha256)

    internal fun matchesOriginalInstall(source: ExecutionBinding, installGeneration: String): Boolean {
        if (source.copy(portableSite = null) != copy(phase = ExecutionPhase.INSTALL,
                generationId = installGeneration, portableSite = null)) return false
        val targetSite = selectedSite()
        val sourceSite = source.selectedSite()
        if (targetSite == null || sourceSite == null) return targetSite == null && sourceSite == null
        targetSite.requireOriginal(sourceSite)
        return true
    }
}
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class NativeCaseObservation(val schemaVersion: Int = 1, val invocationId: String,
    val serviceId: String, val surface: Surface, val generationId: String, val phase: ExecutionPhase,
    val assertions: Map<String, Boolean>, val artifacts: Map<String, String>,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val journey: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val variant: CaseVariant? = null)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class CaseInvocation(val invocationId: String, val binding: ExecutionBinding,
    val serviceId: String, val surface: Surface, val inventorySha256: String, val manifestSha256: String,
    val runnerSha256: String, val requiredAssertions: Set<String>,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val journey: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val variant: CaseVariant? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val contextSha256: String? = null) {
    fun evidenceKey(): String = if (journey != null && variant != null) JourneyKey(serviceId, journey, surface, variant).id
        else "$serviceId-${surface.name.lowercase()}"
}
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class PhaseInvocation(val binding: ExecutionBinding, val artifactRoot: String, val journalHead: String,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val stagedOnly: Boolean = false,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val portableCaseOnly: Boolean = false)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class PhaseExecution(val invocation: PhaseInvocation, val passed: Boolean,
    val cases: Int, val resultsSha256: String?, val failureType: String?,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val rssPhaseClaimSha256: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val rssCompletionPath: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val caseClosureSha256: Map<String, String>? = null)
@Serializable data class QualifiedCaseResult(val invocation: CaseInvocation, val passed: Boolean,
    val finished: Boolean, val exitCode: Int?, val logSha256: String,
    val observationSha256: String?, val artifactHashes: Map<String, String>, val failureType: String?)

/** Source snapshot identity only. Coverage gaps are reported, never admitted as phase readiness. */
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class StagedSourceSuite(val inventoryPath: String, val manifestPath: String,
    val definitionSha256: String, val coverageGaps: List<String>,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val definitionPath: String? = null)

/** Implemented by the platform RSS exclusion controller through a constrained authenticated bridge.
 * Begin must append durable generation-bound exclusion before a runner can perform ANY side effect.
 * Per-case complete must read back native result + adapter request + oracle + saved case result;
 * only phase complete releases whole-RSS-operation exclusion after all eleven case readbacks.
 * Throw on uncertainty;
 * there is no caller-provided success flag, no implicit replay or catch-and-continue. */
@Serializable data class RssQualificationClaim(val invocationId: String, val generationId: String, val serviceId: String,
    val bundleSha256: String, val intentSha256: String, val contextSha256: String, val claimSha256: String,
    val phaseClaimSha256: String)
@Serializable data class RssQualificationCompletion(val invocationId: String, val claimSha256: String, val resultSha256: String)
@Serializable data class RssQualificationPhaseClaim(val trialId: String, val generationId: String,
    val phase: ExecutionPhase, val stagedOnly: Boolean, val bundleSha256: String, val inventorySha256: String,
    val manifestSha256: String, val intentSha256: String, val phaseClaimSha256: String)
@Serializable data class RssQualificationPhaseCompletion(val trialId: String, val generationId: String,
    val phase: ExecutionPhase, val phaseClaimSha256: String, val resultSha256: String)
@Serializable data class NativeQualificationCaseClaim(val invocationId: String, val generationId: String,
    val serviceId: String, val trialId: String, val candidate: CandidateIdentity,
    val manifestSha256: String, val targetMemberName: String, val targetFingerprint: String,
    val phase: ExecutionPhase, val caseIntentSha256: String, val contextSha256: String,
    val claimSha256: String)
@Serializable data class NativeQualificationCaseCompletion(val invocationId: String,
    val claimSha256: String, val resultSha256: String)
/** An authoritative, generation-private controller callback. Begin creates a durable 0600
 * native claim AFTER immutable context/intent are saved, then returns its exact SHA through a
 * trusted environment injected by this executor, never by ambient env/case context. Complete
 * reads the durable semantic result; an uncertain begin/complete may not be replayed. */
interface NativeQualificationCaseOperation {
    fun beginNative(invocation: CaseInvocation, caseDir: Path, caseIntentSha256: String,
        contextSha256: String, targetMemberName: String,
        targetFingerprint: String): NativeQualificationCaseClaim
    fun complete(invocation: CaseInvocation, caseDir: Path, claimSha256: String,
        resultSha256: String): NativeQualificationCaseCompletion
}

interface RssQualificationCaseOperation {
    fun beginPhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
        inventorySha256: String, manifestSha256: String, bundleSha256: String,
        intentSha256: String): RssQualificationPhaseClaim
    fun completePhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
        phaseClaimSha256: String, resultSha256: String): RssQualificationPhaseCompletion
    fun begin(invocation: CaseInvocation, caseDir: Path, intentSha256: String,
        contextSha256: String, bundleSha256: String, phaseClaimSha256: String): RssQualificationClaim
    fun complete(invocation: CaseInvocation, caseDir: Path, claimSha256: String,
        phaseClaimSha256: String, resultSha256: String): RssQualificationCompletion
}

/** Bounded host stdout+stderr capture; pipe backpressure prevents unbounded output while
 * the owner-thread CASE_NATIVE request is awaiting its reply. A failed drain is poisoned. */
internal class HostRunnerOutput(private val input: InputStream, private val channel: FileChannel,
    private val deadlineNanos: Long, private val maximum: Long = 4L * 1024 * 1024) : AutoCloseable {
    private var bytes = 0L
    private var poisoned = false
    fun pump() {
        check(!poisoned) { "Host runner capture uncertain" }
        try {
            while (true) {
                check(System.nanoTime() < deadlineNanos && !Thread.currentThread().isInterrupted)
                val available = input.available()
                if (available == 0) break
                check(bytes + available <= maximum) { "Host runner output exceeds retained cap" }
                val chunk = input.readNBytes(minOf(available, 8192))
                check(chunk.isNotEmpty() && chunk.size <= maximum - bytes)
                val buffer = ByteBuffer.wrap(chunk)
                while (buffer.hasRemaining()) {
                    check(System.nanoTime() < deadlineNanos && channel.write(buffer) > 0)
                }
                bytes += chunk.size
            }
        } catch (failure: Throwable) { poisoned = true; throw failure }
    }
    fun seal() { pump(); channel.force(true); check(!poisoned) }
    override fun close() { channel.force(true); channel.close() }
}

/**
 * Executes pinned runners with durable intents and checks their structured native assertions.
 * A zero exit alone never passes. Runners receive no ambient provider/owner credentials.
 * The caller must verify generation ownership and retain a qualification BEGIN before invoking
 * this effectful entry point. This class does not install, approve or activate a release.
 */
object QualifiedCaseExecutor {
    private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private val fileMode = PosixFilePermissions.fromString("rw-------")
    private val dirMode = PosixFilePermissions.fromString("rwx------")
    private val slug = Regex("[a-z][a-z0-9-]{0,95}")
    private val hashPattern = Regex("[a-f0-9]{64}")
    internal val nativeQualificationProducts = setOf("alloy", "loki", "node-exporter", "onlyoffice",
        "opensearch", "crowdsec", "qbittorrent")
    internal val rssExclusionProducts = setOf("mastodon-rss-publisher", "rss-jobs", "rss-pack-analysis", "rss-pack-aus",
        "rss-pack-aus-state", "rss-pack-china", "rss-pack-china-state", "rss-pack-tas", "rss-pack-us",
        "rss-pack-us-state", "rss-pack-world")
    private val reserved = setOf("intent.json", "result.json", "native-result.json", "runner.log", "context.json",
        "context.proposed.json", "case-closure.json", "qualification-case-gate.json",
        "adapter-request.json", "adapter-result.json")
    private val reservedTrees = setOf("owner-proofs", "owner-native", "control-requests", "control-results")
    private fun reservedArtifact(path: Path): Boolean = path.toString() in reserved ||
        path.nameCount > 0 && path.getName(0).toString() in reservedTrees
    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun fileHash(path: Path): String = Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(65536)
        while (true) { val n = input.read(buffer); if (n < 0) break; digest.update(buffer, 0, n) }
        digest.digest().joinToString("") { "%02x".format(it) }
    }
    @OptIn(ExperimentalSerializationApi::class)
    @Serializable private data class DefinitionBinding(val inventorySha256: String, val manifestSha256: String,
        val runnerHashes: Map<String, String>,
        @EncodeDefault(EncodeDefault.Mode.NEVER) val requirementsSha256: String? = null)
    private fun definitionBytes(inventoryBytes: ByteArray, manifestBytes: ByteArray,
        runners: Map<String, String>, schema: Int): ByteArray = json.encodeToString(DefinitionBinding(
        hash(inventoryBytes), hash(manifestBytes), runners.toSortedMap(),
        if (schema == 2) CompletionRequirements.sha256() else null)).toByteArray()
    private fun definitionHash(inventoryBytes: ByteArray, manifestBytes: ByteArray, runners: Map<String, String>, schema: Int) =
        hash(definitionBytes(inventoryBytes, manifestBytes, runners, schema))

    /** Select the existing v2 runner/adapter and bind its exact files. This scoped local appliance case
     * neither consumes a historical generation nor writes an activation/whole-phase result. */
    internal fun applianceBrowserCommand(manifestPath: Path, key: String, checkOnly: Boolean, args: List<String>): List<String> {
        require(args.size == 8)
        val ownerOnly = args[6] == "-"
        val filesV4 = key == "seafile--workflow--web--browser"
        require(key !in setOf("sogo--workflow--web--browser",
            "prometheus--workflow--web--browser", "grafana--workflow--web--browser", "qbittorrent--workflow--web--browser", "erpnext--workflow--web--browser", "matrix-authentication-service--workflow--web--browser", "element--workflow--web--browser") || checkOnly) {
            "Scoped browser live admission held"
        }
        require((!filesV4 || ownerOnly) && (!ownerOnly || filesV4 || key in
            setOf("keycloak--workflow--web--browser", "searxng--workflow--web--browser", "wikijs--workflow--web--browser")))
        val policyFlag = when {
            checkOnly -> "--no-effects"
            filesV4 -> "--fresh-seafile-v4-no-notices"
            ownerOnly -> "--no-product-notices"
            key == "alertmanager--workflow--web--browser" -> "--use-original-alertmanager1-policy"
            key == "ntfy--workflow--web--browser" -> "--use-original-ntfy1-policy"
            key == "forgejo--workflow--web--browser" -> "--use-original-forgejo1-policy"
            else -> "--accept-disposable-qbt-notice"
        }
        require(args.last() == policyFlag)
        val manifest = manifestPath.toAbsolutePath().normalize()
        val root = manifest.parent.parent
        require(manifest == root.resolve("cases/manifest.json") && manifest.toRealPath() == manifest &&
            Files.size(manifest) in 1..4194304)
        val bytes = Files.readAllBytes(manifest)
        val case = Coverage.applianceBrowser(json.decodeFromString<CoverageManifest>(bytes.decodeToString(throwOnInvalidSequence = true)), key)
        require(Coverage.helperGaps(case, root).isEmpty())
        val pins = case.executableFiles().sorted().joinToString("") { name ->
            require(name.matches(Regex("(?:cases|scripts|runners)/[a-zA-Z0-9._-]+")))
            val path = root.resolve(name)
            require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1..16777216 &&
                (name !in listOf(case.runner, case.adapter) || Files.isExecutable(path)))
            "$name\t${fileHash(path)}\n"
        }
        return listOf("/usr/bin/python3", "-IB", root.resolve(case.runner).toString(),
            if (checkOnly) "--check-appliance-browser" else "--execute-appliance-browser", key,
            hash(bytes), hash(pins.toByteArray())) + args
    }

    /** Raw existing definition-hash preimage, never a second policy or authority token. */
    internal fun definitionSidecarBytes(inventoryBytes: ByteArray, manifestBytes: ByteArray,
        runners: Map<String, String>, schema: Int): ByteArray =
        definitionBytes(inventoryBytes, manifestBytes, runners, schema)
    internal fun saveDefinitionSidecar(path: Path, bytes: ByteArray, candidateSha256: String) {
        require(path.isAbsolute && path.normalize() == path &&
            path.fileName.toString().matches(Regex("(?:phase|staged)-[a-z][a-z0-9-]{0,95}-(?:install|restore)\\.definition-v2\\.json")) &&
            bytes.size in 1..4194304 && hash(bytes) == candidateSha256 &&
            path.parent.toRealPath() == path.parent && Files.isDirectory(path.parent, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(path.parent, NOFOLLOW_LINKS) == dirMode &&
            (Files.getAttribute(path.parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            !Files.exists(path, NOFOLLOW_LINKS)) { "Original definition preimage must be fresh" }
        // CREATE_NEW + data and parent fsync; incomplete originals remain reserved, never adopted.
        save(path, bytes.decodeToString(throwOnInvalidSequence = true))
        require(fileHash(path) == candidateSha256)
    }

    /** One actual definition producer for pre-BEGIN and BEGIN; runner bytes and
     * requirements are from the selected files, never caller-provided hashes. */
    fun definitionPreimage(inventoryPath: Path, manifestPath: Path): ByteArray {
        for (path in listOf(inventoryPath, manifestPath)) require(Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            Files.size(path) in 1..4194304) { "Missing or oversized definition" }
        val inventoryBytes = Files.readAllBytes(inventoryPath)
        val manifestBytes = Files.readAllBytes(manifestPath)
        val manifest = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        val root = manifestPath.toAbsolutePath().normalize().parent.parent.toRealPath()
        val runners = manifest.cases.flatMap { it.executableFiles() }.toSet().associateWith { file ->
            val path = root.resolve(file).toRealPath()
            require(path.startsWith(root) && Files.isRegularFile(path) && Files.size(path) <= 16777216) { "Unsafe runner definition" }
            fileHash(path)
        }
        return definitionBytes(inventoryBytes, manifestBytes, runners, manifest.schemaVersion)
    }
    fun definitionSha256(inventoryPath: Path, manifestPath: Path): String =
        hash(definitionPreimage(inventoryPath,manifestPath))

    /** No staging, launch, or journal writes. Expected digest and paths are owner inputs. */
    internal fun verifyInstalledSources(suiteRoot: Path, inventoryPath: Path, manifestPath: Path, expectedDefinition: String) {
        fun canonical(path: Path) = path.isAbsolute && path.normalize() == path && path.toRealPath() == path
        fun source(path: Path, directory: Boolean) {
            require(canonical(path)) { "Aliased installed Acceptance source" }
            val attributes = Files.readAttributes(path, "unix:mode,nlink,size", NOFOLLOW_LINKS)
            val mode = attributes.getValue("mode") as Int
            require((mode and 0xf000) == (if (directory) 0x4000 else 0x8000) && (mode and 0xe12) == 0 &&
                (directory || (attributes["nlink"] == 1 && (attributes["size"] as Long) in 1..16777216))) {
                "Unsafe installed Acceptance source type, mode or size"
            }
        }
        source(suiteRoot, directory = true)
        require(manifestPath == suiteRoot.resolve("cases/manifest.json")) { "Foreign installed manifest path" }
        source(manifestPath.parent, directory = true)
        source(inventoryPath, directory = false)
        source(manifestPath, directory = false)
        require(Files.size(manifestPath) in 1..4194304 && Files.size(inventoryPath) in 1..4194304)
        val inventoryBytes = Files.readAllBytes(inventoryPath)
        val manifestBytes = Files.readAllBytes(manifestPath)
        val manifest = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        require(manifest.schemaVersion == 2 && manifest.cases.size in 1..256)
        val executables = manifest.cases.flatMap { listOfNotNull(it.runner, it.adapter) }.toSet()
        val hashes = manifest.cases.flatMap { it.executableFiles() }.toSet().associateWith { file ->
            val relative = Path.of(file)
            val path = suiteRoot.resolve(relative)
            require(!relative.isAbsolute && relative.toString() == file && relative.normalize() == relative &&
                path != suiteRoot && path.startsWith(suiteRoot)) { "Foreign installed suite member" }
            var parent = path.parent
            while (parent != suiteRoot) {
                source(parent, directory = true)
                parent = parent.parent
            }
            source(path, directory = false)
            require(file !in executables || Files.isExecutable(path)) { "Installed launcher is not executable" }
            fileHash(path)
        }
        require(definitionHash(inventoryBytes, manifestBytes, hashes, manifest.schemaVersion) == expectedDefinition) {
            "Installed Acceptance source definition differs from owner binding"
        }
    }

    /** CREATE_NEW source-suite snapshot. A dirty checkout is an input, never the pinned
     * execution root. No source mode is changed, and a partial destination is retained.
     * Only declared launcher roles gain execute permission on the NEW copied bytes.
     */
    fun stageSourceSuite(inventoryPath: Path, manifestPath: Path, destinationRoot: Path): StagedSourceSuite {
        val uid = UnixSystem().uid
        require(inventoryPath.isAbsolute && inventoryPath.normalize() == inventoryPath &&
            manifestPath.isAbsolute && manifestPath.normalize() == manifestPath &&
            manifestPath.fileName.toString() == "manifest.json" &&
            manifestPath.parent.fileName.toString() == "cases")
        val sourceRoot = manifestPath.parent.parent
        require(sourceRoot.toRealPath() == sourceRoot &&
            destinationRoot.isAbsolute && destinationRoot.normalize() == destinationRoot &&
            !destinationRoot.startsWith(sourceRoot) && !sourceRoot.startsWith(destinationRoot) &&
            destinationRoot.parent.toRealPath() == destinationRoot.parent &&
            Files.isDirectory(destinationRoot.parent, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(destinationRoot.parent, NOFOLLOW_LINKS) == dirMode &&
            (Files.getAttribute(destinationRoot.parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == uid &&
            !Files.exists(destinationRoot, NOFOLLOW_LINKS)) { "Fresh owner-controlled suite destination required" }
        fun source(path: Path, maximum: Int): ByteArray {
            require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
                Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1..maximum.toLong() &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == uid &&
                (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L)
            val before = Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS)
            val bytes = FileChannel.open(path, setOf(READ, NOFOLLOW_LINKS)).use { channel ->
                val length = channel.size()
                require(length in 1..maximum.toLong())
                val buffer = ByteBuffer.allocate(length.toInt())
                while (buffer.hasRemaining()) require(channel.read(buffer) > 0)
                require(channel.size() == length)
                buffer.array()
            }
            val after = Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS)
            require(before.fileKey() != null && before.fileKey() == after.fileKey() &&
                before.size() == after.size() && before.lastModifiedTime() == after.lastModifiedTime() &&
                path.toRealPath() == path)
            return bytes
        }
        val inventory = source(inventoryPath, 4194304)
        val manifestBytes = source(manifestPath, 4194304)
        val definition = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        require(definition.schemaVersion == 2 && definition.cases.size in 1..256)
        val names = definition.cases.flatMap { it.executableFiles() }.toSet()
        require(names.size in 1..2048)
        val launchers = definition.cases.flatMap { listOfNotNull(it.runner, it.adapter) }.toSet()
        require(launchers.isNotEmpty() && launchers.all { it in names })
        val allowed = Regex("(?:cases|runners|scripts)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
        require(names.all { it.matches(allowed) && it.split('/').none { part -> part in setOf(".", "..") } } &&
            inventoryPath != manifestPath &&
            names.none { it == "cases/manifest.json" || it == "inventory.json" })
        // Inspect the source tree before narrowing it to declared members. Otherwise an
        // omitted local import could look like an external module in the staged copy.
        val undeclared = definition.cases.flatMap { Coverage.helperGaps(it, sourceRoot) }.distinct()
        require(undeclared.isEmpty()) { "Source suite has missing or unpinned local dependencies: ${undeclared.take(8)}" }
        val destinations = linkedMapOf("inventory.json" to inventory, "cases/manifest.json" to manifestBytes)
        // Bound the entire source snapshot; no unspecified worktree files enter the suite.
        var total = inventory.size.toLong() + manifestBytes.size
        for (name in names.sorted()) {
            val bytes = source(sourceRoot.resolve(name), 16777216)
            total += bytes.size
            require(total <= 256L * 1024 * 1024) { "Oversized executable suite snapshot" }
            destinations[name] = bytes
        }
        val stagedDirMode = PosixFilePermissions.fromString("rwxr-xr-x")
        Files.createDirectory(destinationRoot, PosixFilePermissions.asFileAttribute(stagedDirMode))
        Files.setPosixFilePermissions(destinationRoot, stagedDirMode) // NEW inode only; override restrictive umask.
        FileChannel.open(destinationRoot.parent, READ).use { it.force(true) }
        fun writeMember(name: String, bytes: ByteArray) {
            val target = destinationRoot.resolve(name)
            var directory = destinationRoot
            for (part in destinationRoot.relativize(target.parent)) {
                val child = directory.resolve(part)
                if (!Files.exists(child, NOFOLLOW_LINKS)) {
                    Files.createDirectory(child, PosixFilePermissions.asFileAttribute(stagedDirMode))
                    Files.setPosixFilePermissions(child, stagedDirMode) // NEW directory only.
                    FileChannel.open(directory, READ).use { it.force(true) }
                }
                require(child.toRealPath() == child && Files.isDirectory(child, NOFOLLOW_LINKS) &&
                    Files.getPosixFilePermissions(child, NOFOLLOW_LINKS) == stagedDirMode)
                directory = child
            }
            val mode = PosixFilePermissions.fromString(if (name in launchers) "rwxr-xr-x" else "rw-r--r--")
            FileChannel.open(target, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(mode)).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) require(channel.write(buffer) > 0)
                channel.force(true)
            }
            Files.setPosixFilePermissions(target, mode) // NEW file only; source inode is untouched.
            FileChannel.open(target.parent, READ).use { it.force(true) }
            require(Files.getPosixFilePermissions(target, NOFOLLOW_LINKS) == mode &&
                (Files.getAttribute(target, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == uid &&
                (Files.getAttribute(target, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
                Files.isRegularFile(target, NOFOLLOW_LINKS) && fileHash(target) == hash(bytes))
        }
        for ((name, bytes) in destinations.toSortedMap()) writeMember(name, bytes)
        // A racing checkout mutation cannot silently authenticate the captured source.
        require(source(inventoryPath, 4194304).contentEquals(inventory) &&
            source(manifestPath, 4194304).contentEquals(manifestBytes) &&
            names.all { hash(source(sourceRoot.resolve(it), 16777216)) == fileHash(destinationRoot.resolve(it)) })
        val stagedInventory = destinationRoot.resolve("inventory.json")
        val stagedManifest = destinationRoot.resolve("cases/manifest.json")
        val raw = definitionPreimage(stagedInventory, stagedManifest) // Existing definition producer ONLY.
        val digest = hash(raw)
        verifyInstalledSources(destinationRoot, stagedInventory, stagedManifest, digest)
        val gaps = Coverage.gaps(json.decodeFromString<Inventory>(inventory.decodeToString(
            throwOnInvalidSequence = true)), definition, destinationRoot)
        val definitionName = "preflight-definition-v2.json"
        writeMember(definitionName, raw)
        return StagedSourceSuite(stagedInventory.toString(), stagedManifest.toString(), digest, gaps,
            destinationRoot.resolve(definitionName).toString())
    }

    private fun requirePortableCaseContext(inputs: Map<String, JsonObject>) {
        val expected = JsonObject(mapOf("recipe" to JsonPrimitive("private-native-bao-principals-v2")))
        require(inputs == mapOf("openbao--workflow--headless--native" to expected)) {
            "Portable engineering context must name only the selected recipe"
        }
    }

    internal fun requireQualifiedContexts(cases: List<FunctionalCase>, inputs: Map<String, JsonObject>,
        ownerPreparesCredentials: Boolean = false) {
        val qualified = cases.filter { it.runner == "scripts/qualified-runner.py" }.map { it.evidenceKey() }.toSet()
        require(inputs.keys.containsAll(qualified) && qualified.all { inputs.getValue(it).isNotEmpty() }) {
            "Nonempty explicit per-case context required for real adapters"
        }
        val workflow = cases.filter { it.runner == "scripts/qualified-runner.py" &&
            it.serviceId in setOf("mastodon-rss-publisher", "rss-jobs") }
        if (workflow.isNotEmpty() && !ownerPreparesCredentials) {
            require(workflow.map { it.serviceId }.toSet() ==
                setOf("mastodon-rss-publisher", "rss-jobs") && workflow.size == 2) {
                "Real RSS qualification must define both independent publishing workflows"
            }
            val seen = mutableListOf<Triple<String, String, Path>>()
            for (case in workflow) {
                val context = inputs.getValue(case.evidenceKey())
                fun field(key: String) = requireNotNull(context[key]) { "Missing $key for ${case.serviceId}" }
                    .jsonPrimitive.content
                val fixtureId = field("fixtureId")
                val account = field("fixtureSyntheticAccount")
                val token = Path.of(field("fixtureSyntheticTokenFile"))
                require(fixtureId.matches(Regex("rssq-[a-f0-9]{12}")) &&
                    account.matches(Regex("rssq_[a-f0-9]{12}")) &&
                    token.isAbsolute && token.normalize() == token && token.fileName.toString() == "bot.token" &&
                    token.parent.fileName.toString() == fixtureId &&
                    token.parent.parent.fileName.toString() == "qualification-custody" &&
                    token.parent.parent.parent.fileName.toString() == "rss" &&
                    token.parent.parent.parent.parent.fileName.toString().matches(Regex("q-[a-f0-9]{12}")) &&
                    token.parent.toRealPath() == token.parent &&
                    Files.getPosixFilePermissions(token.parent, NOFOLLOW_LINKS) == dirMode) {
                    "Synthetic bot must have a real pinned per-generation private custody slot"
                }
                privateFile(token, 2048) // authorization metadata only; never read or copy a token into context.
                seen += Triple(fixtureId, account, token)
            }
            require(seen.map { it.first }.toSet().size == 2 && seen.map { it.second }.toSet().size == 2 &&
                seen.map { it.third }.toSet().size == 2 &&
                seen.map { it.third.parent.parent.parent.parent }.toSet().size == 1) {
                "Publisher and jobs must not share a synthetic account, token, fixture or generation"
            }
        }
    }

    private fun directory(path: Path) {
        Files.createDirectory(path, PosixFilePermissions.asFileAttribute(dirMode))
    }
    private fun privateFile(path: Path, maxSize: Long) {
        require(path.toAbsolutePath().normalize() == path.toRealPath() && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            Files.size(path) <= maxSize && Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == fileMode &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) { "Unsafe case evidence file" }
    }
    private fun save(path: Path, contents: String) {
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(fileMode)).use {
            val buffer = ByteBuffer.wrap(contents.toByteArray())
            while (buffer.hasRemaining()) it.write(buffer)
            it.force(true)
        }
        FileChannel.open(path.parent, READ).use { it.force(true) }
    }

    /** Select only the exact current-phase producer, then reopen its original raw intent,
     * context, result, observation and oracle. C2 also needs its post-start gate AND fence;
     * RESTORE can never select an INSTALL producer from this current-phase list. */
    private val generatedCrossCaseKeys = RunnerInputs.generatedSourceKeys
    private val managedSourceProofKeys = setOf("managedSourceLaneProofFile", "managedSourceLaneProofSha256")
    private val savedProofFiles = RunnerInputs.managedSavedProofFiles
    internal fun requirePreparedCaseContext(proposed: JsonObject, returned: JsonObject, case: FunctionalCase,
        phase: ExecutionPhase, caseDir: Path, generationId: String? = null) {
        val saved = QualificationExecutionPolicy.savedManagedRestore(case, phase)
        require(proposed.keys.intersect(savedProofFiles.keys + RunnerInputs.targetIsolationPin).isEmpty()) {
            "Caller proposed an owner-only RESTORE pin"
        }
        // Preserve every existing typed predecessor. Saved proofs are a separate
        // owner delta, not a way to remove a Pi order/completion edge.
        requirePreparedPredecessors(proposed, JsonObject(returned - savedProofFiles.keys),
            if (!saved && QualificationExecutionPolicy.managedSourceLaneRequired(case, phase))
                caseDir.resolve("owner-proofs/managed-source-lane.json") else null)
        if (!saved) {
            require(returned.keys.intersect(savedProofFiles.keys).isEmpty()) { "Saved proof outside selected managed RESTORE" }
            return
        }
        require(listOf("sourceInvocation", "sourceObservation").all { proposed[it] != null && proposed[it] == returned[it] }) {
            "Owner changed the original INSTALL evidence selection"
        }
        requireSavedManagedProofs(returned, caseDir, requireNotNull(generationId))
    }

    private fun requireSavedManagedProofs(context: JsonObject, caseDir: Path, generationId: String) {
        val owner = caseDir.resolve("owner-proofs")
        require(owner.isAbsolute && owner.normalize() == owner && owner.toRealPath() == owner &&
            Files.getPosixFilePermissions(owner, NOFOLLOW_LINKS) == dirMode &&
            (Files.getAttribute(owner, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) {
            "Unsafe saved RESTORE owner proof directory"
        }
        fun read(key: String, file: String): Pair<String, JsonObject> {
            val expected = context[key] as? JsonPrimitive
            require(expected != null && expected.isString && hashPattern.matches(expected.content)) { "Missing exact owner pin: $key" }
            val path = owner.resolve(file)
            privateFile(path, 1048576)
            val bytes = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(1048577) }
            require(bytes.size in 1..1048576 && hash(bytes) == expected.content) { "Changed owner proof: $file" }
            return expected.content to json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        }
        val proofs = savedProofFiles.mapValues { (key, file) -> read(key, file) }
        val (intentSha, intent) = proofs.getValue("managedSavedRestoreIntentSha256")
        val (coldSha, cold) = proofs.getValue("managedSavedRestoreColdSha256")
        val result = proofs.getValue("managedSavedRestoreResultSha256").second
        val aux = proofs.getValue("managedSavedRestoreAuxiliarySha256").second
        val isolation = read(RunnerInputs.targetIsolationPin, "target-isolation.json").second
        val source = intent.getValue("source").jsonObject.getValue("id")
        val target = JsonPrimitive(generationId)
        val cid = cold["targetContainerId"] as? JsonPrimitive
        val sourceCid = intent["sourceContainerId"] as? JsonPrimitive
        val stopped = intent["sourceStoppedProofSha256"] as? JsonPrimitive
        require(intent["protocol"] == JsonPrimitive("managed-saved-restore-v1") && source != target &&
            intent.getValue("target").jsonObject["id"] == target && isolation["targetGeneration"] == target &&
            isolation["sourceGeneration"] == source && isolation["targetIngressAbsent"] == JsonPrimitive(true) &&
            stopped != null && stopped.isString && hashPattern.matches(stopped.content) &&
            isolation["sourceStoppedProofSha256"] == stopped && cid != null && cid.isString && hashPattern.matches(cid.content) &&
            sourceCid != null && sourceCid.isString && hashPattern.matches(sourceCid.content) && cid != sourceCid &&
            cold["intentSha256"] == JsonPrimitive(intentSha) && result["intentSha256"] == JsonPrimitive(intentSha) &&
            result["coldResultSha256"] == JsonPrimitive(coldSha) && result["targetContainerId"] == cid &&
            aux.keys == setOf("intentSha256", "nativeContext") && aux["intentSha256"] == JsonPrimitive(intentSha) &&
            aux["nativeContext"] is JsonObject) { "Foreign or inconsistent saved RESTORE proof chain" }
    }

    /** Called immediately after CASE_PREPARE and before immutable case intent/start.
     * The legacy exception is only the original C1-owned source-lane proof. */
    internal fun requirePreparedPredecessors(proposed: JsonObject, returned: JsonObject,
        managedProof: Path? = null) {
        require(proposed.keys.intersect(managedSourceProofKeys).isEmpty() &&
            returned.filterKeys { it in generatedCrossCaseKeys && it !in managedSourceProofKeys } ==
                proposed.filterKeys { it in generatedCrossCaseKeys && it !in managedSourceProofKeys }) {
            "Owner changed selected original predecessor evidence"
        }
        if (managedProof == null) {
            require(returned.keys.intersect(managedSourceProofKeys).isEmpty()) {
                "Managed source proof is only issued for selected Worklane/TUIOS RESTORE"
            }
        } else {
            require(managedProof.isAbsolute && managedProof.normalize() == managedProof &&
                managedProof.fileName.toString() == "managed-source-lane.json" &&
                managedProof.parent.fileName.toString() == "owner-proofs" &&
                returned.keys.intersect(managedSourceProofKeys) == managedSourceProofKeys &&
                returned.getValue("managedSourceLaneProofFile").jsonPrimitive.content == managedProof.toString() &&
                returned.getValue("managedSourceLaneProofSha256").jsonPrimitive.content.matches(hashPattern) &&
                managedProof.parent.toRealPath() == managedProof.parent &&
                Files.getPosixFilePermissions(managedProof.parent, NOFOLLOW_LINKS) == dirMode &&
                (Files.getAttribute(managedProof.parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) {
                "Foreign C1-managed source lane proof"
            }
            privateFile(managedProof, 65536)
            require(Files.size(managedProof) > 0 &&
                fileHash(managedProof) == returned.getValue("managedSourceLaneProofSha256").jsonPrimitive.content) {
                "Changed C1-managed source lane proof"
            }
        }
    }
    internal fun completedSource(artifactRoot: Path, results: List<QualifiedCaseResult>,
        binding: ExecutionBinding, predecessor: FunctionalCase,
        requireClosure: Boolean): Pair<Path, Pair<String, String>> {
        val product = predecessor.serviceId
        val surface = predecessor.surface
        val variant = predecessor.variant
        val prior = results.singleOrNull { result -> result.invocation.serviceId == product &&
            result.invocation.surface == surface && result.invocation.variant == variant &&
            result.invocation.binding == binding && result.invocation.evidenceKey() == predecessor.evidenceKey() &&
            result.invocation.journey == predecessor.journey && result.passed && result.finished && result.exitCode == 0 &&
            result.failureType == null && result.observationSha256?.matches(hashPattern) == true &&
            result.artifactHashes["oracle.json"]?.matches(hashPattern) == true }
            ?: throw IllegalArgumentException("Completed current-phase $product/$surface/$variant predecessor required")
        val source = artifactRoot.resolve(prior.invocation.evidenceKey()).toAbsolutePath().normalize()
        require(source.startsWith(artifactRoot.toAbsolutePath().normalize()) && source != artifactRoot &&
            Files.isDirectory(source, NOFOLLOW_LINKS) && source == source.toRealPath() &&
            Files.getPosixFilePermissions(source, NOFOLLOW_LINKS) == dirMode)
        val intent = source.resolve("intent.json")
        val context = source.resolve("context.json")
        val resultPath = source.resolve("result.json")
        val observation = source.resolve("native-result.json")
        val oracle = source.resolve("oracle.json")
        privateFile(context, 4194304)
        for (file in listOf(intent, resultPath, observation, oracle)) privateFile(file, 1048576)
        require(json.decodeFromString<CaseInvocation>(Files.readString(intent)) == prior.invocation &&
            prior.invocation.binding == binding && prior.invocation.contextSha256?.matches(hashPattern) == true &&
            fileHash(context) == prior.invocation.contextSha256 &&
            json.decodeFromString<QualifiedCaseResult>(Files.readString(resultPath)) == prior &&
            fileHash(observation) == prior.observationSha256 &&
            fileHash(oracle) == prior.artifactHashes["oracle.json"]) {
            "Original completed predecessor raw evidence changed"
        }
        val native = json.decodeFromString<NativeCaseObservation>(Files.readString(observation))
        require(native.schemaVersion == 2 && native.invocationId == prior.invocation.invocationId &&
            native.serviceId == product && native.surface == surface && native.variant == variant &&
            native.generationId == binding.generationId && native.phase == binding.phase &&
            native.assertions.keys == prior.invocation.requiredAssertions && native.assertions.values.all { it } &&
            native.artifacts == prior.artifactHashes &&
            native.artifacts["oracle.json"] == prior.artifactHashes["oracle.json"]) {
            "Predecessor native observation does not bind completed original oracle"
        }
        if (requireClosure) {
            val gateFile = source.resolve("qualification-case-gate.json")
            val closureFile = source.resolve("case-closure.json")
            for (file in listOf(gateFile, closureFile)) privateFile(file, 1048576)
            val gate = json.decodeFromString<ControlCaseGate>(Files.readString(gateFile))
            val closure = json.decodeFromString<ControlCaseFenced>(Files.readString(closureFile))
            require(gate.schemaVersion == 2 && gate.invocationId == prior.invocation.invocationId &&
                gate.mode == QualificationExecutionPolicy.mode(predecessor).name &&
                (gate.client == null) == (gate.mode == QualificationMode.HOST_NATIVE.name) &&
                (gate.mode != QualificationMode.QCLIENT_RUNNER.name || gate.ingress != null) &&
                gate.caseIntentSha256 == fileHash(intent) && gate.contextSha256 == fileHash(context) &&
                closure.invocationId == gate.invocationId &&
                (closure.clientFence != null) == (gate.client != null) &&
                (closure.bridgeRemoval != null) == (gate.ingress != null) &&
                (binding.phase == ExecutionPhase.RESTORE || gate.sourceStopped == null) &&
                (binding.phase != ExecutionPhase.RESTORE || gate.sourceStopped != null)) {
                "Predecessor post-start gate was not fenced"
            }
            gate.ingress?.let { ControlWire.gateProof(source, it, "ingress-intent") }
            gate.sourceStopped?.let { ControlWire.gateProof(source, it, "source-stopped") }
            gate.privateReadiness?.let { ControlWire.gateProof(source, it, "private-readiness") }
            closure.clientFence?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
            closure.bridgeRemoval?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
        }
        return source to (fileHash(oracle) to fileHash(observation))
    }

    private fun sameIntent(path: Path, expected: String): Boolean {
        privateFile(path, 1048576)
        return Files.readString(path) == expected
    }
    private data class PhaseAdmission(val invocation: PhaseInvocation, val parent: Path, val stem: String,
        val sourceArtifactRoot: Path?, val rssClaim: RssQualificationPhaseClaim?,
        val originalResults: List<QualifiedCaseResult>? = null)
    private fun admitRssPhase(inventoryPath: Path, manifestPath: Path, binding: ExecutionBinding,
        inputPath: Path?, invocation: PhaseInvocation, intentPath: Path, resultPath: Path,
        operation: RssQualificationCaseOperation?, ownerPreparesCredentials: Boolean = false): RssQualificationPhaseClaim? {
        val inventoryBytes = Files.readAllBytes(inventoryPath)
        val manifestBytes = Files.readAllBytes(manifestPath)
        val manifest = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        val inventory = json.decodeFromString<Inventory>(inventoryBytes.decodeToString(throwOnInvalidSequence = true))
        val suiteRoot = manifestPath.toAbsolutePath().normalize().parent.parent.toRealPath()
        require(manifest.schemaVersion == 2 && Coverage.gaps(inventory, manifest, suiteRoot).isEmpty()) {
            "Pure complete acceptance definition must precede RSS exclusion claim"
        }
        val rss = manifest.cases.filter { it.serviceId in rssExclusionProducts }
        if (rss.isEmpty()) return null // No managed RSS case in this definition.
        require(binding.portableSite == null) { "Portable RSS cannot be enrolled" }
        require(rss.map { it.serviceId }.toSet() == rssExclusionProducts && rss.size == rssExclusionProducts.size &&
            rss.all { it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE && it.adapter != null } &&
            operation != null && binding.candidate.acceptanceSha256 == definitionSha256(inventoryPath, manifestPath)) {
            "A qualified RSS phase needs all eleven native products and a real phase-exclusion controller"
        }
        val input = RunnerInputs.read(inputPath, manifest.cases.map { it.evidenceKey() }.toSet())
        requireQualifiedContexts(manifest.cases, input, ownerPreparesCredentials)
        val bundles = rss.map { case ->
            val element = input[case.evidenceKey()]?.get("bundleSha256")
            require(element is JsonPrimitive && element.isString && hashPattern.matches(element.content))
            element.content
        }.toSet()
        require(bundles.size == 1) { "RSS cases must bind one actual immutable generation bundle" }
        val bundleSha = bundles.single()
        val inventorySha = hash(inventoryBytes); val manifestSha = hash(manifestBytes)
        val intentSha = hash(json.encodeToString(invocation).toByteArray())
        val receipt = requireNotNull(operation).beginPhase(invocation, intentPath, resultPath, inventorySha,
            manifestSha, bundleSha, intentSha)
        require(receipt.trialId == binding.trialId && receipt.generationId == binding.generationId &&
            receipt.phase == binding.phase && receipt.stagedOnly == invocation.stagedOnly &&
            receipt.bundleSha256 == bundleSha && receipt.inventorySha256 == inventorySha &&
            receipt.manifestSha256 == manifestSha && receipt.intentSha256 == intentSha &&
            hashPattern.matches(receipt.phaseClaimSha256)) { "RSS phase claim does not bind canonical admission" }
        return receipt
    }

    /** Unit-only synthetic full-inventory runner exercises failure journaling; never
     * authorizes a production predecessor, native claim, candidate or phase result.
     * Real suites always run the fixed typed source ordering and mode policy. */
    private fun syntheticUnitRunner(inventory: Inventory, manifest: CoverageManifest): Boolean =
        inventory.status == "unit-fixtures-not-a-release" && manifest.schemaVersion == 2 &&
            manifest.cases.size == CompletionRequirements.current().journeys.size &&
            manifest.cases.all { it.action == "unit fixture" &&
                it.runner in setOf("cases/runner.py","scripts/qualified-runner.py") &&
                it.adapter in setOf(null,"cases/runner.py") }

    /** Unit-only fixture mode preserves declaration order except where a
     * synthetic qualified runner actually consumes a typed predecessor. It
     * never calls production mode(), which rejects synthetic runner paths. */
    private fun syntheticFixtureOrder(cases: List<FunctionalCase>): List<FunctionalCase> {
        val result = mutableListOf<FunctionalCase>()
        val visiting = mutableSetOf<FunctionalCase>()
        val done = mutableSetOf<FunctionalCase>()
        fun visit(case: FunctionalCase) {
            require(case !in visiting) { "Synthetic predecessor cycle" }
            if (case in done) return
            visiting += case
            if (case.runner == "scripts/qualified-runner.py" && case.adapter != null) {
                QualificationExecutionPolicy.predecessor(case)?.let { edge ->
                    val source = cases.single { it.serviceId == edge.service &&
                        it.surface == edge.surface && it.variant == edge.variant }
                    visit(source)
                }
                if (case.serviceId == "identity-onboarding" && case.surface == Surface.HEADLESS &&
                    case.variant == CaseVariant.NATIVE)
                    visit(cases.single { it.serviceId == "keycloak" && it.surface == Surface.HEADLESS &&
                        it.variant == CaseVariant.NATIVE })
            }
            visiting -= case
            done += case
            result += case
        }
        cases.forEach(::visit)
        return result
    }

    /** Single-use phase admission/outcome under SHORT journal locks. No file lock may be held over
     * effectful runners or the RSS global lock. A retained unresolved intent excludes every other
     * phase for the trial; interruption cannot authorize a replay. */
    /** Separate owner-bound engineering attempt. Its result cannot authorize trial completion. */
    internal fun executePortableCase(inventoryPath: Path, manifestPath: Path, artifactRoot: Path, binding: ExecutionBinding,
        journal: Path, expectedHead: String, inputPath: Path, owner: QualificationControlOperations): PhaseExecution {
        owner.requirePortableCaseInputs(binding, artifactRoot, inventoryPath, manifestPath, journal, expectedHead, inputPath)
        return executePending(inventoryPath, manifestPath, artifactRoot, binding, journal, expectedHead,
            inputPath = inputPath, stagedOnly = true, caseLifecycle = owner, portableCaseOnly = true)
    }

    internal fun executePending(inventoryPath: Path, manifestPath: Path, artifactRoot: Path, binding: ExecutionBinding,
                       journal: Path, expectedHead: String, timeoutSeconds: Long = 300,
                       ambientEnvironment: Map<String, String> = System.getenv(), inputPath: Path? = null,
                       stagedOnly: Boolean = false, rssOperation: RssQualificationCaseOperation? = null,
                       nativeOperation: NativeQualificationCaseOperation? = null,
                       caseLifecycle: QualificationCaseRuntime? = null, portableCaseOnly: Boolean = false): PhaseExecution {
        require(!portableCaseOnly || (stagedOnly && binding.portableSite != null && inputPath != null &&
            rssOperation == null && nativeOperation == null && caseLifecycle is QualificationControlOperations))
        val prefix = if (portableCaseOnly) "portable-case" else if (stagedOnly) "staged" else "phase"
        require(hashPattern.matches(expectedHead)) { "Pinned qualification head required" }
        binding.selectedSite()?.let { site ->
            require(caseLifecycle is QualificationControlOperations) { "Portable phase requires authenticated BEGIN and CASE" }
            caseLifecycle.requirePortablePhase(binding, artifactRoot, portableCaseOnly)
            site.requireArtifactRoot(artifactRoot)
            verifyInstalledSources(manifestPath.parent.parent, inventoryPath, manifestPath, binding.candidate.acceptanceSha256)
        }
        // Pure native admission precedes even the RSS phase claim. A missing callback or
        // future hash from caller input must never follow an earlier effectful case.
        require(Files.isRegularFile(manifestPath, NOFOLLOW_LINKS) && Files.size(manifestPath) in 1..4194304)
        val full = json.decodeFromString<CoverageManifest>(Files.readString(manifestPath))
        val declared = if (portableCaseOnly) full.copy(cases = listOf(Coverage.selectPortableCase(full.cases, binding.phase,
            engineering = true)))
            else full.also { if (binding.portableSite != null) Coverage.requirePortableExecution(it.cases, binding.phase) }
        QualificationExecutionPolicy.requireManagedRestoreAdmission(declared.cases, binding.phase)
        if (caseLifecycle != null) {
            val inventory = json.decodeFromString<Inventory>(Files.readString(inventoryPath))
            if (portableCaseOnly) require(Coverage.installedSourceGaps(inventory, full, manifestPath.parent.parent).isEmpty()) {
                "Engineering case requires full installed source coverage"
            }
            if (!syntheticUnitRunner(inventory,declared)) QualificationExecutionPolicy.order(declared.cases)
        }
        val fixedNative = declared.cases.filter { it.runner == "scripts/qualified-runner.py" &&
            it.adapter != null && it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE &&
            it.serviceId in nativeQualificationProducts }
        require(fixedNative.isEmpty() || nativeOperation != null) {
            "A protected fixed native controller is required before phase admission"
        }
        val declaredInputs = RunnerInputs.read(inputPath, declared.cases.map { it.evidenceKey() }.toSet())
        if (portableCaseOnly) requirePortableCaseContext(declaredInputs)
        require(declaredInputs.values.all { it.keys.intersect(generatedCrossCaseKeys).isEmpty() }) {
            "No caller may supply a future source oracle/observation digest"
        }
        // Read-only preflight uses and RELEASES its journal lock BEFORE acquiring the RSS controller
        // exclusion. Native child commands take short RSS locks under the durable phase claim.
        val preflight = QualificationJournal.read(journal, expectedHead).trials.last()
        val requestedGeneration = if (binding.phase == ExecutionPhase.INSTALL) preflight.installId else preflight.restoreId
        val admittedGeneration = if (stagedOnly && !portableCaseOnly && binding.phase == ExecutionPhase.RESTORE)
            slug.matches(binding.generationId) && binding.generationId !in setOf(preflight.installId, preflight.restoreId)
            else binding.generationId == requestedGeneration
        require(preflight.outcome == TrialOutcome.RUNNING && preflight.id == binding.trialId &&
            preflight.candidate == binding.candidate && admittedGeneration)
        val parent = journal.toAbsolutePath().parent
        for (otherPrefix in listOf("phase", "staged", "portable-case")) for (phase in ExecutionPhase.entries) {
            val other = "$otherPrefix-${binding.trialId}-${phase.name.lowercase()}"
            require(!Files.exists(parent.resolve("$other.intent.json"), NOFOLLOW_LINKS) ||
                Files.exists(parent.resolve("$other.result.json"), NOFOLLOW_LINKS)) {
                "Unresolved qualification phase excludes new RSS controller claims"
            }
        }
        if (binding.phase == ExecutionPhase.RESTORE) {
            val installedPath = parent.resolve("$prefix-${binding.trialId}-install.result.json")
            privateFile(installedPath, 1048576)
            val installed = json.decodeFromString<PhaseExecution>(Files.readString(installedPath))
            require(installed.invocation.stagedOnly == stagedOnly && installed.invocation.portableCaseOnly == portableCaseOnly &&
                installed.passed && installed.cases > 0 &&
                installed.resultsSha256?.matches(hashPattern) == true &&
                binding.matchesOriginalInstall(installed.invocation.binding, preflight.installId) &&
                installed.invocation.journalHead == expectedHead)
            verifyPhaseEvidence(installed, requireRssCompletion = true)
        }
        val stem = "$prefix-${binding.trialId}-${binding.phase.name.lowercase()}"
        if (caseLifecycle != null) require(!Files.exists(parent.resolve("$stem.definition-v2.json"), NOFOLLOW_LINKS)) {
            "Preexisting definition preimage blocks a new owner phase, including native admission"
        }
        require(!Files.exists(parent.resolve("$stem.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(parent.resolve("$stem.result.json"), NOFOLLOW_LINKS)) {
            "Qualification phase already attempted; reconcile, never reacquire an RSS claim"
        }
        val requested = PhaseInvocation(binding, artifactRoot.toAbsolutePath().normalize().toString(), expectedHead, stagedOnly, portableCaseOnly)
        val phaseClaim = if (portableCaseOnly) null else admitRssPhase(inventoryPath, manifestPath, binding, inputPath, requested,
            parent.resolve("$stem.intent.json"), parent.resolve("$stem.result.json"), rssOperation,
            ownerPreparesCredentials = caseLifecycle != null)
        val admitted = QualificationJournal.withLockedHistory(journal, expectedHead) { history ->
            val trial = history.trials.last()
            val expectedGeneration = if (binding.phase == ExecutionPhase.INSTALL) trial.installId else trial.restoreId
            val generationAdmitted = if (stagedOnly && !portableCaseOnly && binding.phase == ExecutionPhase.RESTORE)
                slug.matches(binding.generationId) && binding.generationId !in setOf(trial.installId, trial.restoreId)
                else binding.generationId == expectedGeneration
            require(trial.outcome == TrialOutcome.RUNNING && binding.trialId == trial.id && binding.candidate == trial.candidate &&
                generationAdmitted) {
                "Execution must bind the current pending trial and its generation"
            }
            val parent = journal.toAbsolutePath().parent
            val stem = "$prefix-${trial.id}-${binding.phase.name.lowercase()}"
            for (otherPrefix in listOf("phase", "staged", "portable-case")) for (phase in ExecutionPhase.entries) {
                val other = "$otherPrefix-${trial.id}-${phase.name.lowercase()}"
                require(!Files.exists(parent.resolve("$other.intent.json"), NOFOLLOW_LINKS) ||
                    Files.exists(parent.resolve("$other.result.json"), NOFOLLOW_LINKS)) {
                    "An unresolved qualification phase excludes other attempts; reconcile, never replay"
                }
            }
            var sourceArtifactRoot: Path? = null
            var originalResults: List<QualifiedCaseResult>? = null
            if (binding.phase == ExecutionPhase.RESTORE) {
                val installedPath = parent.resolve("$prefix-${trial.id}-install.result.json")
                privateFile(installedPath, 1048576)
                val installed = json.decodeFromString<PhaseExecution>(Files.readString(installedPath))
                require(installed.invocation.stagedOnly == stagedOnly && installed.invocation.portableCaseOnly == portableCaseOnly &&
                    installed.passed && installed.cases > 0 && installed.resultsSha256?.matches(hashPattern) == true &&
                    binding.matchesOriginalInstall(installed.invocation.binding, trial.installId) &&
                    installed.invocation.journalHead == expectedHead) { "Verified install phase required before restore execution" }
                originalResults = verifyPhaseEvidence(installed, requireRssCompletion = true)
                sourceArtifactRoot = Path.of(installed.invocation.artifactRoot)
            }
            val invocation = PhaseInvocation(binding, artifactRoot.toAbsolutePath().normalize().toString(), expectedHead, stagedOnly, portableCaseOnly)
            require(invocation == requested)
            save(parent.resolve("$stem.intent.json"), json.encodeToString(invocation))
            PhaseAdmission(invocation, parent, stem, sourceArtifactRoot, phaseClaim, originalResults)
        }
        var results: List<QualifiedCaseResult>? = null
        var failure: Throwable? = null
        try {
            results = execute(inventoryPath, manifestPath, artifactRoot, binding, timeoutSeconds, ambientEnvironment, inputPath,
                admitted.sourceArtifactRoot, rssOperation, admitted.rssClaim?.phaseClaimSha256, nativeOperation,
                caseLifecycle, if (caseLifecycle != null) admitted.parent.resolve("${admitted.stem}.definition-v2.json") else null,
                admitted.originalResults, portableCaseOnly)
        } catch (error: Throwable) { failure = error }
        // Clear interruption only while persisting the phase outcome; restore it before escape.
        var interrupted = Thread.interrupted() || failure is InterruptedException
        var result = PhaseExecution(admitted.invocation, failure == null && !results.isNullOrEmpty() && results.all { it.passed },
            results?.size ?: 0, results?.let { cases -> hash(json.encodeToString(cases.sortedWith(compareBy(
                { it.invocation.serviceId }, { it.invocation.surface.name }, { it.invocation.journey },
                { it.invocation.variant?.name }))).toByteArray()) }, failure?.javaClass?.name,
            admitted.rssClaim?.phaseClaimSha256, admitted.rssClaim?.let {
                admitted.parent.resolve("${admitted.stem}.rss-completion.json").toString()
            }, if (caseLifecycle != null) results?.takeIf { cases -> cases.all { case ->
                Files.isRegularFile(artifactRoot.resolve(case.invocation.evidenceKey())
                    .resolve("case-closure.json"), NOFOLLOW_LINKS)
            } }?.associate { case ->
                val key = case.invocation.evidenceKey()
                key to fileHash(artifactRoot.resolve(key).resolve("case-closure.json"))
            } ?: emptyMap() else null)
        if (result.passed) try { verifyPhaseEvidence(result, requireRssCompletion = false) } catch (error: Throwable) {
            failure = error
            result = result.copy(passed = false, failureType = error.javaClass.name)
        }
        interrupted = Thread.interrupted() || interrupted
        if (interrupted) {
            if (failure == null) failure = InterruptedException("Qualification interrupted")
            result = result.copy(passed = false, failureType = failure.javaClass.name)
        }
        try {
            QualificationJournal.withLockedHistory(journal, expectedHead) { history ->
                require(history.trials.last().id == binding.trialId && history.trials.last().outcome == TrialOutcome.RUNNING &&
                    sameIntent(admitted.parent.resolve("${admitted.stem}.intent.json"),
                        json.encodeToString(admitted.invocation)) &&
                    !Files.exists(admitted.parent.resolve("${admitted.stem}.result.json"), NOFOLLOW_LINKS)) {
                    "Qualification phase changed during unlocked native operation; retained unresolved intent"
                }
                save(admitted.parent.resolve("${admitted.stem}.result.json"), json.encodeToString(result))
            }
            if (result.passed && admitted.rssClaim != null) {
                val resultPath = admitted.parent.resolve("${admitted.stem}.result.json")
                val resultSha = fileHash(resultPath)
                val claimSha = admitted.rssClaim.phaseClaimSha256
                val receipt = requireNotNull(rssOperation).completePhase(admitted.invocation,
                    admitted.parent.resolve("${admitted.stem}.intent.json"), resultPath, claimSha, resultSha)
                require(receipt.trialId == binding.trialId && receipt.generationId == binding.generationId &&
                    receipt.phase == binding.phase && receipt.phaseClaimSha256 == claimSha && receipt.resultSha256 == resultSha) {
                    "RSS phase completion does not bind durable native result"
                }
                save(Path.of(requireNotNull(result.rssCompletionPath)), json.encodeToString(receipt))
                verifyPhase(result)
            }
        } finally { if (interrupted) Thread.currentThread().interrupt() }
        if (failure is InterruptedException) throw failure
        if (failure is Error) throw failure
        return result
    }

    internal fun execute(inventoryPath: Path, manifestPath: Path, artifactRoot: Path, binding: ExecutionBinding,
                timeoutSeconds: Long = 300, ambientEnvironment: Map<String, String> = System.getenv(),
                inputPath: Path? = null, sourceArtifactRoot: Path? = null,
                rssOperation: RssQualificationCaseOperation? = null,
                rssPhaseClaimSha256: String? = null,
                nativeOperation: NativeQualificationCaseOperation? = null,
                caseLifecycle: QualificationCaseRuntime? = null,
                definitionSidecar: Path? = null,
                originalResults: List<QualifiedCaseResult>? = null, portableCaseOnly: Boolean = false): List<QualifiedCaseResult> {
        require(timeoutSeconds in 1..1800 && binding.candidate.valid() && slug.matches(binding.trialId) &&
            slug.matches(binding.generationId)) { "Invalid bounded execution binding" }
        val portable = binding.selectedSite()
        require(!portableCaseOnly || (portable != null && caseLifecycle is QualificationControlOperations))
        if (portable != null) {
            require(caseLifecycle is QualificationControlOperations) { "Portable execution requires authenticated owner CASE_PREPARE" }
            caseLifecycle.requirePortablePhase(binding, artifactRoot, portableCaseOnly)
            portable.requireArtifactRoot(artifactRoot)
        }
        for (input in listOf(inventoryPath, manifestPath)) require(Files.isRegularFile(input, NOFOLLOW_LINKS) &&
            Files.size(input) in 1..4194304) { "Missing or oversized case declaration" }
        val inventoryBytes = Files.readAllBytes(inventoryPath)
        val manifestBytes = Files.readAllBytes(manifestPath)
        val inventory = json.decodeFromString<Inventory>(inventoryBytes.decodeToString(throwOnInvalidSequence = true))
        val full = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        val manifest = if (portableCaseOnly) full.copy(cases = listOf(Coverage.selectPortableCase(full.cases, binding.phase,
            engineering = true)))
            else full.also { if (portable != null) Coverage.requirePortableExecution(it.cases, binding.phase) }
        QualificationExecutionPolicy.requireManagedRestoreAdmission(manifest.cases, binding.phase)
        val suiteRoot = manifestPath.toAbsolutePath().normalize().parent.parent.toRealPath()
        require(manifest.schemaVersion == 2) { "Qualified execution requires v2 semantic journeys and client variants" }
        val gaps = if (portableCaseOnly) Coverage.installedSourceGaps(inventory, full, suiteRoot)
            else Coverage.gaps(inventory, full, suiteRoot)
        require(full.cases.size in 1..256 && gaps.isEmpty()) { "Incomplete executable coverage" }
        require(manifest.cases.all { it.assertions.isNotEmpty() && it.assertions.all(slug::matches) }) {
            "Native assertion declarations required for every case"
        }
        val inputs = RunnerInputs.read(inputPath, manifest.cases.map { it.evidenceKey() }.toSet())
        if (portableCaseOnly) requirePortableCaseContext(inputs)
        require(inputs.values.all { it.keys.intersect(generatedCrossCaseKeys).isEmpty() }) {
            "Future original native-case artifact SHA cannot be a caller-authored input"
        }
        requireQualifiedContexts(manifest.cases, inputs, ownerPreparesCredentials = caseLifecycle != null)
        val fixedNative = manifest.cases.filter { it.runner == "scripts/qualified-runner.py" &&
            it.adapter != null && it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE &&
            it.serviceId in nativeQualificationProducts }
        require(fixedNative.isEmpty() || nativeOperation != null) {
            "All fixed native local cases require an authoritative post-intent claim operation BEFORE any case effects"
        }
        if (caseLifecycle == null) require(fixedNative.all { case -> inputs[case.evidenceKey()]?.let { context ->
            "caseClaimSha256" !in context && "caseIntentSha256" !in context &&
                (if (case.serviceId == "onlyoffice") listOf("targetGeneration", "callbackDeploymentName",
                    "callbackRuntimeFingerprint", "backendImageId", "nativeTargets").all { it in context } &&
                    context["nativeTargets"] is JsonObject else context["nativeTargets"] is JsonObject)
        } == true }) { "Fixed native target context is incomplete before any runner starts" }
        val dependencies = full.cases.flatMap { it.executableFiles() }.toSet().associateWith { file ->
            val path = suiteRoot.resolve(file).toRealPath()
            require(path.startsWith(suiteRoot) && Files.isRegularFile(path) && Files.size(path) <= 16777216) { "Unsafe runner dependency" }
            fileHash(path)
        }
        fun unchangedDependencies() = dependencies.all { (file, digest) -> fileHash(suiteRoot.resolve(file)) == digest }
        val runners = manifest.cases.associateWith { case ->
            val path = suiteRoot.resolve(case.runner).toRealPath()
            require(path.startsWith(suiteRoot) && Files.isRegularFile(path) && Files.isExecutable(path) && Files.size(path) <= 16777216) { "Unsafe runner" }
            path to fileHash(path)
        }
        require(definitionHash(inventoryBytes, manifestBytes, dependencies, manifest.schemaVersion) ==
            binding.candidate.acceptanceSha256) { "Acceptance inventory, manifest or runner bytes changed" }
        require(definitionSidecar == null || caseLifecycle != null)
        if (definitionSidecar != null) saveDefinitionSidecar(definitionSidecar,
            definitionBytes(inventoryBytes, manifestBytes, dependencies, manifest.schemaVersion),
            binding.candidate.acceptanceSha256)
        val parent = artifactRoot.toAbsolutePath().normalize().parent
        require(parent.toRealPath() == parent && Files.getPosixFilePermissions(parent, NOFOLLOW_LINKS) == dirMode &&
            (Files.getAttribute(parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) {
            "Owned mode-0700 artifact parent required"
        }
        directory(artifactRoot) // Fresh only; neither completed nor uncertain attempts can be overwritten.
        val results = mutableListOf<QualifiedCaseResult>()
        val suiteDeadline = System.nanoTime() + TimeUnit.HOURS.toNanos(4)
        // The verified typed predecessor relation is invariant across production and
        // bounded synthetic executions. Bypassing it for a unit runner could execute
        // a native consumer before its browser-produced original oracle exists.
        val ordered = if (syntheticUnitRunner(inventory,manifest)) syntheticFixtureOrder(manifest.cases)
            else QualificationExecutionPolicy.order(manifest.cases)
        for (case in ordered) {
            check(System.nanoTime() < suiteDeadline) { "Suite deadline exceeded; no further cases authorized" }
            val (runner, runnerHash) = runners.getValue(case)
            val dir = artifactRoot.resolve(case.evidenceKey()).toAbsolutePath()
            directory(dir)
            val context = (inputs[case.evidenceKey()] ?: JsonObject(emptyMap())).toMutableMap()
            require("sourceInvocation" !in context && "sourceObservation" !in context &&
                context.keys.intersect(generatedCrossCaseKeys).isEmpty()) {
                "Source evidence is executor-selected after actual native completion, not caller-selected"
            }
            if (case.runner == "scripts/qualified-runner.py" && case.adapter != null) {
                fun predecessor(product: String, surface: Surface, variant: CaseVariant): Pair<Path, Pair<String, String>> {
                    // Never associateBy: duplicate journeys for the same declared selector are ambiguous.
                    val exact = manifest.cases.single { it.serviceId == product && it.surface == surface &&
                        it.variant == variant }
                    return completedSource(artifactRoot, results, binding, exact, requireClosure = caseLifecycle != null)
                }
                val dependency = QualificationExecutionPolicy.predecessor(case)
                if (dependency != null) {
                    // One verified edge supplies both ordering and raw byte projection.
                    val (current, digests) = predecessor(dependency.service, dependency.surface, dependency.variant)
                    fun project(fields: Set<String>, source: Path, raw: Pair<String,String>) {
                        val oracle = source.resolve("oracle.json")
                        val observation = source.resolve("native-result.json")
                        for (field in fields) context[field] = JsonPrimitive(when {
                            field.endsWith("ObservationFile") -> observation.toString()
                            field.endsWith("ObservationSha256") -> raw.second
                            field.endsWith("OracleSha256") -> raw.first
                            field.endsWith("OracleFile") -> oracle.toString()
                            else -> error("Unrecognized typed predecessor field: $field")
                        })
                    }
                    if (binding.phase == ExecutionPhase.INSTALL) {
                        project(dependency.installFields, current, digests)
                    } else if (dependency.restoreOriginalFields.isNotEmpty()) {
                        val originals = requireNotNull(originalResults) { "Verified original INSTALL phase required" }
                        val sourceRoot = requireNotNull(sourceArtifactRoot)
                        val initial = manifest.cases.single { it.serviceId == dependency.service &&
                            it.surface == dependency.surface && it.variant == dependency.variant }
                        val installed = originals.single { it.invocation.evidenceKey() == initial.evidenceKey() }
                        val (source, originalDigests) = completedSource(sourceRoot, originals,
                            installed.invocation.binding, initial, requireClosure = caseLifecycle != null)
                        require(installed.invocation.binding.phase == ExecutionPhase.INSTALL &&
                            installed.invocation.binding.trialId == binding.trialId &&
                            installed.invocation.binding.candidate == binding.candidate &&
                            installed.invocation.binding.generationId != binding.generationId)
                        project(dependency.restoreOriginalFields, source, originalDigests)
                    }
                }
            }
            if (case.adapter != null && binding.phase == ExecutionPhase.RESTORE) {
                val source = requireNotNull(sourceArtifactRoot) { "Verified install phase oracle required" }.resolve(case.evidenceKey())
                if (case.serviceId == "mastodon" && case.surface == Surface.HEADLESS &&
                    case.variant == CaseVariant.NATIVE) context["originalSocialOracleFile"] =
                    JsonPrimitive(source.resolve("oracle.json").toString())
                context["sourceInvocation"] = JsonPrimitive(source.resolve("intent.json").toString())
                context["sourceObservation"] = JsonPrimitive(source.resolve("native-result.json").toString())
            }
            if (case.serviceId == "mastodon" && case.surface == Surface.HEADLESS &&
                case.variant == CaseVariant.NATIVE && binding.phase == ExecutionPhase.INSTALL)
                context["originalSocialOracleFile"] =
                    JsonPrimitive(dir.resolve("owner-proofs/social-native-original.json").toString())
            val invocationId = "case-${UUID.randomUUID()}"
            val prepared = if (caseLifecycle != null) {
                val proposed = dir.resolve("context.proposed.json")
                save(proposed, json.encodeToString(JsonObject(context)))
                val receipt = caseLifecycle.prepare(dir, case, invocationId,
                    ControlPin(proposed.toString(), fileHash(proposed)))
                context.clear()
                context.putAll(receipt.context)
                require(context.keys.intersect(setOf("caseClaimSha256", "caseIntentSha256",
                    "controlSocket", "capabilityBase64", "qualificationMode", "invocation",
                    "artifactDirectory", "sourceOracle", "url", "portableSite")).isEmpty()) {
                    "Owner returned a protected or self-hashing context field"
                }
                val proposedContext = json.decodeFromString<JsonObject>(Files.readString(proposed))
                requirePreparedCaseContext(proposedContext, JsonObject(context), case, binding.phase, dir, binding.generationId)
                if (portable != null) require(listOf("recipe", "sourceInvocation", "sourceObservation").all {
                    context[it] == proposedContext[it]
                }) { "Portable owner altered the selected recipe or original INSTALL input" }
                if (QualificationExecutionPolicy.savedManagedRestore(case, binding.phase))
                    require(receipt.mode == QualificationMode.HOST_NATIVE.name) { "Saved RESTORE must be owner-held host native" }
                receipt
            } else null
            val projectedUrl = context[RunnerInputs.portableCaseUrl]?.let { value ->
                require(value is JsonPrimitive && value.isString) { "Malformed owner case URL" }
                value.content
            }
            if (portable == null) require(projectedUrl == null) { "Portable route in historical execution" }
            else Coverage.requirePortableCaseUrl(case, portable, projectedUrl)
            val contextText = json.encodeToString(JsonObject(context))
            val invocation = CaseInvocation(invocationId, binding, case.serviceId, case.surface,
                hash(inventoryBytes), hash(manifestBytes), runnerHash, case.requiredAssertions(binding.phase), case.journey, case.variant,
                hash(contextText.toByteArray()))
            save(dir.resolve("intent.json"), json.encodeToString(invocation))
            save(dir.resolve("context.json"), contextText)
            val rssCase = case.serviceId in rssExclusionProducts
            if (rssCase) require(case.surface == Surface.HEADLESS && case.variant == CaseVariant.NATIVE &&
                case.adapter != null && rssOperation != null && rssPhaseClaimSha256?.matches(hashPattern) == true) {
                "RSS native qualification requires a whole-phase claim and whole-case controller exclusion"
            }
            val log = dir.resolve("runner.log")
            if (prepared?.mode != QualificationMode.QCLIENT_RUNNER.name) save(log, "")
            val nativePath = dir.resolve("native-result.json")
            for (name in listOf("home", "tmp", "runtime")) directory(dir.resolve(name))
            var finished = false
            var exit: Int? = null
            var observationHash: String? = null
            var artifacts = emptyMap<String, String>()
            var failure: Throwable? = null
            var process: Process? = null
            var hostOutput: HostRunnerOutput? = null
            var rssClaim: RssQualificationClaim? = null
            var nativeClaim: NativeQualificationCaseClaim? = null
            var spool: CaseNativeSpool? = null
            try {
                require(unchangedDependencies() && fileHash(runner) == runnerHash && hash(Files.readAllBytes(manifestPath)) == invocation.manifestSha256 &&
                    hash(Files.readAllBytes(inventoryPath)) == invocation.inventorySha256) { "Inputs changed before execution" }
                val builder = ProcessBuilder(runner.toString()).directory(suiteRoot.toFile())
                    .redirectErrorStream(true)
                builder.environment().clear()
                builder.environment().putAll(ambientEnvironment.filterKeys { it in setOf("JAVA_HOME",
                    "PLAYWRIGHT_BROWSERS_PATH", "ANDROID_HOME", "ANDROID_AVD_HOME") })
                builder.environment().putAll(mapOf("PATH" to "/usr/bin:/bin", "HOME" to dir.resolve("home").toString(),
                    "TMPDIR" to dir.resolve("tmp").toString(), "XDG_RUNTIME_DIR" to dir.resolve("runtime").toString(),
                    "XDG_CONFIG_HOME" to dir.resolve("home/.config").toString(),
                    "XDG_CACHE_HOME" to dir.resolve("home/.cache").toString(), "XDG_DATA_HOME" to dir.resolve("home/.local/share").toString(),
                    "P0V3_CASE_ID" to case.serviceId, "P0V3_CASE_SURFACE" to case.surface.name,
                    "P0V3_CASE_KEY" to case.evidenceKey(), "P0V3_CASE_JOURNEY" to requireNotNull(case.journey),
                    "P0V3_CASE_VARIANT" to requireNotNull(case.variant).name,
                    "P0V3_CASE_INVOCATION_ID" to invocation.invocationId, "P0V3_CASE_GENERATION" to binding.generationId,
                    "P0V3_CASE_PHASE" to binding.phase.name, "P0V3_CASE_ARTIFACT_DIR" to dir.toString(),
                    "P0V3_CASE_NATIVE_RESULT" to nativePath.toString(),
                    "P0V3_CASE_CONTEXT" to dir.resolve("context.json").toString()))
                if (case.adapter != null) {
                    builder.environment()["P0V3_CASE_ADAPTER"] = suiteRoot.resolve(case.adapter).toString()
                    builder.environment()["P0V3_CASE_ADAPTER_SHA256"] = dependencies.getValue(case.adapter)
                }
                if (portable == null && case.url != null) builder.environment()["P0V3_CASE_URL"] = case.url
                if (caseLifecycle != null) builder.environment()["P0V3_CASE_GATE_REQUIRED"] = "1"
                if (rssCase) {
                    val bundle = requireNotNull(context["bundleSha256"]).let { element ->
                        require(element is JsonPrimitive && element.isString && hashPattern.matches(element.content))
                        element.content
                    }
                    val intentSha = fileHash(dir.resolve("intent.json"))
                    val contextSha = fileHash(dir.resolve("context.json"))
                    rssClaim = requireNotNull(rssOperation).begin(invocation, dir, intentSha, contextSha, bundle,
                        requireNotNull(rssPhaseClaimSha256)).also {
                        require(it.invocationId == invocation.invocationId && it.generationId == binding.generationId &&
                            it.serviceId == case.serviceId && it.bundleSha256 == bundle &&
                            it.intentSha256 == intentSha && it.contextSha256 == contextSha &&
                            it.phaseClaimSha256 == rssPhaseClaimSha256 && hashPattern.matches(it.claimSha256)) { "RSS controller claim does not bind this sealed case" }
                    }
                    builder.environment()["P0V3_RSS_QUALIFICATION_SHA256"] = requireNotNull(rssClaim).claimSha256
                    builder.environment()["P0V3_RSS_PHASE_CLAIM_SHA256"] = requireNotNull(rssPhaseClaimSha256)
                }
                if (case.runner == "scripts/qualified-runner.py" && case.adapter != null &&
                    case.surface == Surface.HEADLESS && case.variant == CaseVariant.NATIVE &&
                    case.serviceId in nativeQualificationProducts) {
                    require("caseClaimSha256" !in context && "caseIntentSha256" !in context) {
                        "Native claim must be minted after sealed context+intent, never in their own hash"
                    }
                    val (member, fp) = if (case.serviceId == "onlyoffice") {
                        fun field(name: String): String = requireNotNull(context[name] as? JsonPrimitive) {
                            "Office callback collector requires $name from the original sealed target"
                        }.content
                        val generation = field("targetGeneration")
                        val deployment = field("callbackDeploymentName")
                        val fingerprint = field("callbackRuntimeFingerprint")
                        val targets = requireNotNull(context["nativeTargets"] as? JsonObject)
                        val target = requireNotNull(targets["onlyoffice"] as? JsonObject)
                        require(targets.keys == setOf("onlyoffice") &&
                            target.keys == setOf("targetMemberName", "targetFingerprint", "processId") &&
                            target.getValue("targetMemberName").jsonPrimitive.content == deployment &&
                            target.getValue("targetFingerprint").jsonPrimitive.content == fingerprint &&
                            target.getValue("processId").jsonPrimitive.content == "seafile-backend" &&
                            generation == binding.generationId &&
                            deployment.startsWith("$generation-") && slug.matches(deployment) &&
                            hashPattern.matches(fingerprint) &&
                            hashPattern.matches(field("backendImageId"))) {
                            "Office collector only reads original Seafile backend callback ledger"
                        }
                        deployment to fingerprint
                    } else {
                        val targets = requireNotNull(context["nativeTargets"] as? JsonObject) {
                            "Controller-sealed native targets required for local qualification"
                        }
                        val target = targets[case.serviceId] as? JsonObject
                            ?: throw IllegalArgumentException("Fixed native target missing")
                        val deployment = requireNotNull(target["targetMemberName"] as? JsonPrimitive).content
                        val fingerprint = requireNotNull(target["targetFingerprint"] as? JsonPrimitive).content
                        val processId = requireNotNull(target["processId"] as? JsonPrimitive).content
                        require(deployment.startsWith("${binding.generationId}-") && slug.matches(deployment) &&
                            hashPattern.matches(fingerprint) &&
                            processId == when (case.serviceId) {
                                "node-exporter" -> "node"
                                "crowdsec" -> "guard"
                                else -> case.serviceId
                            } &&
                            target.keys == setOf("targetMemberName", "targetFingerprint", "processId")) {
                            "Only an exact fixed original native target may receive qualification authority"
                        }
                        deployment to fingerprint
                    }
                    require(member.matches(slug) && hashPattern.matches(fp)) {
                        "Only the original local provider or fixed Office read-only collector may claim native authority"
                    }
                    val intentSha = fileHash(dir.resolve("intent.json"))
                    val contextSha = fileHash(dir.resolve("context.json"))
                    nativeClaim = requireNotNull(nativeOperation) {
                        "Local provider qualification requires post-intent protected native claim callback"
                    }.beginNative(invocation, dir, intentSha, contextSha, member, fp).also {
                        require(it.invocationId == invocation.invocationId &&
                            it.generationId == binding.generationId && it.serviceId == case.serviceId &&
                            it.trialId == binding.trialId && it.candidate == binding.candidate &&
                            it.manifestSha256 == invocation.manifestSha256 &&
                            it.phase == binding.phase && it.targetMemberName == member &&
                            it.targetFingerprint == fp && it.caseIntentSha256 == intentSha &&
                            it.contextSha256 == contextSha && hashPattern.matches(it.claimSha256) &&
                            fileHash(dir.resolve("intent.json")) == intentSha &&
                            fileHash(dir.resolve("context.json")) == contextSha) {
                            "Native protected claim is not bound to the exact immutable case raw bytes"
                        }
                    }
                    builder.environment()["P0V3_NATIVE_CASE_CLAIM_SHA256"] = requireNotNull(nativeClaim).claimSha256
                }
                val deadline = minOf(suiteDeadline, System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds))
                if (caseLifecycle != null) {
                    spool = CaseNativeSpool(dir, invocation, caseLifecycle, deadline)
                    val started = caseLifecycle.start(invocation, dir)
                    if (prepared?.mode == QualificationMode.QCLIENT_RUNNER.name) {
                        // The real gated image entry is the ONLY qualified-runner launcher.
                        val awaited = caseLifecycle.await(invocation, dir)
                        awaited.nativeReceipt?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
                        finished = awaited.finished
                        exit = awaited.exitCode
                    } else {
                        check(started.mode in setOf(QualificationMode.HOST_NATIVE.name,
                            QualificationMode.HOST_NATIVE_WITH_DENIAL_PROBE.name))
                    }
                }
                if (prepared?.mode != QualificationMode.QCLIENT_RUNNER.name) {
                    process = builder.start()
                    // The private suite bootstrap was consumed by Main; no runner inherits its stdin.
                    val runningProcess = requireNotNull(process)
                    runningProcess.outputStream.close()
                    val output = HostRunnerOutput(runningProcess.inputStream, FileChannel.open(log, WRITE), deadline)
                    hostOutput = output
                    while (true) {
                        output.pump()
                        if (runningProcess.isAlive)
                            spool?.serviceOne({ runningProcess.isAlive }, { output.pump() })
                        finished = runningProcess.waitFor(100, TimeUnit.MILLISECONDS)
                        if (finished || System.nanoTime() >= deadline) break
                    }
                    check(finished) { "Runner timed out; effects may be uncertain" }
                    // Do NOT forward another request after observed exit, even if a request
                    // appeared while waiting. Drain and census only; pending is uncertainty.
                    output.seal()
                    spool?.requireDrained()
                    exit = runningProcess.exitValue()
                }
                check(System.nanoTime() < deadline && finished && exit == 0) { "Runner failed or effects uncertain" }
                privateFile(nativePath, 1048576)
                val nativeBytes = Files.readAllBytes(nativePath)
                observationHash = hash(nativeBytes)
                val observation = json.decodeFromString<NativeCaseObservation>(nativeBytes.decodeToString(throwOnInvalidSequence = true))
                require(observation.schemaVersion == 2 && observation.invocationId == invocation.invocationId &&
                    observation.serviceId == case.serviceId && observation.surface == case.surface &&
                    observation.journey == case.journey && observation.variant == case.variant &&
                    observation.generationId == binding.generationId && observation.phase == binding.phase &&
                    observation.assertions.keys == invocation.requiredAssertions && observation.assertions.values.all { it } &&
                    observation.artifacts.size in 1..64) { "Native observations do not satisfy this invocation" }
                var total = 0L
                for ((relative, expectedHash) in observation.artifacts) {
                    val relativePath = Path.of(relative)
                    val path = dir.resolve(relativePath).normalize()
                    require(relative.isNotBlank() && !relativePath.isAbsolute && path.startsWith(dir) && path != dir &&
                        relativePath.normalize() == relativePath && !reservedArtifact(relativePath) && hashPattern.matches(expectedHash)) {
                        "Invalid evidence reference"
                    }
                    privateFile(path, 64L * 1024 * 1024)
                    total += Files.size(path)
                    require(total <= 256L * 1024 * 1024 && fileHash(path) == expectedHash) { "Evidence digest or bound mismatch" }
                }
                artifacts = observation.artifacts
                privateFile(dir.resolve("context.json"), 4194304)
                require(fileHash(dir.resolve("context.json")) == invocation.contextSha256) { "Case context changed during execution" }
                require(unchangedDependencies() && fileHash(runner) == runnerHash && hash(Files.readAllBytes(manifestPath)) == invocation.manifestSha256 &&
                    hash(Files.readAllBytes(inventoryPath)) == invocation.inventorySha256) { "Inputs changed during execution" }
            } catch (error: Throwable) {
                failure = error // Persist even interruption/Error; never translate it into a green case.
            } finally {
                if (process?.isAlive == true) {
                    process.toHandle().descendants().use { descendants -> descendants.toList().asReversed().forEach { it.destroyForcibly() } }
                    process.destroyForcibly()
                    if (!process.waitFor(10, TimeUnit.SECONDS)) throw IllegalStateException("Owned runner cleanup incomplete")
                }
                hostOutput?.close() // Fsync prior output only; never dispatch or drain while cleaning up.
            }
            // Persistence failures escape. No returned pass may conceal missing/corrupt outcome evidence.
            privateFile(log, 64L * 1024 * 1024)
            val result = QualifiedCaseResult(invocation, failure == null, finished, exit, fileHash(log),
                observationHash, artifacts, failure?.javaClass?.name)
            save(dir.resolve("result.json"), json.encodeToString(result))
            if (caseLifecycle != null) {
                // Even a failed case must be reconciled/fenced; failure cannot authorize a restart.
                val closure = caseLifecycle.fence(invocation, dir)
                closure.clientFence?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
                closure.bridgeRemoval?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
                save(dir.resolve("case-closure.json"), json.encodeToString(closure))
            }
            if (nativeClaim != null && result.passed) {
                val resultSha = fileHash(dir.resolve("result.json"))
                val claimSha = requireNotNull(nativeClaim).claimSha256
                val completion = requireNotNull(nativeOperation).complete(invocation, dir, claimSha, resultSha)
                require(completion.invocationId == invocation.invocationId &&
                    completion.claimSha256 == claimSha && completion.resultSha256 == resultSha &&
                    fileHash(dir.resolve("intent.json")) == nativeClaim.caseIntentSha256 &&
                    fileHash(dir.resolve("context.json")) == nativeClaim.contextSha256) {
                    "Native protected completion did not reopen the original sealed case evidence"
                }
            }
            if (rssCase && result.passed) {
                val resultSha = fileHash(dir.resolve("result.json"))
                val claimSha = requireNotNull(rssClaim).claimSha256
                val receipt = requireNotNull(rssOperation).complete(invocation, dir, claimSha,
                    requireNotNull(rssPhaseClaimSha256), resultSha)
                require(receipt.invocationId == invocation.invocationId && receipt.claimSha256 == claimSha &&
                    receipt.resultSha256 == resultSha) { "RSS controller completion does not bind durable case result" }
            }
            results += result
            if (failure is InterruptedException) throw failure // executePending persists the phase, then restores interruption.
            if (failure is Error) throw failure
            // Stop on first failure: later effectful cases must not assume failed prerequisites worked.
            if (!result.passed) break
        }
        return results
    }

    /** Rehash retained native evidence before consuming a phase result; a saved green boolean is insufficient. */
    fun verifyPhase(phase: PhaseExecution): List<QualifiedCaseResult> {
        require(!phase.invocation.portableCaseOnly) { "A scoped engineering case is not qualification evidence" }
        return verifyPhaseEvidence(phase, requireRssCompletion = true)
    }
    private fun verifyPhaseEvidence(phase: PhaseExecution, requireRssCompletion: Boolean): List<QualifiedCaseResult> {
        if (phase.invocation.portableCaseOnly) require(phase.invocation.stagedOnly &&
            phase.invocation.binding.portableSite != null && phase.cases == 1 && phase.rssPhaseClaimSha256 == null &&
            phase.caseClosureSha256?.keys == setOf("openbao--workflow--headless--native"))
        if (phase.rssPhaseClaimSha256 != null) {
            require(hashPattern.matches(phase.rssPhaseClaimSha256) && phase.rssCompletionPath != null)
            if (requireRssCompletion) {
                val receiptPath = Path.of(phase.rssCompletionPath)
                val stem = "${if (phase.invocation.stagedOnly) "staged" else "phase"}-${phase.invocation.binding.trialId}-" +
                    phase.invocation.binding.phase.name.lowercase()
                require(receiptPath.isAbsolute && receiptPath.fileName.toString() == "$stem.rss-completion.json")
                privateFile(receiptPath, 1048576)
                val receipt = json.decodeFromString<RssQualificationPhaseCompletion>(Files.readString(receiptPath))
                val savedResult = receiptPath.parent.resolve("$stem.result.json")
                privateFile(savedResult, 1048576)
                require(receipt.trialId == phase.invocation.binding.trialId &&
                    receipt.generationId == phase.invocation.binding.generationId && receipt.phase == phase.invocation.binding.phase &&
                    receipt.phaseClaimSha256 == phase.rssPhaseClaimSha256 && receipt.resultSha256 == fileHash(savedResult) &&
                    json.decodeFromString<PhaseExecution>(Files.readString(savedResult)) == phase) {
                    "RSS phase controller completion receipt is absent or not bound to retained native evidence"
                }
            }
        } else require(phase.rssCompletionPath == null)
        require(phase.passed && phase.cases in 1..256 && phase.resultsSha256?.matches(hashPattern) == true) { "Unqualified phase" }
        val root = Path.of(phase.invocation.artifactRoot)
        require(root.isAbsolute && root == root.toRealPath() && Files.getPosixFilePermissions(root) == dirMode &&
            (Files.getAttribute(root, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) { "Unsafe phase artifact root" }
        val directories = Files.list(root).use { it.limit(phase.cases.toLong() + 1).sorted().toList() }
        require(directories.size == phase.cases) { "Phase evidence set changed" }
        val results = directories.map { dir ->
            require(Files.isDirectory(dir, NOFOLLOW_LINKS) && dir == dir.toRealPath()) { "Unsafe case directory" }
            val path = dir.resolve("result.json")
            privateFile(path, 1048576)
            val result = json.decodeFromString<QualifiedCaseResult>(Files.readString(path))
            phase.caseClosureSha256?.let { closures ->
                require(closures.keys == directories.map { it.fileName.toString() }.toSet())
                val closure = dir.resolve("case-closure.json")
                privateFile(closure, 1048576)
                val receipt = json.decodeFromString<ControlCaseFenced>(Files.readString(closure))
                require(receipt.invocationId == result.invocation.invocationId &&
                    closures[dir.fileName.toString()] == fileHash(closure)) { "Case fence closure changed" }
                receipt.clientFence?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
                receipt.bridgeRemoval?.let { require(ControlWire.pin(Path.of(it.path)) == it) }
            }
            val invocation = result.invocation
            require(result.passed && result.finished && result.exitCode == 0 && result.failureType == null &&
                ((invocation.journey == null) == (invocation.variant == null)) &&
                invocation.binding == phase.invocation.binding && invocation.requiredAssertions.isNotEmpty() &&
                dir.fileName.toString() == invocation.evidenceKey()) { "Foreign or failed case result" }
            if (invocation.contextSha256 != null) {
                val context = dir.resolve("context.json")
                privateFile(context, 4194304)
                require(hashPattern.matches(invocation.contextSha256) && fileHash(context) == invocation.contextSha256) { "Case context changed" }
                if (invocation.binding.phase == ExecutionPhase.RESTORE && invocation.serviceId in setOf("worklane", "tuios") &&
                    invocation.surface == Surface.HEADLESS && invocation.variant == CaseVariant.NATIVE && invocation.journey == "workflow") {
                    val prepared = json.parseToJsonElement(Files.readString(context)).jsonObject
                    if (prepared.keys.any { it in savedProofFiles }) {
                        require(phase.caseClosureSha256 != null && prepared.keys.intersect(managedSourceProofKeys).isEmpty())
                        requireSavedManagedProofs(prepared, dir, invocation.binding.generationId)
                    }
                }
            }
            val intent = dir.resolve("intent.json")
            privateFile(intent, 1048576)
            require(json.decodeFromString<CaseInvocation>(Files.readString(intent)) == invocation) { "Case intent changed" }
            val log = dir.resolve("runner.log")
            privateFile(log, 64L * 1024 * 1024)
            require(fileHash(log) == result.logSha256) { "Case log changed" }
            val native = dir.resolve("native-result.json")
            privateFile(native, 1048576)
            val nativeBytes = Files.readAllBytes(native)
            require(hash(nativeBytes) == result.observationSha256) { "Native observation changed" }
            val observation = json.decodeFromString<NativeCaseObservation>(nativeBytes.decodeToString(throwOnInvalidSequence = true))
            require(observation.schemaVersion == (if (invocation.variant == null) 1 else 2) && observation.invocationId == invocation.invocationId &&
                observation.journey == invocation.journey && observation.variant == invocation.variant &&
                observation.serviceId == invocation.serviceId && observation.surface == invocation.surface &&
                observation.phase == invocation.binding.phase && observation.generationId == invocation.binding.generationId &&
                observation.assertions.keys == invocation.requiredAssertions && observation.assertions.values.all { it } &&
                observation.artifacts == result.artifactHashes && observation.artifacts.size in 1..64) { "Native observations mismatch" }
            var total = 0L
            for ((relative, expectedHash) in observation.artifacts) {
                val relativePath = Path.of(relative)
                val artifact = dir.resolve(relativePath).normalize()
                require(relative.isNotBlank() && !relativePath.isAbsolute && relativePath.normalize() == relativePath &&
                    artifact.startsWith(dir) && artifact != dir && !reservedArtifact(relativePath) && hashPattern.matches(expectedHash)) { "Unsafe artifact reference" }
                privateFile(artifact, 64L * 1024 * 1024)
                total += Files.size(artifact)
                require(total <= 256L * 1024 * 1024 && fileHash(artifact) == expectedHash) { "Native artifact changed" }
            }
            result
        }.sortedWith(compareBy({ it.invocation.serviceId }, { it.invocation.surface.name }, { it.invocation.journey }, { it.invocation.variant?.name }))
        require(hash(json.encodeToString(results).toByteArray()) == phase.resultsSha256) { "Phase results changed" }
        return results
    }

    fun binding(path: Path): ExecutionBinding {
        privateFile(path, 1048576)
        return json.decodeFromString(Files.readString(path))
    }
}
