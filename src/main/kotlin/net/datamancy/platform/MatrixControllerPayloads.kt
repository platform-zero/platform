package net.datamancy.platform

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonObject

/** Matrix ORIGINAL custody is an inert, exact capsule partition, not issuer authority.
 * Session heads are snapshots of fully acknowledged ledgers; an intent alone cannot be captured. */
internal object MatrixControllerPayloads {
    private const val prefix = "controller/matrix/"
    private const val maxBytes = 64L * 1024 * 1024
    private val hash = Regex("[a-f0-9]{64}")
    private val entry = Regex("([0-9]{6})\\.(intent\\.json|result\\.json|access\\.token|refresh\\.token)")
    private val fixed = setOf("descriptor.json",
        "original-client/media-key.intent.json", "original-client/media-key.hex",
        "original-client/media-key.result.json") +
        listOf("owner", "reader").flatMap { role ->
            listOf("intent.json", "receipt.json", "access.token", "refresh.token").map { "original-$role/$it" } +
                "sessions/$role/head.json"
        } + listOf("intent.json", "context.json", "result.json", "native-result.json",
            "oracle.json", "original-oracle.json", "observation.json").map { "original-case/$it" }

    internal fun allowed(name: String): Boolean {
        if (!name.startsWith(prefix)) return false
        val relative = name.removePrefix(prefix)
        if (relative in fixed) return true
        val parts = relative.split('/')
        return parts.size == 3 && parts[0] == "sessions" && parts[1] in setOf("owner", "reader") &&
            entry.matches(parts[2]) && parts[2].substring(0, 6).toInt() in 1..128
    }
    internal fun limit(name: String): Long = when {
        name == "${prefix}original-case/context.json" -> 4194304
        name == "${prefix}original-case/native-result.json" || name == "${prefix}original-case/observation.json" ||
            name == "${prefix}original-case/result.json" ||
            name == "${prefix}original-case/original-oracle.json" || name == "${prefix}original-case/oracle.json" -> 1048576
        name.endsWith(".token") || name.endsWith("media-key.hex") || name.contains("/sessions/") ||
            name.startsWith("${prefix}original-owner/") || name.startsWith("${prefix}original-reader/") ||
            name.startsWith("${prefix}original-client/") -> 8192
        else -> 65536
    }
    /** Pure exact-set check; no arbitrary directory or case paths become capsule members. */
    internal fun validateNames(names: Set<String>) {
        require(names.isEmpty() || fixed.map { prefix + it }.toSet().all { it in names }) {
            "Incomplete original Matrix capsule custody"
        }
        require(names.all(::allowed) && names.size <= fixed.size + 128 * 2 * 4)
        for (role in listOf("owner", "reader")) {
            val rows = names.filter { it.startsWith("${prefix}sessions/$role/") && it != "${prefix}sessions/$role/head.json" }
            val indices = rows.map { it.substringAfterLast('/').substring(0, 6).toInt() }.toSet()
            require(indices.size <= 128 && indices == (1..indices.size).toSet() && rows.size == indices.size * 4 &&
                indices.all { n -> listOf("intent.json", "result.json", "access.token", "refresh.token").all { suffix ->
                    "${prefix}sessions/$role/%06d.$suffix".format(n) in names
                } }) { "Matrix session journal is partial or noncontiguous" }
        }
    }
    fun validate(manifest: CapsuleManifest) {
        val selected = manifest.controllerFiles.filter { it.startsWith(prefix) }
        require(selected.size == selected.toSet().size &&
            selected.toSet() == manifest.files.filter { it.name.startsWith(prefix) }.map { it.name }.toSet())
        validateNames(selected.toSet())
        require(manifest.files.filter { it.name in selected }.sumOf { it.bytes } <= maxBytes &&
            manifest.files.filter { it.name in selected }.all { it.bytes in 1..limit(it.name) && hash.matches(it.sha256) }) {
            "Matrix recovery payload exceeds bounded private partition"
        }
    }
    /** Never overwrite a prior capture's immutable head, even if another capture follows. */
    internal fun snapshot(root: Path, name: String, bytes: ByteArray): Path {
        require(name.matches(Regex("[a-z-]{1,32}")) && bytes.size in 1..8192)
        val snapshots = root.resolve("head-snapshots")
        if (!Files.exists(snapshots, NOFOLLOW_LINKS)) {
            ReleasePrivateFiles.directory(root)
            Files.createDirectory(snapshots, PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rwx------")))
            FileChannel.open(root, READ).use { it.force(true) }
        }
        ReleasePrivateFiles.directory(snapshots)
        val path = snapshots.resolve("$name-${ReleaseLocks.sha256(bytes)}.json")
        if (Files.exists(path, NOFOLLOW_LINKS)) require(ReleasePrivateFiles.read(path, 8192).contentEquals(bytes)) {
            "Captured Matrix head changed; never overwrite"
        } else ReleasePrivateFiles.save(path, bytes)
        return path
    }
    /** Fixed source staging is authenticated by the factory; both entire ledgers are
     * verified under the held capture lease before constructing immutable head snapshots. */
    fun capture(generationRoot: Path, payloads: MutableMap<String, Path>): List<String> {
        val source = generationRoot.resolve("matrix")
        if (!Files.exists(source, NOFOLLOW_LINKS)) {
            val bundle = kotlinx.serialization.json.Json.decodeFromString<GenerationBundle>(
                ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"), 4194304)
                    .decodeToString(throwOnInvalidSequence = true))
            require(bundle.members.none { member -> member.spec.processes.any { it.id == "livekit" } }) {
                "Original Matrix graph cannot be captured without original session custody"
            }
            return emptyList()
        }
        val sourceBundle = ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"), 4194304)
        val sourceSha = ReleaseLocks.sha256(sourceBundle)
        GenerationRuntime.requireHeldMatrixCaptureLease(generationRoot.fileName.toString(), sourceSha)
        val sealed = Json.decodeFromString<GenerationBundle>(sourceBundle.decodeToString(throwOnInvalidSequence = true))
        ReleasePrivateFiles.directory(source)
        val intent = Json.parseToJsonElement(ReleasePrivateFiles.read(source.resolve("original-case/intent.json"), 65536)
            .decodeToString(throwOnInvalidSequence = true)).jsonObject
        val full9 = intent.getValue("binding").jsonObject.getValue("candidate").jsonObject
        val verified = QualificationMatrixOriginalCustody.readOriginalForCapture(
            generationRoot, sealed, sourceSha, full9)
        require(verified.owner.sourceElementInvocationId == verified.reader.sourceElementInvocationId &&
            verified.owner.sourceBundleSha256 == sourceSha && verified.reader.sourceBundleSha256 == sourceSha &&
            verified.owner.releaseCandidateSha256 == verified.reader.releaseCandidateSha256 &&
            verified.owner.roomId == verified.reader.roomId)
        val ownerHead = QualificationMatrixSessionRefresh.snapshot(verified.owner.head).toString().encodeToByteArray()
        val readerHead = QualificationMatrixSessionRefresh.snapshot(verified.reader.head).toString().encodeToByteArray()
        val heads = mapOf("owner" to snapshot(source, "owner-head", ownerHead),
            "reader" to snapshot(source, "reader-head", readerHead))
        val descriptor = buildJsonObject {
            put("schemaVersion", 1); put("sourceGenerationId", sealed.request.id)
            put("sourceBundleSha256", sourceSha)
            put("sourceElementInvocationId", verified.owner.sourceElementInvocationId)
            put("releaseCandidateSha256", verified.owner.releaseCandidateSha256)
            put("controllerDistributionSha256", verified.owner.controllerDistributionSha256)
            put("selectedManifestSha256", verified.owner.selectedManifestSha256)
            put("roomId", verified.owner.roomId)
            put("mediaKeySha256", verified.mediaKey.sha256)
            put("ownerHeadSha256", ReleaseLocks.sha256(ownerHead))
            put("readerHeadSha256", ReleaseLocks.sha256(readerHead))
            put("originalOracleSha256", RecoveryCapsule.fileHash(source.resolve("original-case/original-oracle.json")))
        }
        val descriptorPath = snapshot(source, "descriptor", descriptor.toString().encodeToByteArray())
        val names = linkedMapOf<String, Path>()
        fun add(name: String, path: Path) {
            require(allowed(name) && name !in names && name !in payloads)
            RecoveryCapsule.guard(path, limit(name))
            names[name] = path
        }
        for (relative in fixed.sorted()) {
            val path = when (relative) {
                "descriptor.json" -> descriptorPath
                "sessions/owner/head.json" -> heads.getValue("owner")
                "sessions/reader/head.json" -> heads.getValue("reader")
                else -> source.resolve(relative)
            }
            add(prefix + relative, path)
        }
        for (role in listOf("owner", "reader")) {
            val journal = source.resolve("sessions/$role")
            if (!Files.exists(journal, NOFOLLOW_LINKS)) continue
            ReleasePrivateFiles.directory(journal)
            val files = Files.list(journal).use { it.map { path -> path.fileName.toString() }.toList() }
            require(files.size <= 512 && files.all {
                entry.matches(it) && it.substring(0, 6).toInt() in 1..128
            }) { "Unknown or incomplete Matrix journal member" }
            for (file in files) add("${prefix}sessions/$role/$file", journal.resolve(file))
        }
        validateNames(names.keys)
        require(names.values.sumOf { Files.size(it) } <= maxBytes)
        payloads.putAll(names)
        return names.keys.sorted()
    }
    /** Preserve the already-authenticated source bundle and capsule manifest as inert
     * target-local bytes. C1 must ALSO verify the completed import's retained source/check
     * and stage receipts before admitting them; these are not self-authorizing metadata. */
    fun retainImportSource(recovered: RecoveredGeneration, targetRoot: Path) {
        val entries = recovered.manifest.controllerFiles.filter { it.startsWith(prefix) }
        if (entries.isEmpty()) return
        require(targetRoot.resolve("matrix").toRealPath() == targetRoot.resolve("matrix"))
        val originals = listOf("source/bundle.json" to "import-source-bundle.json",
            "manifest.json" to "import-manifest.json")
        for ((sourceName, targetName) in originals) {
            val source = recovered.root.resolve(sourceName)
            val bytes = ReleasePrivateFiles.read(source, if (sourceName == "manifest.json") 1048576 else 4194304)
            if (sourceName == "manifest.json") require(Json.decodeFromString<CapsuleManifest>(
                bytes.decodeToString(throwOnInvalidSequence = true)) == recovered.manifest)
            else require(Json.decodeFromString<GenerationBundle>(bytes.decodeToString(
                throwOnInvalidSequence = true)) == recovered.bundle &&
                ReleaseLocks.sha256(bytes) == recovered.check.bundleSha256)
            val dest = targetRoot.resolve("matrix/$targetName")
            FileChannel.open(dest, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
            FileChannel.open(dest.parent, READ).use { it.force(true) }
        }
    }
    /** Only verified extracted bytes enter the fresh target; never follow historical paths in receipts. */
    fun verifyRecovered(recovered: RecoveredGeneration) {
        validate(recovered.manifest)
        val selected = recovered.manifest.controllerFiles.filter { it.startsWith(prefix) }
        for (name in selected) {
            val file = recovered.manifest.files.single { it.name == name }
            val source = recovered.root.resolve(name)
            RecoveryCapsule.guard(source, limit(name))
            require(Files.size(source) == file.bytes && RecoveryCapsule.fileHash(source) == file.sha256)
        }
        if (selected.isNotEmpty()) require(recovered.manifest.bundleSha256 ==
            ReleaseLocks.sha256(ReleasePrivateFiles.read(recovered.root.resolve("source/bundle.json"), 4194304))) {
            "Original Matrix custody source bundle differs from authenticated capsule"
        }
    }
}
