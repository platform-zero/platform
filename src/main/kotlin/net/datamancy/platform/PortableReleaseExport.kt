package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable

@Serializable internal data class PortableReviewedTree(val root: String, val files: Map<String, String>)
@Serializable internal data class PortableReviewedArtifact(val source: String, val descriptor: PortableReleaseArtifact)
@Serializable internal data class PortableReleaseReview(val schemaVersion: Int, val platform: PortableReviewedTree,
    val acceptance: PortableReviewedTree, val suite: String, val suiteSha256: String,
    val graphResources: Map<String, String>, val artifacts: Map<String, PortableReviewedArtifact>,
    val ci: PortableReleaseCi, val git: PortablePathDigest)

@Serializable internal data class PortableReleaseExportResult(val root: String, val manifestSha256: String,
    val controllerSha256: String, val acceptanceSha256: String, val suiteSha256: String,
    val canonicalImageCount: Int, val scope: String = "unsigned-release-bytes-not-site-authority")

/** Explicit reviewed non-secret input -> one create-new portable shipment. A SHA in
 * the export result is not a signature or permission to install a site's bootstrap. */
internal object PortableReleaseExport {
    private val sha = PortableInstallContract.digest
    private val relative = Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
    private val elfRoles = setOf("ci-runner", "caddy-tool", "worklane")
    private val reserved = listOf("/etc", "/proc", "/sys", "/dev", "/run").map(Path::of)

    private fun selected(value: String) = Path.of(value).also { p ->
        require(p.isAbsolute && p.normalize() == p && p.toString() == value && reserved.none { p.startsWith(it) }) {
            "Unsafe release-author input/output path"
        }
    }
    private fun source(path: Path, maximum: Long): Long {
        require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
            (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt() and 0xE12 == 0) {
            "Unsafe, aliased or shared-writable release-author input: ${path.fileName}"
        }
        return Files.size(path).also { require(it in 1..maximum) { "Release-author input length refused: ${path.fileName}" } }
    }
    private fun dirs(root: Path, target: Path) {
        require(target.startsWith(root))
        var dir = root
        for (part in root.relativize(target)) {
            dir = dir.resolve(part)
            if (Files.notExists(dir, NOFOLLOW_LINKS)) newDir(dir)
            require(Files.isDirectory(dir, NOFOLLOW_LINKS) && dir.toRealPath() == dir)
        }
    }
    private fun newDir(path: Path) {
        val mode = PosixFilePermissions.fromString("rwxr-xr-x")
        Files.createDirectory(path, PosixFilePermissions.asFileAttribute(mode))
        Files.setPosixFilePermissions(path, mode) // only a fresh inode; caller's umask may strip bits
        ReleasePrivateFiles.sync(path.parent)
    }
    private fun relative(root: Path, name: String): Path {
        require(name.length in 1..512 && name.split('/').let { it.size <= 12 && it.all(relative::matches) })
        return root.resolve(name)
    }
    private fun fresh(target: Path, mode: String, block: (FileChannel) -> Unit) {
        val permissions = PosixFilePermissions.fromString(mode)
        FileChannel.open(target, setOf(WRITE, CREATE_NEW, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(permissions)).use {
            block(it)
            Files.setPosixFilePermissions(target, permissions)
            it.force(true)
        }
        ReleasePrivateFiles.sync(target.parent)
    }
    private fun write(target: Path, bytes: ByteArray, mode: String) = fresh(target, mode) { channel ->
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) channel.write(buffer)
    }
    private fun copy(from: Path, target: Path, sha256: String, size: Long, mode: String) {
        require(sha.matches(sha256) && from != target && source(from, size) == size)
        fresh(target, mode) { output ->
            val hash = MessageDigest.getInstance("SHA-256")
            FileChannel.open(from, setOf(READ, NOFOLLOW_LINKS)).use { input ->
                val data = ByteBuffer.allocate(131072)
                var total = 0L
                while (true) {
                    val count = input.read(data)
                    if (count < 0) break
                    total = Math.addExact(total, count.toLong())
                    require(total <= size) { "Reviewed input grew while copying" }
                    data.flip(); hash.update(data.asReadOnlyBuffer())
                    while (data.hasRemaining()) output.write(data)
                    data.clear()
                }
                require(total == size && HexFormat.of().formatHex(hash.digest()) == sha256) {
                    "Changed reviewed input: ${from.fileName}"
                }
            }
        }
    }
    private fun controller(review: PortableReviewedTree, output: Path, app: String, uid: Long): String {
        PinnedBackupController.requireNames(review.files.keys, app)
        require(review.files.size in 2..32 && review.files.values.all(sha::matches))
        val original = selected(review.root)
        require(!original.startsWith(output.parent) && !output.parent.startsWith(original) && original.toRealPath() == original)
        newDir(output)
        listOf("bin", "lib").forEach { newDir(output.resolve(it)) }
        val pins = review.files.toSortedMap().mapValues { (name, digest) ->
            val src = relative(original, name)
            val mode = PinnedBackupController.mode(name, app)
            copy(src, relative(output, name), digest, source(src, 268435456),
                if (mode == 493) "rwxr-xr-x" else "rw-r--r--")
            PinnedBackupController.FilePin(mode, digest)
        }
        val module = if (app == "p0-v3-platform") "platform" else "acceptance"
        java.util.zip.ZipFile(output.resolve("lib/$app.jar").toFile()).use {
            require(it.getEntry("net/datamancy/$module/MainKt.class")?.isDirectory == false) { "Missing reviewed $app entrypoint" }
        }
        val descriptor = PinnedBackupController.descriptor(pins)
        write(output.resolve("controller.json"), descriptor, "rw-r--r--")
        return ReleaseLocks.sha256(descriptor).also { PinnedBackupController.verifyDistribution(output, it, app, uid) }
    }
    private fun suite(review: PortableReleaseReview, output: Path, uid: Long) {
        val original = selected(review.suite)
        require(!original.startsWith(output.parent) && !output.parent.startsWith(original))
        val pin = PortableReleaseDistribution.readSuite(original, review.suiteSha256, uid)
        val files = pin.sources + mapOf("inventory.json" to pin.products.sha256,
            "cases/manifest.json" to pin.catalog.sha256, "preflight-definition-v2.json" to pin.definition.sha256)
        require(files.size in 4..2048)
        newDir(output)
        for ((name, digest) in files.toSortedMap()) {
            val target = relative(output, name)
            val src = relative(original, name)
            dirs(output, target.parent)
            copy(src, target, digest, source(src, 16777216), if (name in pin.executables) "r-xr-xr-x" else "r--r--r--")
        }
        PortableReleaseDistribution.readSuite(output, review.suiteSha256, uid)
    }
    private fun artifact(role: String, item: PortableReviewedArtifact, target: Path) {
        val src = selected(item.source)
        require(!src.startsWith(target.parent) && source(src, item.descriptor.bytes) == item.descriptor.bytes)
        if (role in elfRoles) {
            val header = Files.newInputStream(src, NOFOLLOW_LINKS).use { it.readNBytes(20) }
            require(header.size == 20 && header.take(6) == listOf<Byte>(127, 69, 76, 70, 2, 1) &&
                header[18] == 62.toByte() && header[19] == 0.toByte()) { "Expected reviewed linux/amd64 ELF: $role" }
        }
        copy(src, target, item.descriptor.sha256, item.descriptor.bytes, when (item.descriptor.mode) {
            "0400" -> "r--------"; "0444" -> "r--r--r--"; "0500" -> "r-x------"; "0555" -> "r-xr-xr-x"
            else -> error("Unsupported export artifact mode")
        })
    }

    fun build(reviewPath: Path, destination: Path): PortableReleaseExportResult {
        val uid = UnixSystem().uid
        require(uid != 0L) { "Run release export as the unprivileged release author" }
        val reviewFile = selected(reviewPath.toString())
        val dest = selected(destination.toString())
        ReleasePrivateFiles.directory(dest.parent)
        require(Files.notExists(dest, NOFOLLOW_LINKS)) { "Release export destination must be create-new" }
        source(reviewFile, 1048576)
        val raw = Files.newInputStream(reviewFile, NOFOLLOW_LINKS).use { it.readNBytes(1048577) }
        require(raw.size in 1..1048576)
        val review = PortableInstallContract.json.decodeFromString<PortableReleaseReview>(raw.decodeToString(throwOnInvalidSequence = true))
        require(review.schemaVersion == 1 && sha.matches(review.suiteSha256) && review.graphResources.size in 1..2048 &&
            review.artifacts.size in 65..96 && review.artifacts.keys.containsAll(PortableReleaseInputs.roles)) {
            "Expected approved distributions, suite, and complete canonical OCI shipment"
        }
        for ((role, item) in review.artifacts) {
            require((role in PortableReleaseInputs.roles || PortableReleaseInputs.isInstallRole(role) || PortableReleaseInputs.isOptionalRole(role)) &&
                item.descriptor.mode in setOf("0444", "0555") &&
                item.descriptor.path.startsWith("artifacts/$role/") && !selected(item.source).startsWith(dest)) { "Unexpected release artifact: $role" }
            PortableReleaseInputs.descriptor(role, item.descriptor)
        }
        require(review.artifacts.values.map { it.descriptor.path }.distinct().size == review.artifacts.size)
        newDir(dest)
        val platform = controller(review.platform, dest.resolve("controller"), "p0-v3-platform", uid)
        val acceptance = controller(review.acceptance, dest.resolve("acceptance"), "p0-v3-acceptance", uid)
        PortableReleaseDistribution.verifyGraph(dest.resolve("controller/lib/p0-v3-platform.jar"), review.graphResources)
        suite(review, dest.resolve("suite"), uid)
        for ((role, input) in review.artifacts.toSortedMap()) {
            val path = relative(dest, input.descriptor.path)
            dirs(dest, path.parent)
            artifact(role, input, path)
        }
        val manifest = PortableReleaseInputs.manifestBytes(PortableReleaseManifest(1, platform, acceptance,
            review.suiteSha256, review.graphResources, review.artifacts.mapValues { it.value.descriptor }, review.ci))
        val copied = PortableReleaseInputs.verifyBytes(dest, uid, manifest)
        val canonical = copied.installImageRoles()
        (canonical.values.toSet() + setOf("ci-job-image", "ci-runner-image", "ci-transport-image", "worklane-image")).forEach(copied::image)
        verifyBundle(review.git, copied, dest.parent)
        // A retained partial directory has no success marker/manifest. The manifest itself
        // is issued only after content verification, but is still unsigned/untrusted by any site.
        write(dest.resolve("portable-release.json"), manifest, "r--r--r--")
        return PortableReleaseExportResult(dest.toString(), ReleaseLocks.sha256(manifest), platform, acceptance,
            review.suiteSha256, canonical.size)
    }

    private fun verifyBundle(pin: PortablePathDigest, inputs: PortableReleaseInputs, scratch: Path) {
        val git = selected(pin.path)
        source(git, 268435456)
        require(Files.isExecutable(git) && sha.matches(pin.sha256) && RecoveryCapsule.fileHash(git) == pin.sha256) {
            "Reviewed offline Git executable required"
        }
        val archive = inputs.repository()
        val workflow = inputs.artifact("ci-workflow")
        val job = inputs.image("ci-job-image")
        val enrollment = TrustedForgejoWorkflowEnrollment(inputs.ci.repository, workflow.sha256, inputs.ci.trustedCommit,
            job.sourceImageReference, job.expectedImageId.removePrefix("sha256:"), 784, 2048, 8192)
        val exact = inputs.workflowBytes(workflow)
        ForgejoWorkflowSource.inspect(enrollment, inputs.ci.trustedCommit, exact)
        val work = Files.createTempDirectory(scratch, "portable-export-ci-review-")
        fun run(arguments: List<String>, bound: Int): ByteArray {
            val child = ProcessBuilder(listOf(git.toString(), "-c", "protocol.allow=never", "-c", "core.hooksPath=/dev/null") + arguments)
                .directory(work.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD).apply {
                    environment().clear()
                    environment().putAll(mapOf("HOME" to work.toString(), "LANG" to "C", "GIT_CONFIG_NOSYSTEM" to "1",
                        "GIT_CONFIG_GLOBAL" to "/dev/null", "GIT_TERMINAL_PROMPT" to "0"))
                }.start()
            val reader = java.util.concurrent.Executors.newSingleThreadExecutor { task -> Thread(task).apply { isDaemon = true } }
            try {
                child.outputStream.close()
                val output = reader.submit<ByteArray> { child.inputStream.use { it.readNBytes(bound + 1) } }
                val bytes = output.get(120L, TimeUnit.SECONDS)
                require(bytes.size <= bound && child.waitFor(5, TimeUnit.SECONDS) && child.exitValue() == 0) {
                    "Offline reviewed Git bundle validation refused"
                }
                return bytes
            } finally {
                if (child.isAlive) child.destroyForcibly()
                reader.shutdownNow()
            }
        }
        run(listOf("init", "--bare", "--template=", "--quiet"), 4096)
        run(listOf("bundle", "unbundle", archive.path), 4096)
        val commit = inputs.ci.trustedCommit
        require(run(listOf("cat-file", "-t", commit), 32).decodeToString() == "commit\n")
        val files = run(listOf("ls-tree", "-r", "--name-only", "-z", commit, ".forgejo/workflows/"), 4096)
            .decodeToString(throwOnInvalidSequence = true).removeSuffix("\u0000").split('\u0000')
        val path = files.singleOrNull()
        require(path != null && path.matches(Regex("\\.forgejo/workflows/[A-Za-z0-9_-]+\\.ya?ml"))) {
            "Expected one approved workflow path in the exact reviewed commit"
        }
        require(run(listOf("show", "$commit:$path"), 65536).contentEquals(exact)) {
            "Released workflow differs from the reviewed Git object"
        }
    }
}
