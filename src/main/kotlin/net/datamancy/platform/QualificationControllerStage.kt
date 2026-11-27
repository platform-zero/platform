package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipFile
import kotlinx.serialization.Serializable

/** Detached, owner-only review workspace; never writes to the installer or registry. */
internal object QualificationControllerStage {
    const val PLATFORM = "p0-v3-platform"
    const val ACCEPTANCE = "p0-v3-acceptance"
    const val ENVELOPE = "lib/qualification-inputs-v2.json"
    private val maxFile = 268435456L
    private val reserved = listOf("runtime-supervision", "release-artifacts", "release-trust",
        "qualification-publication", "release-generations", "runtime-deployments")
        .map { Path.of("/mnt/media/p0-v3", it) }
    @Serializable data class Review(val application: String, val stage: String,
        val unsignedTreeSha256: String, val files: Map<String, PinnedBackupController.FilePin>,
        val scope: String = "OFFLINE_UNSIGNED_LAYOUT_ONLY", val installed: Boolean = false,
        val signatureVerified: Boolean = false, val qualificationEvidenceProduced: Boolean = false)

    fun runningJar(): Path = Path.of(PinnedBackupController::class.java.protectionDomain.codeSource.location.toURI())
    private fun canonicalOwnerDirectory(path: Path, uid: Long) {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isDirectory(path, NOFOLLOW_LINKS) &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == uid) {
            "Expected a canonical caller-owned distribution directory"
        }
    }
    private fun entries(root: Path, application: String, uid: Long): Set<String> {
        canonicalOwnerDirectory(root, uid)
        val files = linkedSetOf<String>()
        Files.newDirectoryStream(root).use { top ->
            require(top.map { it.fileName.toString() }.toSet() == setOf("bin", "lib")) { "Expected an unsealed bin/lib tree" }
        }
        for (part in listOf("bin", "lib")) {
            val dir = root.resolve(part)
            canonicalOwnerDirectory(dir, uid)
            Files.newDirectoryStream(dir).use { stream ->
                for (path in stream) {
                    require(files.size < 32 && path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
                        Files.size(path) in 1..maxFile &&
                        (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == uid &&
                        (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L) {
                        "Unsafe controller distribution file"
                    }
                    files += "$part/${path.fileName}"
                }
            }
        }
        PinnedBackupController.requireNames(files, application)
        require(ENVELOPE !in files && files.size <= if (application == PLATFORM) 31 else 32) {
            "Unsigned stage required with room for the original signed input"
        }
        return files
    }
    private fun pins(root: Path, names: Set<String>, application: String) = names.sorted().associateWith {
        PinnedBackupController.FilePin(PinnedBackupController.mode(it, application), RecoveryCapsule.fileHash(root.resolve(it)))
    }
    private fun javaEntrypoint(root: Path, application: String, expectedPlatformJar: Path) {
        val jar = root.resolve("lib/$application.jar")
        val module = if (application == PLATFORM) "platform" else "acceptance"
        ZipFile(jar.toFile()).use { zip ->
            require(zip.getEntry("net/datamancy/$module/MainKt.class")?.isDirectory == false) {
                "Distribution does not contain the selected controller entrypoint"
            }
        }
        if (application == PLATFORM) require(Files.isRegularFile(expectedPlatformJar, NOFOLLOW_LINKS) &&
            RecoveryCapsule.fileHash(expectedPlatformJar) == RecoveryCapsule.fileHash(jar)) {
            "Platform stage is not the same compatible controller as the running review code"
        }
    }
    private fun writableStage(root: Path) {
        require(reserved.none(root::startsWith)) { "Detached controller review must not touch managed custody" }
        ReleasePrivateFiles.directory(root.parent)
    }
    private fun mode(mode: Int) = PosixFilePermissions.fromString(if (mode == 493) "rwxr-xr-x" else "rw-r--r--")
    private fun createDirectory(path: Path) {
        val mode = mode(493)
        Files.createDirectory(path, PosixFilePermissions.asFileAttribute(mode))
        Files.setPosixFilePermissions(path, mode) // fresh detached inode only
        ReleasePrivateFiles.sync(path.parent)
    }
    private fun freshFile(path: Path, mode: Int, write: (FileChannel) -> Unit) {
        val perms = mode(mode)
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(perms)).use {
            write(it)
            Files.setPosixFilePermissions(path, perms) // fresh inode only, including with umask 077
            it.force(true)
        }
        ReleasePrivateFiles.sync(path.parent)
    }
    internal fun inspect(root: Path, application: String, expectedPlatformJar: Path = runningJar()): Review {
        writableStage(root)
        val uid = UnixSystem().uid
        val pins = pins(root, entries(root, application, uid), application)
        PinnedBackupController.verifyUnsealed(root, pins, application, uid)
        javaEntrypoint(root, application, expectedPlatformJar)
        return Review(application, root.toString(), ReleaseLocks.sha256(PinnedBackupController.descriptor(pins)), pins)
    }
    fun stage(source: Path, destination: Path, application: String, expectedPlatformJar: Path = runningJar()): Review {
        require(UnixSystem().uid != 0L) { "Offline stage is an unprivileged owner operation" }
        writableStage(destination)
        require(destination.isAbsolute && destination.normalize() == destination && !destination.startsWith(source) &&
            !source.startsWith(destination) && !Files.exists(destination, NOFOLLOW_LINKS)) { "Fresh detached controller stage required" }
        val uid = UnixSystem().uid
        val names = entries(source, application, uid)
        val original = pins(source, names, application)
        require(original.keys.sumOf { Files.size(source.resolve(it)) } <= 512L * 1024 * 1024)
        javaEntrypoint(source, application, expectedPlatformJar)
        createDirectory(destination)
        listOf("bin", "lib").forEach { createDirectory(destination.resolve(it)) }
        for ((name, pin) in original) {
            freshFile(destination.resolve(name), pin.mode) { out ->
                FileChannel.open(source.resolve(name), setOf(READ, NOFOLLOW_LINKS)).use { input ->
                    val size = input.size()
                    require(size in 1..maxFile)
                    var position = 0L
                    while (position < size) {
                        val n = input.transferTo(position, size - position, out)
                        require(n > 0)
                        position += n
                    }
                    require(input.size() == size)
                }
            }
        }
        val reviewed = inspect(destination, application, expectedPlatformJar)
        require(reviewed.files == original && entries(source, application, uid) == names &&
            pins(source, names, application) == original) { "Controller source changed during detached staging; retain partial evidence" }
        return reviewed
    }

    /** Called only by the original signature-verifying stage-inputs entrypoint. */
    fun stageVerifiedEnvelope(root: Path, before: Review, signedBytes: ByteArray): Path {
        require(before == inspect(root, PLATFORM) && signedBytes.size in 1..(4 * 1024 * 1024))
        val path = root.resolve(ENVELOPE)
        freshFile(path, 420) { channel ->
            val buffer = ByteBuffer.wrap(signedBytes)
            while (buffer.hasRemaining()) require(channel.write(buffer) > 0)
        }
        val signedPin = PinnedBackupController.FilePin(420, ReleaseLocks.sha256(signedBytes))
        PinnedBackupController.verifyUnsealed(root, before.files + (ENVELOPE to signedPin), PLATFORM, UnixSystem().uid)
        return path
    }
}
