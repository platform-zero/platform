package net.datamancy.acceptance

import com.sun.security.auth.module.UnixSystem
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable data class EvidenceFile(val path: String, val sha256: String)

/** Private immutable evidence I/O. Does not execute runners, inspect services, or grant runtime authority. */
internal object QualificationEvidence {
    val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private val fileMode = PosixFilePermissions.fromString("rw-------")
    private val directoryMode = PosixFilePermissions.fromString("rwx------")
    fun hash(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    fun directory(path: Path) {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isDirectory(path, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(path) == directoryMode &&
            (Files.getAttribute(path, "unix:uid") as Number).toLong() == UnixSystem().uid) { "Owned private evidence directory required" }
    }
    fun bytes(path: Path, maximum: Long = 4 * 1024 * 1024): ByteArray {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(path) == fileMode &&
            (Files.getAttribute(path, "unix:uid") as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(path, "unix:nlink") as Number).toLong() == 1L && Files.size(path) in 1..maximum) {
            "Owned bounded single-link private evidence required"
        }
        directory(path.parent)
        require(maximum in 1..64L * 1024 * 1024)
        return Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(maximum.toInt() + 1) }
            .also { require(it.size.toLong() in 1..maximum) { "Evidence grew beyond its declared bound" } }
    }
    fun read(pin: EvidenceFile, maximum: Long = 4 * 1024 * 1024): ByteArray {
        require(pin.sha256.matches(Regex("[a-f0-9]{64}"))) { "Invalid evidence digest" }
        return bytes(Path.of(pin.path), maximum).also { require(hash(it) == pin.sha256) { "Pinned evidence changed" } }
    }
    fun save(path: Path, value: String) {
        directory(path.parent)
        val bytes = value.toByteArray()
        require(bytes.size in 1..4 * 1024 * 1024) { "Oversized evaluation record" }
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(fileMode)).use {
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) it.write(buffer)
            it.force(true)
        }
        FileChannel.open(path.parent, READ).use { it.force(true) }
    }
}
