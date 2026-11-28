package net.datamancy.appliance.runtime

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import net.datamancy.appliance.contracts.readBounded

/** Operations for guest-owned state. Only fixed recipes can call this code, under the site lock. */
internal object SiteCustody {
    const val SERVICE_UID = 10000
    private val rng = SecureRandom()

    fun owner(path: Path, id: Int, mode: String) {
        Files.setAttribute(path, "unix:uid", id, NOFOLLOW_LINKS)
        Files.setAttribute(path, "unix:gid", id, NOFOLLOW_LINKS)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(mode))
    }

    fun secretFile(path: Path, text: String) {
        Files.newByteChannel(path, setOf(CREATE_NEW, WRITE), PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rw-------"))).use { channel ->
            val bytes = ByteBuffer.wrap(text.encodeToByteArray())
            while (bytes.hasRemaining()) channel.write(bytes)
        }
    }

    fun quietCommand(args: List<String>, seconds: Long, capture: Boolean = false, sealedStatus: Boolean = false,
                     input: String? = null): String? {
        val bytes = input?.encodeToByteArray()
        require(bytes == null || bytes.size <= 4096) { "guest command input exceeds pipe budget" }
        val builder = ProcessBuilder(args).redirectError(ProcessBuilder.Redirect.DISCARD)
        if (!capture) builder.redirectOutput(ProcessBuilder.Redirect.DISCARD)
        val process = builder.start()
        try {
            process.outputStream.use { if (bytes != null) it.write(bytes) }
            if (!process.waitFor(seconds, TimeUnit.SECONDS)) return null
            if (process.exitValue() != 0 && !(sealedStatus && process.exitValue() == 2)) return null
            return if (capture) process.inputStream.readNBytes(513).takeIf { it.size <= 512 }?.decodeToString() else ""
        } finally {
            if (process.isAlive) process.destroyForcibly().waitFor()
            process.inputStream.close()
        }
    }

    fun checkPath(path: Path, user: Int, mode: String, dir: Boolean = false) {
        require((if (dir) Files.isDirectory(path, NOFOLLOW_LINKS) else Files.isRegularFile(path, NOFOLLOW_LINKS)) &&
            Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) == user &&
            Files.getAttribute(path, "unix:gid", NOFOLLOW_LINKS) == user &&
            Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == PosixFilePermissions.fromString(mode) &&
            (dir || Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) == 1)) { "invalid guest custody layout" }
    }

    fun initialized(state: Path, marker: String) {
        checkPath(state, 0, "rwx------", true)
        val file = state.resolve("initialized")
        checkPath(file, 0, "rw-------")
        require(readBounded(file, 64).decodeToString() == marker) { "invalid guest initialization marker" }
    }

    fun prepare(state: Path, marker: String, validate: (Path) -> Unit, populate: (Path) -> Unit) {
        if (Files.exists(state, NOFOLLOW_LINKS)) {
            validate(state)
            return
        }
        val parent = state.parent
        val prefix = ".${state.fileName}-incomplete-"
        Files.newDirectoryStream(parent, "$prefix*").use {
            require(!it.iterator().hasNext()) { "unfinished initialization; inspect the cold site before retry" }
        }
        val work = Files.createTempDirectory(parent, prefix)
        try {
            populate(work)
            secretFile(work.resolve("initialized"), marker)
            validate(work)
            check(quietCommand(listOf("/usr/bin/sync", "-f", "$work"), 20) != null) { "custody sync failed" }
            Files.move(work, state, ATOMIC_MOVE)
            check(quietCommand(listOf("/usr/bin/sync", "-f", "$parent"), 20) != null) { "custody publication sync failed" }
        } finally {
            deleteUnfollowed(work)
        }
    }

    fun deleteUnfollowed(root: Path) {
        if (!Files.exists(root, NOFOLLOW_LINKS)) return
        Files.walkFileTree(root, object : SimpleFileVisitor<Path>() {
            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                Files.delete(file)
                return FileVisitResult.CONTINUE
            }
            override fun postVisitDirectory(dir: Path, exc: IOException?): FileVisitResult {
                if (exc != null) throw exc
                Files.delete(dir)
                return FileVisitResult.CONTINUE
            }
        })
    }

    fun randomHex(size: Int) = ByteArray(size).also(rng::nextBytes).toHexString()
}
