package net.datamancy.appliance.runtime

import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceSignature
import net.datamancy.appliance.contracts.readBounded
import net.datamancy.appliance.contracts.sha256

private const val MAX_MANIFEST = 128 * 1024
private val digest = Regex("[0-9a-f]{64}")

private fun regular(path: Path): Path = path.also {
    require(Files.isRegularFile(it, NOFOLLOW_LINKS)) { "not a regular file: $it" }
}

private class SignedBundle(val directory: Path, key: Path) {
    init { require(Files.isDirectory(directory, NOFOLLOW_LINKS)) { "not a bundle directory: $directory" } }

    private val manifest = regular(directory.resolve(SliceBundle.MANIFEST))
    private val bytes = readBounded(manifest, MAX_MANIFEST)
    val signature = readBounded(regular(directory.resolve(SliceBundle.SIGNATURE)), 64)
    val bundle: SliceBundle
    val id = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

    init {
        require(Files.list(directory).use { stream ->
            stream.map { it.fileName.toString() }.toList().toSet() == SliceBundle.MEMBERS
        }) { "unexpected bundle members" }
        SliceSignature.verify(bytes, signature, key)
        bundle = SliceBundle.decode(bytes)
    }

    fun archive(service: String): Path = regular(directory.resolve("$service.oci")).also {
        require(Files.size(it) in 1..SliceBundle.MAX_OCI) { "invalid archive size: $it" }
    }

    fun verifyArchives() = apply {
        bundle.images.forEach { (service, image) ->
            require(sha256(archive(service)) == image.archiveSha256) { "$service: OCI archive checksum mismatch" }
        }
    }

    fun copyTo(dest: Path) {
        Files.write(dest.resolve(SliceBundle.MANIFEST), bytes)
        Files.write(dest.resolve(SliceBundle.SIGNATURE), signature)
        for (service in SliceBundle.SERVICES) {
            val src = archive(service)
            Files.newInputStream(src, NOFOLLOW_LINKS).use { input ->
                Files.newOutputStream(dest.resolve(src.fileName)).use { output ->
                    val buffer = ByteArray(256 * 1024)
                    var total = 0L
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        require(total <= SliceBundle.MAX_OCI) { "oversized archive: $src" }
                        output.write(buffer, 0, count)
                    }
                }
            }
        }
    }
}

internal fun verifySlice(path: Path, key: Path) {
    val admitted = SignedBundle(path, key).verifyArchives()
    println("${admitted.bundle.profile} sequence=${admitted.bundle.sequence} manifest=${admitted.id}")
}

/** Fixed production guest paths; no controller configuration, discovery, or remote execution. */
internal val sliceRuntime = SliceRuntime(
    Path.of("/var/lib/p0"), Path.of("/etc/p0/trust.der"), Path.of("/usr/share/p0/seed"),
    Path.of("/run/p0-slice"), Path.of("/run/containers/systemd/p0-slice"), GuestHost,
)

internal interface SliceHost {
    fun checkSite(site: Path)
    fun ownState(state: Path)
    fun run(vararg args: String)
    fun query(vararg args: String): String?
}

internal class SliceRuntime(
    private val site: Path,
    private val key: Path,
    private val seed: Path,
    private val config: Path,
    private val units: Path,
    private val host: SliceHost,
) {
    private val slots = site.resolve("bundles")
    private val pointer = site.resolve("active")
    private val services = listOf("p0-slice-valkey.service", "p0-slice-caddy.service")

    fun boot() = locked {
        val active = active()
        if (active == null) activateNew(stage(SignedBundle(seed, key)), null)
        else {
            importImages(active)
            start(active)
            println("active sequence=${active.bundle.sequence} manifest=${active.id}")
        }
    }

    fun update(path: Path) = locked {
        val old = checkNotNull(active()) { "boot the seed before applying an update" }
        val candidate = SignedBundle(path, key)
        if (candidate.id == old.id) {
            candidate.verifyArchives()
            println("bundle already active: ${old.id}")
            return@locked
        }
        require(candidate.bundle.sequence > old.bundle.sequence) { "update sequence must increase" }
        val valkey = old.bundle.images.getValue("valkey")
        val nextValkey = candidate.bundle.images.getValue("valkey")
        require(valkey.id == nextValkey.id && valkey.manifest == nextValkey.manifest &&
            old.bundle.files.getValue("valkey.conf") == candidate.bundle.files.getValue("valkey.conf") &&
            old.bundle.files.getValue("p0-slice-valkey.container") == candidate.bundle.files.getValue("p0-slice-valkey.container")) {
            "ABI 1 does not support changing the Valkey image, unit or data settings"
        }
        activateNew(stage(candidate), old)
    }

    private fun locked(action: () -> Unit) {
        host.checkSite(site)
        val identity = readBounded(regular(site.resolve("site-id")), 64).decodeToString().trim()
        require(UUID.fromString(identity).toString() == identity) { "site-id must contain a canonical UUID" }
        FileChannel.open(site.resolve(".lock"), CREATE, WRITE, NOFOLLOW_LINKS).use { channel ->
            channel.lock().use {
                val state = site.resolve("state/valkey")
                Files.createDirectories(state)
                host.ownState(state)
                Files.createDirectories(slots)
                action()
            }
        }
    }

    private fun active(): SignedBundle? {
        if (!Files.exists(pointer, NOFOLLOW_LINKS)) return null
        val id = readBounded(regular(pointer), 65).decodeToString().trim()
        require(digest.matches(id)) { "invalid active bundle pointer" }
        return slot(id)
    }

    private fun slot(id: String) = SignedBundle(slots.resolve(id), key).verifyArchives().also {
        check(it.id == id) { "bundle slot does not match its manifest digest" }
    }

    private fun stage(source: SignedBundle): SignedBundle {
        val target = slots.resolve(source.id)
        if (Files.exists(target, NOFOLLOW_LINKS)) {
            source.verifyArchives()
            return slot(source.id)
        }
        val temp = Files.createTempDirectory(slots, ".incoming-")
        try {
            source.copyTo(temp)
            val staged = SignedBundle(temp, key).verifyArchives()
            check(staged.id == source.id)
            Files.move(temp, target, ATOMIC_MOVE)
            return SignedBundle(target, key)
        } finally {
            temp.toFile().deleteRecursively()
        }
    }

    private fun importImages(release: SignedBundle) {
        for ((name, image) in release.bundle.images) {
            fun matches(): Boolean {
                val format = "{{.Digest}} {{.Id}} {{.Os}} {{.Architecture}}"
                val fields = host.query("/usr/bin/podman", "image", "inspect", "--format", format, image.id)
                    ?.split(' ') ?: return false
                return fields.size == 4 && fields[0] == image.manifest &&
                    fields[1].removePrefix("sha256:") == image.id && fields[2] == "linux" && fields[3] == "amd64"
            }
            if (!matches()) {
                host.run("/usr/bin/podman", "pull", "--quiet", "oci-archive:${release.archive(name)}")
                check(matches()) { "$name: imported image does not match admitted manifest, image ID and platform" }
            }
        }
    }

    private fun activateNew(candidate: SignedBundle, old: SignedBundle?) {
        importImages(candidate) // Never stop the running slice on failed payload admission.
        val next = Files.createTempFile(site, ".active-", ".tmp")
        try {
            Files.writeString(next, "${candidate.id}\n")
            host.run("/usr/bin/sync", "-f", site.toString())
            try {
                start(candidate)
                Files.move(next, pointer, ATOMIC_MOVE, REPLACE_EXISTING)
            } catch (failure: Exception) {
                try {
                    if (old != null) {
                        importImages(old)
                        start(old)
                    } else stop()
                } catch (rollback: Exception) {
                    failure.addSuppressed(rollback)
                    System.err.println("P0 activation rollback failed; inspect the journal and reconcile with p0-runtime boot")
                }
                throw failure
            }
            // The rename is the commit point. A sync failure is not a reason to run different units than the pointer.
            host.run("/usr/bin/sync", "-f", site.toString())
            println("active sequence=${candidate.bundle.sequence} manifest=${candidate.id}")
        } finally {
            Files.deleteIfExists(next)
        }
    }

    private fun stop() {
        val listing = checkNotNull(host.query(
            "/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", "--no-pager", *services.toTypedArray(),
        )) { "cannot enumerate loaded slice units" }
        val loaded = listing.lineSequence().map { it.trimStart().substringBefore(' ') }.toSet()
        val toStop = services.filter { it in loaded }
        if (toStop.isNotEmpty()) host.run("/usr/bin/systemctl", "stop", *toStop.toTypedArray())
    }

    private fun start(release: SignedBundle) {
        stop()
        Files.createDirectories(config)
        Files.createDirectories(units)
        for ((name, text) in release.bundle.files) {
            val file = Files.writeString((if (name.endsWith(".container")) units else config).resolve(name), text)
            // The services run as UID 10000 and need to read the mounted configs even after a root CLI update.
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"))
        }
        host.run("/usr/bin/systemctl", "daemon-reload")
        // One at a time: systemctl is-active with several arguments succeeds if *any* unit is active.
        services.forEach { host.run("/usr/bin/systemctl", "start", it) }
        services.forEach { host.run("/usr/bin/systemctl", "is-active", "--quiet", it) }
    }
}

private object GuestHost : SliceHost {
    private val privateDirectory = PosixFilePermissions.fromString("rwx------")

    override fun checkSite(site: Path) {
        run("/usr/bin/mountpoint", "-q", site.toString())
        require(Files.getAttribute(site, "unix:uid", NOFOLLOW_LINKS) == 0 &&
            Files.getPosixFilePermissions(site) == privateDirectory) { "the site filesystem root must be owned by root and mode 0700" }
    }

    override fun ownState(state: Path) {
        require(Files.isDirectory(state, NOFOLLOW_LINKS))
        Files.setAttribute(state, "unix:uid", 10000, NOFOLLOW_LINKS)
        Files.setAttribute(state, "unix:gid", 10000, NOFOLLOW_LINKS)
        Files.setPosixFilePermissions(state, privateDirectory)
    }

    override fun run(vararg args: String) {
        val status = ProcessBuilder(*args).inheritIO().start().waitFor()
        check(status == 0) { "command failed ($status): ${args.joinToString(" ")}" }
    }

    override fun query(vararg args: String): String? {
        val process = ProcessBuilder(*args).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        val text = process.inputStream.bufferedReader().use { it.readText() }.trim()
        return text.takeIf { process.waitFor() == 0 }
    }
}
