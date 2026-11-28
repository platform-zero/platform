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
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.SiteInitializer
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceImage
import net.datamancy.appliance.contracts.SliceSignature
import net.datamancy.appliance.contracts.copyBounded
import net.datamancy.appliance.contracts.readBounded
import net.datamancy.appliance.contracts.sha256

private val digest = Regex("[0-9a-f]{64}")

private fun regular(path: Path): Path = path.also {
    require(Files.isRegularFile(it, NOFOLLOW_LINKS)) { "not a regular file: $it" }
}

private class SignedBundle(val directory: Path) {
    init { require(Files.isDirectory(directory, NOFOLLOW_LINKS)) { "not a bundle directory: $directory" } }

    private val manifest = regular(directory.resolve(SliceBundle.MANIFEST))
    private val bytes = Files.newInputStream(manifest, NOFOLLOW_LINKS).use { it.readAllBytes() }
    private val signature = directory.resolve(SliceBundle.SIGNATURE)
    val bundle: SliceBundle
    val id = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

    init {
        bundle = SliceBundle.decode(bytes)
        require(Files.list(directory).use { stream ->
            stream.map { it.fileName.toString() }.limit(bundle.members.size.toLong() + 1).toList().toSet() == bundle.members
        }) { "unexpected bundle members" }
    }

    fun verifySignature(key: Path) = SliceSignature.verify(bytes, readBounded(regular(signature), 64), key)

    fun archive(service: String): Path = regular(directory.resolve("$service.oci")).also {
        bundle.images.getValue(service).checkArchiveSize(Files.size(it))
    }

    private fun archiveSizes(): Map<String, Long> = bundle.order.associateWith { Files.size(archive(it)) }

    fun verifyArchives() = apply {
        val sizes = archiveSizes()
        bundle.images.forEach { (service, image) ->
            require(sha256(archive(service), sizes.getValue(service)) == image.archiveSha256) { "$service: OCI archive checksum mismatch" }
        }
    }

    fun copyTo(dest: Path) {
        val sizes = archiveSizes()
        Files.write(dest.resolve(SliceBundle.MANIFEST), bytes)
        Files.copy(regular(signature), dest.resolve(SliceBundle.SIGNATURE), NOFOLLOW_LINKS)
        for (service in bundle.order) {
            val src = archive(service)
            val size = sizes.getValue(service)
            require(copyBounded(src, dest.resolve(src.fileName), size) == size) { "archive changed during staging: $service" }
        }
    }
}

internal fun verifySlice(path: Path, key: Path) {
    val admitted = SignedBundle(path).also { it.verifySignature(key) }.verifyArchives()
    println("${admitted.bundle.profile} sequence=${admitted.bundle.sequence} manifest=${admitted.id}")
}

internal fun stageSeed(source: Path, output: Path) {
    require(!Files.exists(output, NOFOLLOW_LINKS)) { "seed output already exists" }
    val accepted = SignedBundle(source)
    val temp = Files.createTempDirectory(output.toAbsolutePath().parent, ".p0-seed-")
    try {
        accepted.copyTo(temp)
        val staged = SignedBundle(temp).verifyArchives()
        check(staged.id == accepted.id)
        Files.move(temp, output, ATOMIC_MOVE)
        println("${staged.bundle.profile} sequence=${staged.bundle.sequence} manifest=${staged.id} runtimeAbi=${staged.bundle.runtimeAbi}")
    } finally {
        temp.toFile().deleteRecursively()
    }
}

/** Fixed production guest paths; no controller configuration, discovery, or remote execution. */
internal val sliceRuntime = SliceRuntime(
    Path.of("/var/lib/p0"), Path.of("/usr/share/p0/seed"),
    Path.of("/run/p0-slice"), Path.of("/run/containers/systemd/p0-slice"), GuestHost,
)

internal interface SliceHost {
    fun checkSite(site: Path)
    fun ownState(state: Path)
    fun prepareInitialized(kind: SiteInitializer, state: Path) { error("guest initializer unavailable: $kind") }
    fun beforeStartInitialized(kind: SiteInitializer, state: Path) = Unit
    fun run(vararg args: String)
    fun query(vararg args: String): String?
}

internal class SliceRuntime(
    private val site: Path,
    private val seed: Path,
    private val config: Path,
    private val units: Path,
    private val host: SliceHost,
) {
    private val slots = site.resolve("bundles")
    private val pointer = site.resolve("active")

    fun boot() = locked {
        val active = active()
        if (active == null) activateNew(stage(SignedBundle(seed)), null)
        else {
            importImages(active)
            start(active, null)
            println("active sequence=${active.bundle.sequence} manifest=${active.id}")
        }
    }

    fun update(path: Path) = locked {
        val old = active()
        val candidate = SignedBundle(path)
        if (candidate.id == old?.id) {
            candidate.verifyArchives()
            println("bundle already active: ${candidate.id}")
            return@locked
        }
        activateNew(stage(candidate), old)
    }

    fun kopia(operation: String, objectId: String?) {
        KopiaSite.checkOperation(operation, objectId)
        locked {
            val release = checkNotNull(active()) { "no admitted release" }
            val task = release.bundle.descriptors["kopia"]
            require(task != null && ApplianceSelection.operatorTask(task)) { "Kopia is not in the active release" }
            val state = site.resolve("state/kopia")
            // Job stdout belongs to the caller. A missing cache is repaired by boot, not by an operator data command.
            check(matchesImage(release.bundle.images.getValue("kopia"))) { "admitted Kopia image missing; repair via appliance boot" }
            KopiaSite.execute(state, operation, objectId, System.`in`, System.out)
        }
    }

    private fun locked(action: () -> Unit) {
        host.checkSite(site)
        FileChannel.open(site.resolve(".lock"), CREATE, WRITE, NOFOLLOW_LINKS).use { channel ->
            channel.lock().use {
                directory(slots)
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

    private fun slot(id: String) = SignedBundle(slots.resolve(id)).verifyArchives().also {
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
            val staged = SignedBundle(temp).verifyArchives()
            check(staged.id == source.id)
            Files.move(temp, target, ATOMIC_MOVE)
            return SignedBundle(target)
        } finally {
            temp.toFile().deleteRecursively()
        }
    }

    private fun matchesImage(image: SliceImage): Boolean {
        val format = "{{.Digest}} {{.Id}} {{.Os}} {{.Architecture}}"
        val fields = host.query("/usr/bin/podman", "image", "inspect", "--format", format, image.id)
            ?.split(' ') ?: return false
        return fields.size == 4 && fields[0] == image.manifest &&
            fields[1].removePrefix("sha256:") == image.id && fields[2] == "linux" && fields[3] == "amd64"
    }

    private fun importImages(release: SignedBundle) {
        val pending = release.bundle.images.filterValues { !matchesImage(it) }
        for ((name, image) in pending) {
            host.run("/usr/bin/podman", "pull", "--quiet", "oci-archive:${release.archive(name)}")
            check(matchesImage(image)) { "$name: imported image does not match admitted manifest, image ID and platform" }
        }
    }

    private fun activateNew(candidate: SignedBundle, old: SignedBundle?) {
        importImages(candidate) // Never stop the running slice on failed payload admission.
        val next = Files.createTempFile(site, ".active-", ".tmp")
        try {
            Files.writeString(next, "${candidate.id}\n")
            host.run("/usr/bin/sync", "-f", site.toString())
            try {
                start(candidate, old)
                Files.move(next, pointer, ATOMIC_MOVE, REPLACE_EXISTING)
            } catch (failure: Exception) {
                try {
                    if (old != null) {
                        importImages(old)
                        start(old, candidate)
                    } else {
                        stop(daemons(candidate.bundle).asReversed())
                        clearGenerated()
                        host.run("/usr/bin/systemctl", "daemon-reload")
                    }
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

    private fun daemons(bundle: SliceBundle) = bundle.order.filterNot { ApplianceSelection.operatorTask(bundle.descriptors.getValue(it)) }

    private fun stop(ids: List<String>) {
        if (ids.isEmpty()) return
        val services = ids.distinct().map(ApplianceSelection::service)
        val listing = checkNotNull(host.query(
            "/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", "--no-pager", *services.toTypedArray(),
        )) { "cannot enumerate loaded slice units" }
        val loaded = listing.lineSequence().map { it.trimStart().substringBefore(' ') }.toSet()
        services.filter { it in loaded }.forEach { host.run("/usr/bin/systemctl", "stop", it) }
    }

    private fun directory(path: Path, parents: Boolean = false) {
        if (!Files.exists(path, NOFOLLOW_LINKS)) {
            if (parents) Files.createDirectories(path) else Files.createDirectory(path)
        }
        require(Files.isDirectory(path, NOFOLLOW_LINKS)) { "not a managed directory: $path" }
    }

    private fun clearGenerated() {
        for (dir in listOf(config, units)) {
            directory(dir, parents = true)
            Files.list(dir).use { entries -> entries.forEach { file -> Files.delete(regular(file)) } }
        }
    }

    private fun start(release: SignedBundle, previous: SignedBundle?) {
        val bundle = release.bundle
        val runnable = daemons(bundle)
        stop(previous?.bundle?.let(::daemons).orEmpty().asReversed() + runnable.asReversed())
        clearGenerated()
        for ((id, spec) in bundle.descriptors) {
            if (!ApplianceSelection.ownsState(id, spec)) continue
            val root = site.resolve("state").also { directory(it) }
            val state = root.resolve(id)
            val initializer = spec.process?.initializer
            if (initializer == null) {
                directory(state)
                host.ownState(state)
            } else host.prepareInitialized(initializer, state)
        }
        for ((name, text) in bundle.files) {
            val dir = if (name.endsWith(".container") || name.endsWith(".network")) units else config
            val file = Files.writeString(dir.resolve(name), text, java.nio.file.StandardOpenOption.CREATE_NEW, WRITE)
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"))
        }
        host.run("/usr/bin/systemctl", "daemon-reload")
        for (id in runnable) {
            val service = ApplianceSelection.service(id)
            bundle.descriptors.getValue(id).process?.initializer?.let { kind ->
                host.beforeStartInitialized(kind, site.resolve("state").resolve(id))
            }
            host.run("/usr/bin/systemctl", "start", service)
        }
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

    override fun prepareInitialized(kind: SiteInitializer, state: Path) = when (kind) {
        SiteInitializer.MARIADB_TLS_V1 -> MariaSite.prepare(state)
        SiteInitializer.DONETICK_LOCAL_V1 -> DonetickSite.prepare(state)
        SiteInitializer.SEARXNG_CORPUS_V1 -> SearchSite.prepare(state)
        SiteInitializer.HOMEASSISTANT_LOCAL_V1 -> HomeSite.prepare(state)
        SiteInitializer.OPENBAO_RAFT_V1 -> OpenBaoSite.prepare(state)
        SiteInitializer.KOPIA_REPOSITORY_V1 -> KopiaSite.prepare(state)
        SiteInitializer.QBITTORRENT_LOCAL_V1 -> QbittorrentSite.prepare(state)
        SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1 -> NotebookSite.prepare(state)
        SiteInitializer.VALKEY_CONSUMERS_V1 -> ValkeyConsumers.prepare(state)
        SiteInitializer.BOOKSTACK_LOCAL_V1 -> BookStackSite.prepare(state)
        SiteInitializer.CROWDSEC_LOCAL_V1 -> CrowdSecSite.prepare(state)
    }

    override fun beforeStartInitialized(kind: SiteInitializer, state: Path) {
        if (kind == SiteInitializer.BOOKSTACK_LOCAL_V1) BookStackSite.migrate(state)
    }

    override fun run(vararg args: String) {
        val pull = args.size >= 2 && args[0] == "/usr/bin/podman" && args[1] == "pull"
        val scratch = if (pull) Files.createTempDirectory(Path.of("/var/lib/p0"), ".oci-import-") else null
        try {
            val builder = ProcessBuilder(*args).inheritIO()
            if (scratch != null) builder.environment()["TMPDIR"] = scratch.toString()
            val status = builder.start().waitFor()
            check(status == 0) { "command failed ($status): ${args.joinToString(" ")}" }
        } finally {
            if (scratch != null) SiteCustody.deleteUnfollowed(scratch)
        }
    }

    override fun query(vararg args: String): String? {
        val process = ProcessBuilder(*args).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        val text = process.inputStream.bufferedReader().use { it.readText() }.trim()
        return text.takeIf { process.waitFor() == 0 }
    }
}
