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
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.ProbeKind
import net.datamancy.appliance.contracts.ServiceProbe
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

private class SignedBundle(val directory: Path, key: Path) {
    init { require(Files.isDirectory(directory, NOFOLLOW_LINKS)) { "not a bundle directory: $directory" } }

    private val manifest = regular(directory.resolve(SliceBundle.MANIFEST))
    private val bytes = readBounded(manifest, SliceBundle.MAX_MANIFEST)
    val signature = readBounded(regular(directory.resolve(SliceBundle.SIGNATURE)), 64)
    val bundle: SliceBundle
    val id = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

    init {
        SliceSignature.verify(bytes, signature, key)
        bundle = SliceBundle.decode(bytes)
        require(Files.list(directory).use { stream ->
            stream.map { it.fileName.toString() }.limit(bundle.members.size.toLong() + 1).toList().toSet() == bundle.members
        }) { "unexpected bundle members" }
    }

    fun archive(service: String): Path = regular(directory.resolve("$service.oci")).also {
        bundle.images.getValue(service).checkArchiveSize(Files.size(it))
    }

    fun archiveSizes(): Map<String, Long> = bundle.order.associateWith { Files.size(archive(it)) }.also {
        require(it.values.sum() <= SliceBundle.MAX_BUNDLE_ARCHIVES) { "aggregate OCI archive envelope exceeded" }
    }

    fun verifyArchives() = apply {
        val sizes = archiveSizes()
        bundle.images.forEach { (service, image) ->
            require(sha256(archive(service), sizes.getValue(service)) == image.archiveSha256) { "$service: OCI archive checksum mismatch" }
        }
    }

    fun copyTo(dest: Path) {
        val sizes = archiveSizes()
        require(Files.getFileStore(dest).usableSpace >= sizes.values.sum() + 16 * SliceBundle.MIB) {
            "insufficient disk for complete bundle admission"
        }
        Files.write(dest.resolve(SliceBundle.MANIFEST), bytes)
        Files.write(dest.resolve(SliceBundle.SIGNATURE), signature)
        for (service in bundle.order) {
            val src = archive(service)
            val size = sizes.getValue(service)
            require(copyBounded(src, dest.resolve(src.fileName), size) == size) { "archive changed during staging: $service" }
        }
    }
}

internal fun verifySlice(path: Path, key: Path) {
    val admitted = SignedBundle(path, key).verifyArchives()
    println("${admitted.bundle.profile} sequence=${admitted.bundle.sequence} manifest=${admitted.id}")
}

internal fun stageSeed(source: Path, key: Path, output: Path) {
    require(!Files.exists(output, NOFOLLOW_LINKS)) { "seed output already exists" }
    val accepted = SignedBundle(source, key)
    val temp = Files.createTempDirectory(output.toAbsolutePath().parent, ".p0-seed-")
    try {
        accepted.copyTo(temp)
        val staged = SignedBundle(temp, key).verifyArchives()
        check(staged.id == accepted.id)
        Files.move(temp, output, ATOMIC_MOVE)
        println("${staged.bundle.profile} sequence=${staged.bundle.sequence} manifest=${staged.id} runtimeAbi=${staged.bundle.runtimeAbi}")
    } finally {
        temp.toFile().deleteRecursively()
    }
}

/** Fixed production guest paths; no controller configuration, discovery, or remote execution. */
internal val sliceRuntime = SliceRuntime(
    Path.of("/var/lib/p0"), Path.of("/etc/p0/trust.der"), Path.of("/usr/share/p0/seed"),
    Path.of("/run/p0-slice"), Path.of("/run/containers/systemd/p0-slice"), GuestHost,
)

internal interface SliceHost {
    fun checkSite(site: Path)
    fun ownState(state: Path)
    fun prepareInitialized(kind: SiteInitializer, state: Path) { error("guest initializer unavailable: $kind") }
    fun beforeStartInitialized(kind: SiteInitializer, state: Path) = Unit
    fun readyInitialized(kind: SiteInitializer, state: Path) { error("guest custody probe unavailable: $kind") }
    fun run(vararg args: String)
    fun query(vararg args: String): String?
    fun ready(id: String, probe: ServiceProbe) {
        val deadline = System.nanoTime() + 30_000_000_000L
        do {
            val pid = query("/usr/bin/podman", "inspect", "--format", "{{.State.Pid}}", "p0-slice-$id")
            if (pid?.toIntOrNull()?.let { it > 1 } == true && query("/usr/bin/nsenter", "--net=/proc/$pid/ns/net", "--",
                "/opt/p0/bin/p0-runtime", "probe", probe.kind.name, probe.port.toString(), probe.path) == "ready") return
            Thread.sleep(350)
        } while (System.nanoTime() < deadline)
        error("$id: startup protocol check did not pass")
    }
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

    fun boot() = locked {
        val active = active()
        if (active == null) activateNew(stage(SignedBundle(seed, key)), null)
        else {
            importImages(active)
            start(active, null)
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
        val before = old.bundle
        val after = candidate.bundle
        require(after.runtimeAbi >= before.runtimeAbi) { "runtime ABI regression" }
        for ((id, spec) in before.descriptors) {
            val next = after.descriptors[id]
            require(next == null || ApplianceSelection.ownsState(id, spec) == ApplianceSelection.ownsState(id, next)) {
                "$id: state ownership cannot change in place"
            }
            if (!ApplianceSelection.ownsState(id, spec)) continue
            val image = before.images.getValue(id)
            val nextImage = after.images[id]
            require(next?.copy(revision = spec.revision) == spec && nextImage?.id == image.id && nextImage.manifest == image.manifest &&
                ApplianceSelection.files(id, spec).all { before.files[it] == after.files[it] }) {
                "$id: retained state owner, image, unit and settings require explicit migration"
            }
        }
        activateNew(stage(candidate), old)
    }

    fun kopia(operation: String, objectId: String?) {
        KopiaSite.checkOperation(operation, objectId)
        locked {
            val release = checkNotNull(active()) { "no admitted release" }
            val task = release.bundle.descriptors["kopia"]
            require(task != null && ApplianceSelection.operatorTask(task)) { "Kopia is not in the active signed release" }
            val state = site.resolve("state/kopia")
            bindStateOwner("kopia", release.bundle, state, allowCreate = false)
            // Job stdout belongs to the caller. A missing cache is repaired by boot, not by an operator data command.
            check(matchesImage(release.bundle.images.getValue("kopia"))) { "admitted Kopia image missing; repair via appliance boot" }
            KopiaSite.execute(state, operation, objectId, System.`in`, System.out)
        }
    }

    private fun locked(action: () -> Unit) {
        host.checkSite(site)
        val identity = readBounded(regular(site.resolve("site-id")), 64).decodeToString().trim()
        require(UUID.fromString(identity).toString() == identity) { "site-id must contain a canonical UUID" }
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

    private fun matchesImage(image: SliceImage): Boolean {
        val format = "{{.Digest}} {{.Id}} {{.Os}} {{.Architecture}}"
        val fields = host.query("/usr/bin/podman", "image", "inspect", "--format", format, image.id)
            ?.split(' ') ?: return false
        return fields.size == 4 && fields[0] == image.manifest &&
            fields[1].removePrefix("sha256:") == image.id && fields[2] == "linux" && fields[3] == "amd64"
    }

    private fun importImages(release: SignedBundle) {
        val sizes = release.archiveSizes()
        val pending = release.bundle.images.filterValues { !matchesImage(it) }
        if (pending.values.any { it.expandedBytes != null }) {
            val expanded = pending.entries.sumOf { (name, image) -> image.expandedBytes ?: 3 * sizes.getValue(name) }
            val scratch = pending.keys.maxOf { 2 * sizes.getValue(it) }
            require(Files.getFileStore(site).usableSpace >= expanded + scratch + 128 * SliceBundle.MIB) {
                "insufficient site disk for measured OCI import"
            }
        }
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

    private fun bindStateOwner(id: String, bundle: SliceBundle, state: Path, allowCreate: Boolean = true) {
        val image = bundle.images.getValue(id)
        val spec = bundle.descriptors.getValue(id)
        val contract = buildString {
            append(spec.graphId).append('\n').append(image.id).append('\n').append(image.manifest).append('\n')
            ApplianceSelection.files(id, spec).sorted().forEach { name ->
                val bytes = bundle.files.getValue(name).encodeToByteArray()
                append(name).append(':').append(bytes.size).append('\n').append(bundle.files.getValue(name)).append('\n')
            }
        }
        val expected = java.security.MessageDigest.getInstance("SHA-256").digest(contract.encodeToByteArray()).toHexString() + "\n"
        val owners = site.resolve("state-owners")
        if (allowCreate) directory(owners) else require(Files.isDirectory(owners, NOFOLLOW_LINKS)) { "missing state ownership registry" }
        val marker = owners.resolve(id)
        if (Files.exists(marker, NOFOLLOW_LINKS)) {
            require(readBounded(regular(marker), 65).decodeToString() == expected) { "$id: state contract differs from retained ownership" }
        } else {
            require(allowCreate && !Files.exists(state, NOFOLLOW_LINKS)) { "$id: unbound state directory" }
            val staged = Files.createTempFile(owners, ".owner-", ".tmp")
            try {
                Files.writeString(staged, expected)
                Files.move(staged, marker, ATOMIC_MOVE)
                host.run("/usr/bin/sync", "-f", site.toString())
            } finally {
                Files.deleteIfExists(staged)
            }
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
            if (spec.process != null) bindStateOwner(id, bundle, state)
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
            bundle.descriptors.getValue(id).process?.let { process ->
                val initializer = process.initializer
                if (initializer == null) host.ready(id, process.probe)
                else host.readyInitialized(initializer, site.resolve("state").resolve(id))
            }
            host.run("/usr/bin/systemctl", "is-active", "--quiet", service)
        }
        runnable.forEach { host.run("/usr/bin/systemctl", "is-active", "--quiet", ApplianceSelection.service(it)) }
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

    override fun readyInitialized(kind: SiteInitializer, state: Path) = when (kind) {
        SiteInitializer.MARIADB_TLS_V1 -> MariaSite.ready(state)
        SiteInitializer.DONETICK_LOCAL_V1 -> {
            ready("donetick", ServiceProbe(ProbeKind.HTTP_200, 2021))
            DonetickSite.admit(state)
        }
        SiteInitializer.SEARXNG_CORPUS_V1 -> ready("searxng", ServiceProbe(ProbeKind.HTTP_200, 8080, "/healthz"))
        SiteInitializer.HOMEASSISTANT_LOCAL_V1 -> ready("homeassistant", ServiceProbe(ProbeKind.HTTP_200, 8123, "/manifest.json"))
        SiteInitializer.OPENBAO_RAFT_V1 -> OpenBaoSite.ready(state)
        SiteInitializer.KOPIA_REPOSITORY_V1 -> error("operator task has no startup probe")
        SiteInitializer.QBITTORRENT_LOCAL_V1 -> ready("qbittorrent", ApplianceSelection.qbittorrentProbe)
        SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1 -> ready("jupyter-notebook", ApplianceSelection.notebookProbe)
        SiteInitializer.VALKEY_CONSUMERS_V1 -> ready("valkey-app", ServiceProbe(ProbeKind.VALKEY_ACL, 6379))
        SiteInitializer.BOOKSTACK_LOCAL_V1 -> ready("bookstack", ApplianceSelection.bookstackProbe)
        SiteInitializer.CROWDSEC_LOCAL_V1 -> CrowdSecSite.ready(state)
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
