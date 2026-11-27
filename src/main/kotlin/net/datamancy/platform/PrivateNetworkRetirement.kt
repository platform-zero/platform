package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Durable maintenance journal. Retiring an installation and stopping it are different operations. */
internal object PrivateNetworkRetirement {
    const val TOMBSTONE = "quadlet-installation-networks-retired-v1.json"
    private val json = Json { encodeDefaults = true }
    private val sha256 = Regex("[a-f0-9]{64}")
    private val role = Regex("[a-z][a-z0-9-]{0,90}")
    private val privateDir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

    private fun exists(path: Path): Boolean = try {
        Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        true
    } catch (_: NoSuchFileException) { false }

    /** Called before create/reuse or launch while holding the existing owner locks. Even a torn,
     * symlinked, or corrupt tombstone denies activation; only true absence permits it. */
    fun requireActivationAllowed(generationRoot: Path) {
        ReleasePrivateFiles.directory(generationRoot)
        require(!exists(generationRoot.resolve(TOMBSTONE))) { "Installation permanently retired or retirement record uncertain" }
    }

    @Serializable internal data class Network(val role: String, val id: String, val name: String,
        val labelsSha256: String, val configSha256: String, val createIntentSha256: String, val createAckSha256: String)
    @Serializable internal data class Episode(val installationSha256: String, val networks: List<Network>)
    @Serializable private data class Terminal(val schemaVersion: Int = 1, val episode: Episode,
        val declarationSha256: String, val journal: String, val journalDevice: Long, val journalInode: Long)
    @Serializable private data class RemoveIntent(val schemaVersion: Int = 1, val terminalSha256: String, val network: Network)
    @Serializable private data class Removed(val schemaVersion: Int = 1, val intentSha256: String)

    internal enum class Outcome { REMOVED, ALREADY_REMOVED }
    /** A reference class is closed only by a participating observer; null/omission never means empty. */
    internal enum class Domain {
        CONTAINER_ALL_STATES, POD, INSTALLED_UNIT, QUEUED_UNIT_ACTIVATION, DIRECT_UNIT_ACTIVATION,
        WORKLOAD, ROLLBACK, RESTORE, SHARED
    }
    internal data class Observation(val identity: Network?, val references: Map<Domain, List<String>>, val nameAbsent: Boolean)

    /** This lane is called only by the admitted maintenance owner while holding the same
     * ordered generation+member locks as startup, plus mutation/reference exclusion.
     * The interface is intentionally not a command-line or JSON authority. */
    internal interface HeldMaintenance {
        fun recheck()
        fun observe(network: Network): Observation
        fun removeOnceByFullId(id: String): Int
    }

    private fun validate(episode: Episode) {
        require(sha256.matches(episode.installationSha256) && episode.networks.size in 1..2048)
        require(episode.networks.map { it.role }.toSet().size == episode.networks.size &&
            episode.networks.map { it.id }.toSet().size == episode.networks.size &&
            episode.networks.map { it.name }.toSet().size == episode.networks.size)
        for (n in episode.networks) require(role.matches(n.role) && n.name.startsWith("p0v3-live-") &&
            n.name.endsWith("-${n.role}") && n.name.matches(Regex("[a-z0-9-]{1,220}")) &&
            listOf(n.id,n.labelsSha256,n.configSha256,n.createIntentSha256,n.createAckSha256).all(sha256::matches))
    }

    private fun requireClosed(view: Observation, allowKnownCleanupReferences: Boolean = false) {
        val missing = Domain.entries.filterNot { it in view.references }
        require(missing.isEmpty()) { "Network reference coverage incomplete: ${missing.joinToString()}" }
        // A stopped installation may still have installed units and stopped objects. They
        // must not be usable after the durable declaration, and they block actual removal
        // until gone. Authority, not this exception, must prove the workload is stopped.
        val cleanupReferences = if (allowKnownCleanupReferences) setOf(Domain.INSTALLED_UNIT, Domain.CONTAINER_ALL_STATES, Domain.POD)
            else emptySet()
        val referenced = Domain.entries.filter { it !in cleanupReferences && view.references.getValue(it).isNotEmpty() }
        require(referenced.isEmpty()) { "Network still referenced: ${referenced.joinToString()}" }
    }

    private inline fun <reified T> record(value: T) = json.encodeToString(value).encodeToByteArray()
    private fun hash(bytes: ByteArray) = ReleaseLocks.sha256(bytes)

    private fun journalPath(generationRoot: Path, maintenanceRoot: Path, episode: Episode): Path {
        ReleasePrivateFiles.directory(maintenanceRoot)
        require(!maintenanceRoot.startsWith(generationRoot) && !generationRoot.startsWith(maintenanceRoot)) {
            "Retirement removal records require separate custody outside the retired target"
        }
        return maintenanceRoot.resolve(episode.installationSha256)
    }

    private fun terminal(journal: Path, episode: Episode, declaration: String): Terminal {
        ReleasePrivateFiles.directory(journal)
        val attrs = Files.readAttributes(journal, "unix:dev,ino", NOFOLLOW_LINKS)
        return Terminal(episode = episode, declarationSha256 = declaration, journal = journal.toString(),
            journalDevice = (attrs.getValue("dev") as Number).toLong(), journalInode = (attrs.getValue("ino") as Number).toLong())
    }

    /** Explicit permanent-retirement trigger, never a STOP hook. Out-of-target declaration
     * and the retirement marker are write-once. A repeated request may only reproduce the
     * same terminal, not re-arm a network or change the original declaration. */
    internal fun declare(generationRoot: Path, maintenanceRoot: Path, episode: Episode, declarationSha256: String, owner: HeldMaintenance) {
        validate(episode)
        require(sha256.matches(declarationSha256))
        ReleasePrivateFiles.directory(generationRoot)
        val file = generationRoot.resolve(TOMBSTONE)
        val journal = journalPath(generationRoot, maintenanceRoot, episode)
        owner.recheck()
        if (exists(file)) {
            require(ReleasePrivateFiles.read(file).contentEquals(record(terminal(journal, episode, declarationSha256)))) {
                "Foreign or incomplete original retirement"
            }
            return
        }
        // Permanently deny restart only once workload, activation and recovery scope is closed.
        // Known cleanup references can outlive the declaration, but never the removal gate.
        for (network in episode.networks) {
            val view = owner.observe(network)
            requireClosed(view, allowKnownCleanupReferences = true)
            require(view.identity == network && !view.nameAbsent) { "Original acknowledged network identity is not current" }
        }
        owner.recheck()
        if (!exists(journal)) {
            Files.createDirectory(journal, privateDir)
            ReleasePrivateFiles.sync(maintenanceRoot)
        }
        val expected = record(terminal(journal, episode, declarationSha256))
        require(Files.newDirectoryStream(journal).use { !it.iterator().hasNext() }) { "Unbound retirement journal is not empty" }
        ReleasePrivateFiles.save(file, expected)
    }

    /** Called by a separately held maintenance episode. Durable intent precedes the sole rm.
     * A result is issued only after that direct successful wait and exact-name/ID absence.
     * An intent without its result cannot be retried, inferred successful, or credited. */
    internal fun reclaim(generationRoot: Path, maintenanceRoot: Path, episode: Episode, declarationSha256: String,
        owner: HeldMaintenance): Map<String,Outcome> {
        validate(episode)
        ReleasePrivateFiles.directory(generationRoot)
        val journal = journalPath(generationRoot, maintenanceRoot, episode)
        owner.recheck()
        val tombstoneFile = generationRoot.resolve(TOMBSTONE)
        val terminalBytes = ReleasePrivateFiles.read(tombstoneFile)
        require(sha256.matches(declarationSha256) && terminalBytes.contentEquals(record(terminal(journal, episode, declarationSha256)))) {
            "Retirement does not bind this acknowledged installation and original removal journal"
        }
        fun intent(n: Network) = journal.resolve("${n.role}.remove.intent.json")
        fun result(n: Network) = journal.resolve("${n.role}.remove.result.json")
        val allowed = episode.networks.flatMap { listOf(intent(it).fileName,result(it).fileName) }.toSet()
        require(Files.newDirectoryStream(journal).use { children -> children.all { it.fileName in allowed } }) {
            "Unexpected retirement journal entry"
        }
        fun recheck() {
            owner.recheck()
            require(ReleasePrivateFiles.read(tombstoneFile).contentEquals(terminalBytes) &&
                terminalBytes.contentEquals(record(terminal(journal, episode, declarationSha256)))) {
                "Retirement tombstone or journal custody changed"
            }
        }
        fun intentBytes(n: Network) = record(RemoveIntent(terminalSha256 = hash(terminalBytes), network = n))
        fun resultBytes(raw: ByteArray) = record(Removed(intentSha256 = hash(raw)))
        val complete = mutableSetOf<String>()
        var sawUnattempted = false
        // Refuse a mixed or uncertain batch before touching another network.
        for (network in episode.networks) {
            val already = exists(intent(network))
            val finished = exists(result(network))
            require(already == finished) { "Original removal outcome uncertain; do not replay" }
            recheck()
            val view = owner.observe(network)
            requireClosed(view)
            if (already) {
                require(!sawUnattempted) { "Removal receipts out of original order" }
                val raw = intentBytes(network)
                require(ReleasePrivateFiles.read(intent(network)).contentEquals(raw) &&
                    ReleasePrivateFiles.read(result(network)).contentEquals(resultBytes(raw)) &&
                    view.identity == null && view.nameAbsent) { "Original removal proof or current absence changed" }
                complete += network.role
            } else {
                sawUnattempted = true
                require(view.identity == network && !view.nameAbsent) { "Unattempted exact acknowledged object is missing or foreign" }
            }
        }
        return episode.networks.associate { network -> network.role to if (network.role in complete) Outcome.ALREADY_REMOVED else {
            recheck()
            val before = owner.observe(network)
            requireClosed(before)
            require(before.identity == network && !before.nameAbsent) { "Network changed before original removal" }
            val raw = intentBytes(network)
            ReleasePrivateFiles.save(intent(network), raw)
            recheck()
            require(owner.removeOnceByFullId(network.id) == 0) { "Original removal nonzero; inspect, do not replay" }
            recheck()
            val after = owner.observe(network)
            requireClosed(after)
            require(after.identity == null && after.nameAbsent) { "Original removal readback uncertain; do not replay" }
            ReleasePrivateFiles.save(result(network), resultBytes(raw))
            Outcome.REMOVED
        } }
    }
}
