package net.datamancy.acceptance

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import com.sun.security.auth.module.UnixSystem
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable enum class QualificationEvent { BEGIN, FINISH, CORRECTION }
@Serializable data class QualificationEntry(val sequence: Int, val event: QualificationEvent,
    val trial: QualificationTrial? = null, val correction: CorrectionRecord? = null,
    val previousSha256: String, val sha256: String)
data class QualificationHistory(val entries: List<QualificationEntry>, val trials: List<QualificationTrial>,
    val corrections: List<CorrectionRecord>) {
    val head: String get() = entries.last().sha256
}

/**
 * Durable attempt history, not execution attestation. BEGIN must commit before starting effects.
 * A missing FINISH remains RUNNING and blocks another BEGIN. Reconciliation can finish it as
 * INCONCLUSIVE; the next attempt uses fresh identities. No update/delete/replay operation exists.
 * The caller retains the returned head outside this journal to detect whole-record truncation.
 */
object QualificationJournal {
    private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private val zero = "0".repeat(64)
    private val slug = Regex("[a-z][a-z0-9-]{0,95}")
    private val digest = Regex("[a-f0-9]{64}")
    private const val maxBytes = 16 * 1024 * 1024
    private val fileMode = PosixFilePermissions.fromString("rw-------")
    private val dirMode = PosixFilePermissions.fromString("rwx------")
    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it) }
    private fun stamp(entry: QualificationEntry) = entry.copy(sha256 = hash(json.encodeToString(entry.copy(sha256 = "")).toByteArray()))
    private fun line(entry: QualificationEntry) = (json.encodeToString(entry) + "\n").toByteArray()

    private fun parent(path: Path) {
        val p = path.toAbsolutePath().normalize().parent
        require(p.toRealPath() == p && Files.isDirectory(p, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(p, NOFOLLOW_LINKS) == dirMode &&
            (Files.getAttribute(p, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) {
            "Owned nonsymlink mode-0700 qualification directory required"
        }
    }
    private fun privateFile(path: Path) {
        parent(path)
        require(Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == fileMode &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) {
            "Owned unlinked mode-0600 qualification file required"
        }
    }
    private fun bytes(channel: FileChannel): ByteArray {
        require(channel.size() in 1..maxBytes.toLong()) { "Missing, empty or oversized qualification history" }
        val buffer = ByteBuffer.allocate(channel.size().toInt())
        channel.position(0)
        while (buffer.hasRemaining()) require(channel.read(buffer) > 0) { "Qualification history changed while reading" }
        return buffer.array()
    }
    private fun write(channel: FileChannel, bytes: ByteArray) {
        require(channel.size() + bytes.size <= maxBytes) { "Qualification history full" }
        channel.position(channel.size())
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) channel.write(buffer)
        channel.force(true)
    }

    private fun parse(bytes: ByteArray): QualificationHistory {
        require(bytes.isNotEmpty() && bytes.last() == '\n'.code.toByte()) { "Incomplete qualification tail; reconciliation required" }
        val lines = bytes.decodeToString(throwOnInvalidSequence = true).dropLast(1).split('\n')
        require(lines.size <= 10000) { "Qualification history too long" }
        val entries = mutableListOf<QualificationEntry>()
        val trials = mutableListOf<QualificationTrial>()
        val corrections = mutableListOf<CorrectionRecord>()
        val resources = mutableSetOf<String>()
        val snapshots = mutableSetOf<String>()
        for (raw in lines) {
            val entry = json.decodeFromString<QualificationEntry>(raw)
            require(entry.sequence == entries.size + 1 && entry.previousSha256 == (entries.lastOrNull()?.sha256 ?: zero) &&
                entry.sha256 == stamp(entry).sha256) { "Qualification sequence or hash mismatch" }
            when (entry.event) {
                QualificationEvent.BEGIN -> {
                    val trial = requireNotNull(entry.trial)
                    require(entry.correction == null && (trials.lastOrNull()?.outcome != TrialOutcome.RUNNING) &&
                        trial.ordinal == trials.size + 1 && slug.matches(trial.id) && trials.none { it.id == trial.id } &&
                        trial.candidate.valid() && trial.outcome == TrialOutcome.RUNNING &&
                        trial.snapshotId == null && !trial.cleanScopeVerified && !trial.restoreIsolationVerified &&
                        trial.installed.isEmpty() && trial.restored.isEmpty() && trial.unitLines.isEmpty() &&
                        trial.evidenceManifestSha256 == null) { "Fresh pending trial required; reconcile unfinished attempt first" }
                    for (resource in listOf(trial.installId, trial.restoreId))
                        require(slug.matches(resource) && resources.add(resource)) { "Fresh distinct install and restore identities required" }
                    trials += trial
                }
                QualificationEvent.FINISH -> {
                    val trial = requireNotNull(entry.trial)
                    val pending = requireNotNull(trials.lastOrNull())
                    require(entry.correction == null && pending.outcome == TrialOutcome.RUNNING &&
                        trial.outcome != TrialOutcome.RUNNING && trial.copy(outcome = TrialOutcome.RUNNING,
                            snapshotId = null, cleanScopeVerified = false, restoreIsolationVerified = false,
                            installed = emptyMap(), restored = emptyMap(), unitLines = emptyMap(), evidenceManifestSha256 = null) == pending &&
                        trial.evidenceManifestSha256?.matches(digest) == true) { "Finish must bind the pending trial and retained evidence" }
                    if (trial.snapshotId != null) require(slug.matches(trial.snapshotId) && snapshots.add(trial.snapshotId)) {
                        "Fresh snapshot identity required"
                    }
                    require((trial.installed.keys + trial.restored.keys).all { slug.matches(it) }) { "Invalid case identity" }
                    trials[trials.lastIndex] = trial
                }
                QualificationEvent.CORRECTION -> {
                    val correction = requireNotNull(entry.correction)
                    val original = trials.singleOrNull { it.id == correction.trialId }
                    require(entry.trial == null && original != null && original.outcome != TrialOutcome.RUNNING &&
                        trials.last().outcome != TrialOutcome.RUNNING && correction.recordedAfterOrdinal == trials.size &&
                        slug.matches(correction.id) && corrections.none { it.id == correction.id } &&
                        correction.before == original.candidate && correction.after.valid() &&
                        digest.matches(correction.diagnosisEvidenceSha256) && digest.matches(correction.regressionEvidenceSha256) &&
                        correction.testDefinitionChanged == (correction.before.acceptanceSha256 != correction.after.acceptanceSha256) &&
                        (original.outcome != TrialOutcome.PASSED || correction.invalidatesPriorPass)) { "Invalid correction or pass invalidation" }
                    corrections += correction
                }
            }
            entries += entry
        }
        return QualificationHistory(entries, trials, corrections)
    }

    fun begin(path: Path, trial: QualificationTrial): QualificationHistory {
        parent(path)
        val entry = stamp(QualificationEntry(1, QualificationEvent.BEGIN, trial, previousSha256 = zero, sha256 = ""))
        val bytes = line(entry)
        val history = parse(bytes) // Validate before creation; CREATE_NEW never replaces an old intent.
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(fileMode)).use {
            write(it, bytes)
        }
        FileChannel.open(path.toAbsolutePath().parent, READ).use { it.force(true) }
        return history
    }

    fun read(path: Path, expectedHead: String? = null): QualificationHistory =
        withLockedHistory(path, expectedHead) { it }

    /** Hold a shared lock only for short read/admission/result sections. Native operations and RSS
     * controller exclusion must run OUTSIDE this lock; durable unresolved phase intents fence races. */
    fun <T> withLockedHistory(path: Path, expectedHead: String?, action: (QualificationHistory) -> T): T {
        privateFile(path)
        FileChannel.open(path, READ, NOFOLLOW_LINKS).use { channel ->
            channel.lock(0, Long.MAX_VALUE, true).use {
                val history = parse(bytes(channel))
                if (expectedHead != null) require(expectedHead == history.head) { "Unexpected qualification head; stale or truncated history" }
                return action(history)
            }
        }
    }

    /** Compare-and-append. Persist returned head in the enclosing controller's durable record. */
    fun append(path: Path, expectedHead: String, event: QualificationEvent,
               trial: QualificationTrial? = null, correction: CorrectionRecord? = null): QualificationHistory {
        require(digest.matches(expectedHead)) { "Invalid expected qualification head" }
        privateFile(path)
        FileChannel.open(path, READ, WRITE, NOFOLLOW_LINKS).use { channel ->
            channel.lock().use {
                val existing = bytes(channel)
                val before = parse(existing)
                require(before.head == expectedHead) { "Unexpected qualification head; stale or truncated history" }
                if (event == QualificationEvent.FINISH && trial?.outcome == TrialOutcome.PASSED) {
                    val root = path.toAbsolutePath().normalize().parent
                    for (prefix in listOf("phase", "staged")) for (phase in ExecutionPhase.entries) {
                        val stem = "$prefix-${trial.id}-${phase.name.lowercase()}"
                        if (Files.exists(root.resolve("$stem.intent.json"), NOFOLLOW_LINKS)) {
                            val result = root.resolve("$stem.result.json")
                            privateFile(result)
                            val record = json.decodeFromString<PhaseExecution>(Files.readString(result))
                            require(record.passed && record.invocation.binding.trialId == trial.id &&
                                record.invocation.binding.phase == phase &&
                                record.invocation.stagedOnly == (prefix == "staged") &&
                                (record.rssPhaseClaimSha256 == null || record.rssCompletionPath?.let { receipt ->
                                    val file = Path.of(receipt)
                                    Files.isRegularFile(file, NOFOLLOW_LINKS) && file.fileName.toString() ==
                                        "$stem.rss-completion.json"
                                } == true)) { "Cannot finish a trial PASSED with an unresolved native qualification phase" }
                        }
                    }
                }
                val entry = stamp(QualificationEntry(before.entries.size + 1, event, trial, correction, before.head, ""))
                val added = line(entry)
                val history = parse(existing + added)
                write(channel, added)
                return history
            }
        }
    }
}
