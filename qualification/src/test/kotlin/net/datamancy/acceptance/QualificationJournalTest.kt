package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class QualificationJournalTest {
    private val h = "a".repeat(64)
    private val candidate = CandidateIdentity(h, h, h, h, h)
    private fun pending(n: Int) = QualificationTrial(n, "trial-$n", candidate, TrialOutcome.RUNNING, "install-$n", "restore-$n")
    private fun failed(n: Int) = pending(n).copy(outcome = TrialOutcome.FAILED, evidenceManifestSha256 = h)
    private fun temporary(block: (Path) -> Unit) {
        val dir = Files.createTempDirectory("qualification-unit-")
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        try { block(dir.resolve("history.jsonl")) } finally {
            Files.walk(dir).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }
    private fun append(path: Path, head: String, trial: QualificationTrial) =
        QualificationJournal.append(path, head, QualificationEvent.FINISH, trial)

    @Test fun `a PASSED trial cannot close around an unresolved native phase intent`(): Unit = temporary { path ->
        val started = QualificationJournal.begin(path, pending(1))
        val intent = path.parent.resolve("phase-trial-1-install.intent.json")
        Files.writeString(intent, "synthetic unresolved phase; not native evidence")
        Files.setPosixFilePermissions(intent, PosixFilePermissions.fromString("rw-------"))
        assertFailsWith<Exception> {
            append(path, started.head, pending(1).copy(outcome = TrialOutcome.PASSED,
                evidenceManifestSha256 = h))
        }
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(path).trials.single().outcome)
        assertFalse(Files.exists(path.parent.resolve("phase-trial-1-install.result.json")))
    }

    @Test fun `pending intent commits first and blocks replay until an observed outcome is recorded`() = temporary { path ->
        val started = QualificationJournal.begin(path, pending(1))
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(path, started.head).trials.single().outcome)
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(path))
        assertFailsWith<Exception> { QualificationJournal.begin(path, pending(1)) }
        assertFailsWith<IllegalArgumentException> {
            QualificationJournal.append(path, started.head, QualificationEvent.BEGIN, pending(2))
        }
        val original = Files.readAllBytes(path)
        assertFailsWith<IllegalArgumentException> { append(path, started.head, failed(1).copy(candidate = candidate.copy(configurationSha256 = "b".repeat(64)))) }
        assertTrue(original.contentEquals(Files.readAllBytes(path)))
        val failed = append(path, started.head, failed(1))
        assertFailsWith<IllegalArgumentException> { append(path, failed.head, failed(1).copy(outcome = TrialOutcome.PASSED)) }
        val next = QualificationJournal.append(path, failed.head, QualificationEvent.BEGIN, pending(2))
        assertEquals(listOf(TrialOutcome.FAILED, TrialOutcome.RUNNING), next.trials.map { it.outcome })
        assertEquals(failed.entries, next.entries.take(2))
        assertEquals(next, QualificationJournal.read(path))
    }

    @Test fun `failed trial corrected implementation and fresh attempts coexist without rewriting history`() = temporary { path ->
        var history = QualificationJournal.begin(path, pending(1))
        history = append(path, history.head, failed(1))
        val corrected = candidate.copy(implementationSha256 = "b".repeat(64))
        val correction = CorrectionRecord("fix-one", "trial-1", 1, candidate, corrected, h, h, false)
        history = QualificationJournal.append(path, history.head, QualificationEvent.CORRECTION, correction = correction)
        val cases = setOf("native-test")
        for (n in 2..3) {
            val trial = pending(n).copy(candidate = corrected)
            history = QualificationJournal.append(path, history.head, QualificationEvent.BEGIN, trial)
            history = append(path, history.head, trial.copy(outcome = TrialOutcome.PASSED, snapshotId = "snapshot-$n",
                cleanScopeVerified = true, restoreIsolationVerified = true, installed = cases.associateWith { CheckOutcome.PASSED },
                restored = cases.associateWith { CheckOutcome.PASSED }, evidenceManifestSha256 = h,
                unitLines = ReleaseGate.requiredRepositories.associateWith { UnitLines(90, 100, true) }))
        }
        val result = QualificationPolicy.assess(corrected, cases, history.trials, history.corrections)
        assertEquals(2, result.consecutivePasses)
        assertFalse(result.executionAttested)
        assertEquals(TrialOutcome.FAILED, history.trials.first().outcome)
    }

    @Test fun `stale writer changed chain truncated complete tail and interrupted tail fail closed`() = temporary { path ->
        val first = QualificationJournal.begin(path, pending(1))
        val bytes = Files.readAllBytes(path)
        val second = append(path, first.head, failed(1))
        assertFailsWith<IllegalArgumentException> { append(path, first.head, failed(1)) }
        assertFailsWith<IllegalArgumentException> { QualificationJournal.append(path, "invalid", QualificationEvent.BEGIN, pending(2)) }
        Files.write(path, bytes)
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path, second.head) }
        Files.writeString(path, String(bytes).replace("trial-1", "trial-x"))
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
        Files.write(path, bytes.dropLast(1).toByteArray())
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
        Files.write(path, byteArrayOf())
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
        Files.write(path, ByteArray(16 * 1024 * 1024 + 1))
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
    }

    @Test fun `only private owned nonsymlink single link files are accepted`() = temporary { path ->
        val history = QualificationJournal.begin(path, pending(1))
        val link = path.parent.resolve("alias")
        Files.createSymbolicLink(link, path)
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(link) }
        Files.delete(link)
        Files.createLink(link, path)
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
        Files.delete(link)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r-----"))
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        Files.setPosixFilePermissions(path.parent, PosixFilePermissions.fromString("rwxr-x---"))
        assertFailsWith<IllegalArgumentException> { QualificationJournal.read(path) }
        Files.setPosixFilePermissions(path.parent, PosixFilePermissions.fromString("rwx------"))
        assertEquals(history.head, QualificationJournal.read(path).head)
    }

    @Test fun `malformed beginnings and outcomes never change the committed bytes`() = temporary { path ->
        for (trial in listOf(pending(1).copy(ordinal = 2), failed(1), pending(1).copy(installId = "restore-1"),
            pending(1).copy(cleanScopeVerified = true), pending(1).copy(candidate = candidate.copy(artifactsSha256 = "bad")))) {
            assertFailsWith<IllegalArgumentException> { QualificationJournal.begin(path, trial) }
            assertFalse(Files.exists(path))
        }
        val first = QualificationJournal.begin(path, pending(1))
        for (trial in listOf(pending(1), failed(2), failed(1).copy(evidenceManifestSha256 = null),
            failed(1).copy(snapshotId = "../bad"), failed(1).copy(installed = mapOf("../bad" to CheckOutcome.PASSED)))) {
            assertFailsWith<IllegalArgumentException> { append(path, first.head, trial) }
            assertEquals(first.head, QualificationJournal.read(path).head)
        }
        assertFailsWith<IllegalArgumentException> {
            QualificationJournal.append(path, first.head, QualificationEvent.FINISH)
        }
        var history = append(path, first.head, failed(1).copy(snapshotId = "snapshot-one"))
        assertFailsWith<IllegalArgumentException> {
            QualificationJournal.append(path, history.head, QualificationEvent.BEGIN, pending(2).copy(restoreId = "install-1"))
        }
        history = QualificationJournal.append(path, history.head, QualificationEvent.BEGIN, pending(2))
        assertFailsWith<IllegalArgumentException> { append(path, history.head, failed(2).copy(snapshotId = "snapshot-one")) }
    }

    @Test fun `corrections cannot be backdated or conceal disproven passes`() = temporary { path ->
        var history = QualificationJournal.begin(path, pending(1))
        val correction = CorrectionRecord("fix-one", "trial-1", 1, candidate, candidate, h, h, false)
        assertFailsWith<IllegalArgumentException> {
            QualificationJournal.append(path, history.head, QualificationEvent.CORRECTION, correction = correction)
        }
        history = append(path, history.head, failed(1).copy(outcome = TrialOutcome.PASSED))
        for (value in listOf(correction, correction.copy(invalidatesPriorPass = true, recordedAfterOrdinal = 0),
            correction.copy(invalidatesPriorPass = true, trialId = "missing"))) {
            assertFailsWith<IllegalArgumentException> {
                QualificationJournal.append(path, history.head, QualificationEvent.CORRECTION, correction = value)
            }
        }
        history = QualificationJournal.append(path, history.head, QualificationEvent.CORRECTION,
            correction = correction.copy(invalidatesPriorPass = true))
        assertEquals(1, history.corrections.size)
        assertFailsWith<IllegalArgumentException> {
            QualificationJournal.append(path, history.head, QualificationEvent.CORRECTION,
                correction = correction.copy(invalidatesPriorPass = true))
        }
    }
}
