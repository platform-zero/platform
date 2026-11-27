package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class QualificationBackupScheduleFaultTest {
    private val generation = "q-abcdef123456"
    private val invocation = "case-12345678-1234-1234-1234-123456789abc"
    private val sha = "a".repeat(64)
    @Test fun `typed fixture is not a production enrollment or generated q identity`() {
        val id = QualificationBackupScheduleFault.fixtureId(generation,invocation,sha)
        val binding = QualificationBackupFaultBinding(fixtureId=id,invocationId=invocation,
            generation=generation,bundleSha256=sha,candidateSha256="b".repeat(64),
            controllerSha256="c".repeat(64),inventorySha256="d".repeat(64),
            selectedDailyBindingSha256="e".repeat(64),userId=UnixSystem().uid.toInt())
        val expected = ReleaseLocks.sha256(Json { encodeDefaults = true }.encodeToString(binding).encodeToByteArray())
        val units = QualificationBackupScheduleFault.renderUnits(binding,expected)
        assertEquals(setOf("p0v3-backup-fault-$id.service","p0v3-backup-fault-$id-alert.service"),units.keys)
        val service = units.getValue("p0v3-backup-fault-$id.service")
        assertTrue(service.contains("OnFailure=p0v3-backup-fault-$id-alert.service"))
        assertTrue(service.contains("release backup-schedule-fault-guard $id $expected"))
        assertTrue(units.getValue("p0v3-backup-fault-$id-alert.service")
            .contains("release backup-schedule-fault-alert $id $expected"))
        assertFalse(units.values.any { "backup-schedule-tick" in it || "backupKopia" in it || "OnCalendar" in it })
        assertFails { QualificationBackupScheduleFault.renderUnits(binding.copy(purpose="PRODUCTION"),expected) }
        assertFails { QualificationBackupScheduleFault.renderUnits(binding.copy(fixtureId="f".repeat(24)),expected) }
        assertFails { QualificationBackupScheduleFault.fixtureId("q-fake",invocation,sha) }
        assertFails { QualificationBackupScheduleFault.renderUnits(binding,"invalid") }
    }
    @Test fun `controller pinned templates carry bounded instance and genuine OnFailure without timer`() {
        val controller = "c".repeat(64)
        val fixture = QualificationBackupScheduleFault.fixtureId(generation,invocation,sha)
        val (guard,alert) = QualificationBackupScheduleFault.instanceNames(controller,fixture,sha)
        assertEquals("p0v3-backup-fault-$controller@$fixture-$sha.service",guard)
        assertEquals("p0v3-backup-fault-alert-$controller@$fixture-$sha.service",alert)
        assertTrue(guard.length < 255 && alert.length < 255)
        val units = QualificationBackupScheduleFault.renderTemplate(controller,UnixSystem().uid.toInt())
        assertEquals(setOf("p0v3-backup-fault-$controller@.service",
            "p0v3-backup-fault-alert-$controller@.service"),units.keys)
        val service = units.getValue("p0v3-backup-fault-$controller@.service")
        assertTrue(service.contains("OnFailure=p0v3-backup-fault-alert-$controller@%i.service"))
        assertTrue(service.contains("release backup-schedule-fault-guard-instance %i"))
        assertTrue(service.contains("/releases/$controller/bin/p0-v3-platform"))
        assertTrue(units.getValue("p0v3-backup-fault-alert-$controller@.service")
            .contains("release backup-schedule-fault-alert-instance %i"))
        assertFalse(units.values.any { "OnCalendar" in it || "backupKopia" in it || "backup-schedule-tick" in it })
        assertFails { QualificationBackupScheduleFault.instanceNames(controller,"../foreign",sha) }
        assertFails { QualificationBackupScheduleFault.renderTemplate("foreign",UnixSystem().uid.toInt()) }
    }
    private fun startFixture(block: (Path, QualificationBackupFaultStartIntent) -> Unit) {
        val root = Files.createTempDirectory("backup-fault-ack-",PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rwx------")))
        try {
            val id = QualificationBackupScheduleFault.fixtureId(generation,invocation,sha)
            val (guard,alert) = QualificationBackupScheduleFault.instanceNames("c".repeat(64),id,sha)
            val start = QualificationBackupFaultStartIntent(fixtureId=id,bindingSha256=sha,
                generation=generation,bundleSha256=sha,invocationId=invocation,
                controllerSha256="c".repeat(64),guardUnit=guard,alertUnit=alert,
                guardTemplateSha256="d".repeat(64),alertTemplateSha256="e".repeat(64),
                beforeSha256="f".repeat(64),afterSha256="0".repeat(64))
            ReleasePrivateFiles.save(root.resolve("start.intent.json"),Json { encodeDefaults = true }
                .encodeToString(start).encodeToByteArray())
            block(root,start)
        } finally { Files.walk(root).use { paths ->
            paths.sorted(Comparator.reverseOrder()).forEach(Files::delete)
        } }
    }
    @Test fun `actual child exit ACK is retained before a later semantic guard failure`() = startFixture { root,start ->
        val original = ReleasePrivateFiles.read(root.resolve("start.intent.json"),4096)
        val ack = QualificationBackupScheduleFault.recordStartAck(root,start.guardUnit,1,byteArrayOf())
        val raw = ReleasePrivateFiles.read(Path.of(ack.path),4096)
        val parsed = Json.decodeFromString<QualificationBackupFaultStartAck>(raw.decodeToString())
        assertEquals(1,parsed.actualExit)
        assertEquals(start.guardUnit,parsed.guardUnit)
        assertEquals(ReleaseLocks.sha256(original),parsed.startIntentSha256)
        assertEquals(ReleaseLocks.sha256(byteArrayOf()),parsed.stdoutSha256)
        val expected = QualificationBackupScheduleFaultResult(fixtureId=start.fixtureId,
            bindingSha256=start.bindingSha256,expectedSha256=start.beforeSha256,
            observedSha256=start.afterSha256,beforeSha256=start.beforeSha256)
        assertFails { QualificationBackupScheduleFault.requireCoreResult(expected,
            expected.copy(observedSha256="9".repeat(64))) }
        assertContentEquals(raw,ReleasePrivateFiles.read(Path.of(ack.path),4096))
        assertFails { QualificationBackupScheduleFault.recordStartAck(root,start.guardUnit,1,byteArrayOf()) }
        assertFalse(Files.exists(root.resolve("start.uncertain.json")))
    }
    @Test fun `timeout retains original intent without fabricating actual execution exit ACK`() = startFixture { root,start ->
        val original = ReleasePrivateFiles.read(root.resolve("start.intent.json"),4096)
        val marker = QualificationBackupScheduleFault.retainUnknownStart(root,start.guardUnit,"TIMEOUT")
        val observed = Json.decodeFromString<QualificationBackupFaultStartUncertain>(
            ReleasePrivateFiles.read(Path.of(marker.path),4096).decodeToString())
        assertEquals("TIMEOUT",observed.reason)
        assertEquals(ReleaseLocks.sha256(original),observed.startIntentSha256)
        assertFalse(observed.actualExitAcknowledged)
        assertFalse(Files.exists(root.resolve("start.ack.json")))
        assertFails { QualificationBackupScheduleFault.recordStartAck(root,start.guardUnit,1,byteArrayOf()) }
        assertFails { QualificationBackupScheduleFault.retainUnknownStart(root,start.guardUnit,"TIMEOUT") }
        assertContentEquals(original,ReleasePrivateFiles.read(root.resolve("start.intent.json"),4096))
    }
    @Test fun `real guard requires existing owner fixture and never issues one from caller id`() {
        assertFails { QualificationBackupScheduleFault.real().guard("../foreign",sha) }
        assertFails { QualificationBackupScheduleFault.real().alert("../foreign",sha) }
    }
}
