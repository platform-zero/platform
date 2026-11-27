package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.util.concurrent.TimeUnit
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** A disposable integrity probe, never a GenerationBackupSchedule enrollment or backup point. */
@Serializable internal data class QualificationBackupFaultBinding(
    val schemaVersion: Int = 1, val purpose: String = "INTEGRITY_FAULT_ONLY",
    val fixtureId: String, val invocationId: String, val generation: String,
    val bundleSha256: String, val candidateSha256: String, val controllerSha256: String,
    val inventorySha256: String, val selectedDailyBindingSha256: String, val userId: Int)
@Serializable internal data class QualificationBackupScheduleFaultResult(
    val schemaVersion: Int = 1, val status: String = "INVENTORY_SHA_MISMATCH",
    val fixtureId: String, val bindingSha256: String, val expectedSha256: String,
    val observedSha256: String, val beforeSha256: String)
@Serializable internal data class QualificationBackupFaultStartIntent(val schemaVersion: Int = 1,
    val fixtureId: String, val bindingSha256: String, val generation: String,
    val bundleSha256: String, val invocationId: String, val controllerSha256: String,
    val guardUnit: String, val alertUnit: String, val guardTemplateSha256: String,
    val alertTemplateSha256: String, val beforeSha256: String, val afterSha256: String)
@Serializable internal data class QualificationBackupFaultStartAck(val schemaVersion: Int = 1,
    val startIntentSha256: String, val actualExit: Int, val guardUnit: String,
    val stdoutSha256: String)
@Serializable internal data class QualificationBackupFaultStartUncertain(val schemaVersion: Int = 1,
    val startIntentSha256: String, val guardUnit: String, val reason: String,
    val actualExitAcknowledged: Boolean = false)
@Serializable internal data class QualificationBackupFaultOwnerResult(val schemaVersion: Int = 1,
    val status: String = "INVENTORY_SHA_MISMATCH", val fixtureId: String, val bindingSha256: String,
    val generation: String, val bundleSha256: String, val invocationId: String,
    val controllerSha256: String, val startIntentSha256: String, val guardUnit: String,
    val alertUnit: String, val guardTemplateSha256: String, val alertTemplateSha256: String,
    val guardInvocationId: String, val alertInvocationId: String, val guardResultSha256: String,
    val alertSha256: String, val slotCount: Int = 0)

internal class QualificationBackupScheduleFault private constructor() {
    private var readbackCount = 0
    private class UnknownCommandAck(val reason: String): IllegalStateException(
        "Unknown bounded systemd command ACK ($reason); original intent retained")
    companion object {
        private val json = Json { encodeDefaults = true; ignoreUnknownKeys = false }
        private val hex = Regex("[a-f0-9]{64}")
        private val id = Regex("[a-f0-9]{24}")
        private val privateDir = PosixFilePermissions.fromString("rwx------")
        private val base = GenerationRuntime.BASE.resolve("qualification-schedule-fault")
        fun real() = QualificationBackupScheduleFault()
        fun fixtureId(generation: String, invocationId: String, bundleSha256: String): String {
            require(generation.matches(Regex("q-[a-f0-9]{12}")) &&
                invocationId.matches(Regex("case-[a-f0-9-]{36}")) && bundleSha256.matches(hex))
            return ReleaseLocks.sha256("backup-integrity-v1\n$generation\n$invocationId\n$bundleSha256\n".encodeToByteArray()).take(24)
        }
        fun root(fixtureId: String): Path {
            require(fixtureId.matches(id))
            return base.resolve(fixtureId)
        }
        private fun validateBinding(value: QualificationBackupFaultBinding) {
            require(value.schemaVersion == 1 && value.purpose == "INTEGRITY_FAULT_ONLY" &&
                value.fixtureId == fixtureId(value.generation,value.invocationId,value.bundleSha256) &&
                listOf(value.bundleSha256,value.candidateSha256,value.controllerSha256,
                    value.inventorySha256,value.selectedDailyBindingSha256).all { it.matches(hex) } &&
                value.userId.toLong() == UnixSystem().uid)
        }
        /** C1 alone calls this on its held owner, from the independently acquired source inventory.
         * Sol must separately install the rendered disabled two-unit systemd fixture before use. */
        fun issue(generation: String, invocationId: String, bundleSha256: String,
            candidateSha256: String, controllerSha256: String, inventory: ByteArray,
            selectedDailyBindingSha256: String): ActivationInput {
            require(inventory.size in 1..1048575) // Reserve the single fault byte inside the bounded read.
            ReleasePrivateFiles.directory(GenerationRuntime.BASE)
            if (!Files.exists(base,NOFOLLOW_LINKS)) {
                Files.createDirectory(base, PosixFilePermissions.asFileAttribute(privateDir))
                ReleasePrivateFiles.sync(GenerationRuntime.BASE)
            }
            ReleasePrivateFiles.directory(base)
            val fixture = fixtureId(generation,invocationId,bundleSha256)
            val record = QualificationBackupFaultBinding(fixtureId = fixture, invocationId = invocationId,
                generation = generation, bundleSha256 = bundleSha256, candidateSha256 = candidateSha256,
                controllerSha256 = controllerSha256, inventorySha256 = ReleaseLocks.sha256(inventory),
                selectedDailyBindingSha256 = selectedDailyBindingSha256, userId = UnixSystem().uid.toInt())
            validateBinding(record)
            val path = root(fixture)
            Files.createDirectory(path, PosixFilePermissions.asFileAttribute(privateDir))
            ReleasePrivateFiles.sync(base)
            ReleasePrivateFiles.save(path.resolve("binding.json"),json.encodeToString(record).encodeToByteArray())
            ReleasePrivateFiles.save(path.resolve("inventory.json"),inventory)
            return ActivationInput(path.resolve("binding.json").toString(),
                ReleaseLocks.sha256(ReleasePrivateFiles.read(path.resolve("binding.json"),4096)))
        }
        fun read(fixtureId: String, expected: String): QualificationBackupFaultBinding {
            require(expected.matches(hex))
            val path = root(fixtureId)
            ReleasePrivateFiles.directory(base); ReleasePrivateFiles.directory(path)
            val bytes = ReleasePrivateFiles.read(path.resolve("binding.json"),4096)
            require(ReleaseLocks.sha256(bytes) == expected)
            return json.decodeFromString<QualificationBackupFaultBinding>(bytes.decodeToString(throwOnInvalidSequence = true))
                .also { validateBinding(it); require(it.fixtureId == fixtureId) }
        }
        fun instanceNames(controllerSha256: String, fixtureId: String, bindingSha256: String): Pair<String,String> {
            require(controllerSha256.matches(hex) && fixtureId.matches(id) && bindingSha256.matches(hex))
            val instance = "$fixtureId-$bindingSha256"
            return "p0v3-backup-fault-$controllerSha256@$instance.service" to
                "p0v3-backup-fault-alert-$controllerSha256@$instance.service"
        }
        /** Installed once per immutable controller, never one service definition per case. */
        fun renderTemplate(controllerSha256: String, userId: Int): Map<String,String> {
            require(controllerSha256.matches(hex) && userId in 1..65534)
            val name = "p0v3-backup-fault-$controllerSha256@"
            val alertName = "p0v3-backup-fault-alert-$controllerSha256@"
            val cli = "/mnt/media/p0-v3/runtime-supervision/releases/$controllerSha256/bin/p0-v3-platform"
            fun service(operation: String, onFailure: Boolean) = """
                # Managed by p0v3-qualification-backup-fault-template-v1; no timer or backup.
                [Unit]
                Description=Isolated backup inventory guard %i
                RequiresMountsFor=/mnt/media/p0-v3 /run/p0-v3-release-runtime
                After=apparmor.service
                ${if (onFailure) "OnFailure=${alertName}%i.service" else ""}
                [Service]
                Type=oneshot
                User=$userId
                UMask=0077
                Environment=JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
                Environment="JAVA_OPTS=-Xms32m -Xmx512m"
                ExecStart=$cli release $operation %i
                TimeoutStartSec=120
                TimeoutStopSec=30
                KillMode=process
                Restart=no
                StandardOutput=journal
                StandardError=journal
            """.trimIndent() + "\n"
            return linkedMapOf("$name.service" to service("backup-schedule-fault-guard-instance",true),
                "$alertName.service" to service("backup-schedule-fault-alert-instance",false))
        }
        internal fun requireCoreResult(expected: QualificationBackupScheduleFaultResult,
            observed: QualificationBackupScheduleFaultResult) {
            require(observed == expected && observed.status == "INVENTORY_SHA_MISMATCH") {
                "Actual guard result differs from original inventory mismatch intent"
            }
        }
        /** Persist the actual child exit ACK before interpreting status or native effects. */
        internal fun recordStartAck(root: Path, guardUnit: String, actualExit: Int,
            stdout: ByteArray): ActivationInput {
            ReleasePrivateFiles.directory(root)
            val intent = ReleasePrivateFiles.read(root.resolve("start.intent.json"),4096)
            val start = json.decodeFromString<QualificationBackupFaultStartIntent>(
                intent.decodeToString(throwOnInvalidSequence = true))
            require(guardUnit == start.guardUnit && actualExit in 0..255 && stdout.size <= 8192 &&
                !Files.exists(root.resolve("start.uncertain.json"),NOFOLLOW_LINKS))
            val ack = QualificationBackupFaultStartAck(startIntentSha256 = ReleaseLocks.sha256(intent),
                actualExit = actualExit, guardUnit = guardUnit,
                stdoutSha256 = ReleaseLocks.sha256(stdout))
            val path = root.resolve("start.ack.json")
            ReleasePrivateFiles.save(path,json.encodeToString(ack).encodeToByteArray())
            return ActivationInput(path.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(path,4096)))
        }
        /** Unknown transport is not an exit ACK, even if later state appears complete. */
        internal fun retainUnknownStart(root: Path, guardUnit: String, reason: String): ActivationInput {
            require(reason in setOf("TIMEOUT","OUTPUT_LIMIT","TRANSPORT_FAILURE"))
            ReleasePrivateFiles.directory(root)
            require(!Files.exists(root.resolve("start.ack.json"),NOFOLLOW_LINKS))
            val intent = ReleasePrivateFiles.read(root.resolve("start.intent.json"),4096)
            val start = json.decodeFromString<QualificationBackupFaultStartIntent>(
                intent.decodeToString(throwOnInvalidSequence = true))
            require(guardUnit == start.guardUnit)
            val path = root.resolve("start.uncertain.json")
            ReleasePrivateFiles.save(path,json.encodeToString(QualificationBackupFaultStartUncertain(
                startIntentSha256 = ReleaseLocks.sha256(intent), guardUnit = guardUnit,
                reason = reason)).encodeToByteArray())
            return ActivationInput(path.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(path,4096)))
        }
        fun renderUnits(binding: QualificationBackupFaultBinding, expected: String): Map<String,String> {
            validateBinding(binding)
            require(expected.matches(hex) && expected == ReleaseLocks.sha256(json.encodeToString(binding).encodeToByteArray()))
            val name = "p0v3-backup-fault-${binding.fixtureId}"
            val cli = "/mnt/media/p0-v3/runtime-supervision/releases/${binding.controllerSha256}/bin/p0-v3-platform"
            fun service(operation: String, onFailure: Boolean) = """
                # Managed by p0v3-qualification-backup-fault-v1; no timer or backup.
                [Unit]
                Description=Isolated backup inventory guard ${binding.fixtureId}
                RequiresMountsFor=/mnt/media/p0-v3 /run/p0-v3-release-runtime
                After=apparmor.service
                ${if (onFailure) "OnFailure=$name-alert.service" else ""}
                [Service]
                Type=oneshot
                User=${binding.userId}
                UMask=0077
                Environment=JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
                Environment="JAVA_OPTS=-Xms32m -Xmx512m"
                ExecStart=$cli release $operation ${binding.fixtureId} $expected
                TimeoutStartSec=120
                TimeoutStopSec=30
                KillMode=process
                Restart=no
                StandardOutput=journal
                StandardError=journal
            """.trimIndent() + "\n"
            return linkedMapOf("$name.service" to service("backup-schedule-fault-guard",true),
                "$name-alert.service" to service("backup-schedule-fault-alert",false))
        }
    }
    /** Only C1's retained owner calls this before the adapter. Unknown systemd ACK is terminal. */
    fun exerciseOwner(fixtureId: String, bindingSha256: String, generation: String,
        bundleSha256: String, invocationId: String): ActivationInput {
        val binding = read(fixtureId,bindingSha256)
        require(binding.generation == generation && binding.bundleSha256 == bundleSha256 &&
            binding.invocationId == invocationId)
        PinnedBackupController.verify(binding.controllerSha256)
        val root = root(fixtureId)
        val (guardUnit,alertUnit) = instanceNames(binding.controllerSha256,fixtureId,bindingSha256)
        val expectedTemplates = renderTemplate(binding.controllerSha256,binding.userId)
        val templates = expectedTemplates.mapValues { (name, content) ->
            val path = Path.of("/etc/systemd/system").resolve(name)
            val info = Files.readAttributes(path,"unix:uid,nlink",NOFOLLOW_LINKS)
            require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath() == path &&
                (info["uid"] as Number).toLong() == 0L && (info["nlink"] as Number).toInt() == 1 &&
                Files.getPosixFilePermissions(path) == PosixFilePermissions.fromString("rw-r--r--") &&
                Files.readAllBytes(path).contentEquals(content.encodeToByteArray())) {
                "Uninstalled or changed root-owned fault template"
            }
            val unit = if (name.startsWith("p0v3-backup-fault-alert-")) alertUnit else guardUnit
            require(show(root,unit,"LoadState") == "loaded" &&
                show(root,unit,"FragmentPath") == path.toString() &&
                show(root,unit,"DropInPaths").isEmpty() && show(root,unit,"NeedDaemonReload") == "no" &&
                show(root,unit,"User") == binding.userId.toString() &&
                show(root,unit,"ActiveState") == "inactive") { "Native fault template is not selected and inactive" }
            name to ReleaseLocks.sha256(content.encodeToByteArray())
        }.values.toMap()
        val guardTemplate = "p0v3-backup-fault-${binding.controllerSha256}@.service"
        val alertTemplate = "p0v3-backup-fault-alert-${binding.controllerSha256}@.service"
        require(!listOf("intent.json","start.intent.json","start.ack.json","start.uncertain.json",
            "start.stdout","result.json","owner-result.json","failure.alert","slots")
            .any { Files.exists(root.resolve(it),NOFOLLOW_LINKS) }) {
            "Existing fixture attempt forbids replay"
        }
        val inventory = root.resolve("inventory.json")
        val original = ReleasePrivateFiles.read(inventory,1048575)
        require(ReleaseLocks.sha256(original) == binding.inventorySha256)
        val after = ReleaseLocks.sha256(original + byteArrayOf(10))
        val faultIntent = QualificationBackupScheduleFaultResult(fixtureId = fixtureId,
            bindingSha256 = bindingSha256, expectedSha256 = binding.inventorySha256,
            observedSha256 = after, beforeSha256 = binding.inventorySha256)
        ReleasePrivateFiles.save(root.resolve("intent.json"),json.encodeToString(faultIntent).encodeToByteArray())
        val attempt = QualificationBackupFaultStartIntent(fixtureId = fixtureId,
            bindingSha256 = bindingSha256, generation = generation, bundleSha256 = bundleSha256,
            invocationId = invocationId, controllerSha256 = binding.controllerSha256,
            guardUnit = guardUnit, alertUnit = alertUnit,
            guardTemplateSha256 = templates.getValue(guardTemplate),
            alertTemplateSha256 = templates.getValue(alertTemplate),
            beforeSha256 = binding.inventorySha256, afterSha256 = after)
        val attemptBytes = json.encodeToString(attempt).encodeToByteArray()
        ReleasePrivateFiles.save(root.resolve("start.intent.json"),attemptBytes)
        FileChannel.open(inventory,setOf(WRITE,APPEND,NOFOLLOW_LINKS)).use { channel ->
            val bytes = ByteBuffer.wrap(byteArrayOf(10))
            while (bytes.hasRemaining()) channel.write(bytes)
            channel.force(true)
        }
        ReleasePrivateFiles.sync(root)
        require(ReleaseLocks.sha256(ReleasePrivateFiles.read(inventory,1048576)) == after)
        // Preserve the actual exit ACK immediately on child return, BEFORE interpreting
        // status, stdout, the guard result or systemd's separate OnFailure transaction.
        val (actualExit,stdout) = try {
            command(root,listOf("/usr/bin/sudo","-n","/usr/bin/systemctl","start",guardUnit),
                180,"start.stdout")
        } catch (unknown: UnknownCommandAck) {
            retainUnknownStart(root,guardUnit,unknown.reason)
            throw unknown
        } catch (failure: Exception) {
            retainUnknownStart(root,guardUnit,"TRANSPORT_FAILURE")
            throw failure
        }
        recordStartAck(root,guardUnit,actualExit,stdout)
        require(actualExit == 1) { "Guard start returned a non-failing actual exit; original ACK retained" }
        val resultBytes = ReleasePrivateFiles.read(root.resolve("result.json"),4096)
        val result = json.decodeFromString<QualificationBackupScheduleFaultResult>(
            resultBytes.decodeToString(throwOnInvalidSequence = true))
        requireCoreResult(faultIntent,result)
        require(show(root,guardUnit,"Result") == "exit-code")
        val guardId = show(root,guardUnit,"InvocationID")
        require(guardId.matches(Regex("[a-f0-9]{32}")))
        var alertReady = false
        repeat(100) { if (!alertReady) {
            alertReady = Files.exists(root.resolve("failure.alert"),NOFOLLOW_LINKS)
            if (!alertReady) Thread.sleep(200)
        } }
        require(alertReady && ReleasePrivateFiles.read(root.resolve("failure.alert"),128)
            .contentEquals(bindingSha256.encodeToByteArray()) && show(root,alertUnit,"Result") == "success") {
            "Real OnFailure alert missing or uncertain"
        }
        val alertId = show(root,alertUnit,"InvocationID")
        require(alertId.matches(Regex("[a-f0-9]{32}")) && alertId != guardId &&
            !Files.exists(root.resolve("slots"),NOFOLLOW_LINKS))
        val owner = QualificationBackupFaultOwnerResult(fixtureId = fixtureId,
            bindingSha256 = bindingSha256, generation = generation, bundleSha256 = bundleSha256,
            invocationId = invocationId, controllerSha256 = binding.controllerSha256,
            startIntentSha256 = ReleaseLocks.sha256(attemptBytes), guardUnit = guardUnit,
            alertUnit = alertUnit, guardTemplateSha256 = attempt.guardTemplateSha256,
            alertTemplateSha256 = attempt.alertTemplateSha256, guardInvocationId = guardId,
            alertInvocationId = alertId, guardResultSha256 = ReleaseLocks.sha256(resultBytes),
            alertSha256 = ReleaseLocks.sha256(bindingSha256.encodeToByteArray()))
        val path = root.resolve("owner-result.json")
        ReleasePrivateFiles.save(path,json.encodeToString(owner).encodeToByteArray())
        return ActivationInput(path.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(path,4096)))
    }
    private fun command(root: Path, args: List<String>, seconds: Long,
        fixedOutput: String? = null): Pair<Int,ByteArray> {
        require(seconds in 1..180 && readbackCount < 64 &&
            (fixedOutput == null || fixedOutput == "start.stdout"))
        ReleasePrivateFiles.directory(root)
        val name = fixedOutput ?: "readback-${"%06d".format(readbackCount++)}.output"
        val output = root.resolve(name)
        FileChannel.open(output,setOf(CREATE_NEW,WRITE,NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { it.force(true) }
        ReleasePrivateFiles.sync(root)
        val child = ProcessBuilder(args).redirectErrorStream(true).redirectOutput(output.toFile()).apply {
            environment().clear(); environment().putAll(mapOf("PATH" to "/usr/bin:/bin",
                "LANG" to "C.UTF-8", "JAVA_HOME" to "/usr/lib/jvm/java-21-openjdk-amd64"))
        }.start()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
        try {
            while (true) {
                if (Files.size(output) > 8192) throw UnknownCommandAck("OUTPUT_LIMIT")
                if (child.waitFor(100,TimeUnit.MILLISECONDS)) break
                if (System.nanoTime() >= deadline) throw UnknownCommandAck("TIMEOUT")
            }
            FileChannel.open(output,setOf(READ,NOFOLLOW_LINKS)).use { it.force(true) }
            val bytes = Files.newInputStream(output,NOFOLLOW_LINKS).use { it.readNBytes(8193) }
            if (bytes.size > 8192) throw UnknownCommandAck("OUTPUT_LIMIT")
            return child.exitValue() to bytes
        } catch (failure: Exception) {
            if (child.isAlive) {
                child.destroy()
                try {
                    if (!child.waitFor(1,TimeUnit.SECONDS)) {
                        child.destroyForcibly(); child.waitFor(1,TimeUnit.SECONDS)
                    }
                } catch (interrupted: InterruptedException) {
                    child.destroyForcibly(); Thread.currentThread().interrupt()
                }
            }
            if (failure is InterruptedException) Thread.currentThread().interrupt()
            throw failure
        }
    }
    private fun show(root: Path, unit: String, property: String): String {
        require(property in setOf("LoadState","FragmentPath","DropInPaths","NeedDaemonReload",
            "User","ActiveState","Result","InvocationID"))
        val (code, output) = command(root,
            listOf("/usr/bin/systemctl","show",unit,"-p",property,"--value"),30)
        require(code == 0)
        return output.decodeToString(throwOnInvalidSequence = true).trim()
    }
    fun guard(fixtureId: String, bindingSha256: String): QualificationBackupScheduleFaultResult {
        val binding = read(fixtureId,bindingSha256)
        PinnedBackupController.verify(binding.controllerSha256)
        val root = root(fixtureId)
        require(!Files.exists(root.resolve("result.json"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("failure.alert"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("slots"),NOFOLLOW_LINKS)) { "Prior fault or slot forbids replay" }
        val original = ReleasePrivateFiles.read(root.resolve("inventory.json"),1048576)
        val observed = ReleaseLocks.sha256(original)
        require(observed != binding.inventorySha256) { "Fault not present" }
        val failure = runCatching {
            GenerationBackupSchedule.requirePinnedInventory(binding.inventorySha256,original)
        }.exceptionOrNull()
        require(failure is IllegalArgumentException && failure.message == "Scheduled inventory changed") {
            "Unrelated guard failure"
        }
        val intent = ReleasePrivateFiles.read(root.resolve("intent.json"),4096)
        val declared = json.decodeFromString<QualificationBackupScheduleFaultResult>(intent.decodeToString(throwOnInvalidSequence = true))
        require(declared.schemaVersion == 1 && declared.status == "INVENTORY_SHA_MISMATCH" &&
            declared.fixtureId == fixtureId && declared.bindingSha256 == bindingSha256 &&
            declared.expectedSha256 == binding.inventorySha256 && declared.observedSha256 == observed &&
            declared.beforeSha256 == binding.inventorySha256)
        ReleasePrivateFiles.save(root.resolve("result.json"),json.encodeToString(declared).encodeToByteArray())
        return declared
    }
    fun alert(fixtureId: String, bindingSha256: String): ActivationInput {
        val binding = read(fixtureId,bindingSha256)
        PinnedBackupController.verify(binding.controllerSha256)
        val root = root(fixtureId)
        val bytes = ReleasePrivateFiles.read(root.resolve("result.json"),4096)
        val result = json.decodeFromString<QualificationBackupScheduleFaultResult>(bytes.decodeToString(throwOnInvalidSequence = true))
        require(result.status == "INVENTORY_SHA_MISMATCH" && result.fixtureId == fixtureId &&
            result.bindingSha256 == bindingSha256 && result.expectedSha256 == binding.inventorySha256 &&
            result.observedSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("inventory.json"),1048576)) &&
            !Files.exists(root.resolve("slots"),NOFOLLOW_LINKS))
        val path = root.resolve("failure.alert")
        ReleasePrivateFiles.save(path,bindingSha256.encodeToByteArray())
        return ActivationInput(path.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(path,128)))
    }
}
