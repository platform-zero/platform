package net.datamancy.platform

import java.security.MessageDigest
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull

class QualificationCaseControllerTest {
    private val suite = "0123456789abcdef01234567"
    private val first = "case-00000000-0000-0000-0000-000000000001"
    private val second = "case-00000000-0000-0000-0000-000000000002"
    private fun independentId(id: String, suffix: String = ""): String {
        val digest = MessageDigest.getInstance("SHA-256").digest((suite + id + suffix).encodeToByteArray())
        return "r-${digest.joinToString("") { "%02x".format(it) }.take(12)}"
    }

    @Test fun `distinct fixed bridge operation IDs bind each case and action`(): Unit {
        assertEquals(independentId(first), qualificationCaseBridgeOperation(suite, first, "install"))
        assertEquals(independentId(first, "\nremove"), qualificationCaseBridgeOperation(suite, first, "remove"))
        assertEquals(independentId(second), qualificationCaseBridgeOperation(suite, second, "install"))
        assertNotEquals(qualificationCaseBridgeOperation(suite, first, "remove"),
            qualificationCaseBridgeOperation(suite, first, "install"))
        assertNotEquals(qualificationCaseBridgeOperation(suite, first, "install"),
            qualificationCaseBridgeOperation(suite, second, "install"))
        for (invalid in listOf("Case-${first.removePrefix("case-")}", "case-NOT-A-UUID", first.uppercase()))
            assertFailsWith<IllegalArgumentException> { qualificationCaseBridgeOperation(suite, invalid, "install") }
        assertFailsWith<IllegalArgumentException> { qualificationCaseBridgeOperation("xyz", first, "install") }
        assertFailsWith<IllegalArgumentException> { qualificationCaseBridgeOperation(suite, first, "retry") }
    }

    @Test fun `stopped managed source projection binds observed container to separate sealed lane identities`() {
        val sourceId = "q-111111111111"
        val targetId = "q-222222222222"
        val sourceLane = ManagedLaneSpec(ManagedLaneKind.WORKLANE,
            "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000003",
            "managed-source", "home", "home/workspace", 1024, 2048)
        val targetLane = sourceLane.copy(laneId = "00000000-0000-4000-8000-000000000002",
            session = "managed-target")
        val sourceHome = Path.of("/mnt/media/p0-v3/release-generations/$sourceId/managed/home")
        val targetHome = Path.of("/mnt/media/p0-v3/release-generations/$targetId/managed/home")
        val sourceManifest = "a".repeat(64)
        val targetManifest = "b".repeat(64)
        val stopped = "c".repeat(64)
        val receipt = "d".repeat(64)
        val readback = ManagedSourceLaneReadback(sourceId,sourceLane.laneId,
            "worklane-${sourceLane.session}-${sourceLane.laneId}",sourceHome.toString(),sourceManifest)
        val archive = ManagedLaneArchive("e".repeat(64), 2048, "f".repeat(64))
        val captured = ManagedLaneCaptureOracle(sourceId, sourceLane.laneId, sourceLane.session, sourceManifest,
            setOf("home", "workspace", "manifests", "transcripts").associateWith { archive })
        val capture = Json.encodeToString(ManagedLaneCaptureOracle.serializer(), captured).encodeToByteArray()
        val captureSha = ReleaseLocks.sha256(capture)
        fun project(value: ManagedSourceLaneReadback = readback, stop: String = stopped,
            original: ByteArray = capture, pin: String = captureSha, projected: ManagedLaneSpec = targetLane) =
            qualificationManagedSourceLaneDocument(value,sourceId,targetId,sourceLane,projected,
                sourceHome,targetHome,sourceManifest,targetManifest,stop,receipt,pin,original)
        val proof = project()
        assertEquals(setOf("schemaVersion","sourceGeneration","targetGeneration","sourceLaneId","sourceSession",
            "sourceContainerName","sourceManagedHome","sourceManifestSha256","sourceCaptureOracleSha256",
            "sourceWorkspaceArchiveSha256","sourceStoppedProofSha256","targetLaneId","targetManagedHome",
            "targetSession","targetManifestSha256","managedRestoreStartupReceiptSha256"),proof.keys)
        assertEquals("2", proof.getValue("schemaVersion").jsonPrimitive.content)
        assertEquals(sourceLane.session, proof.getValue("sourceSession").jsonPrimitive.content)
        assertEquals(targetLane.session, proof.getValue("targetSession").jsonPrimitive.content)
        assertEquals(archive.sha256, proof.getValue("sourceWorkspaceArchiveSha256").jsonPrimitive.content)
        assertFails { project(pin = "0".repeat(64)) }
        assertFails { project(projected = targetLane.copy(session = sourceLane.session)) }
        for (foreign in listOf(captured.copy(sourceSession = targetLane.session),
            captured.copy(sourceLaneId = targetLane.laneId), captured.copy(sourceGeneration = targetId),
            captured.copy(sourceManifestSha256 = targetManifest), captured.copy(archives = captured.archives - "workspace"),
            captured.copy(archives = captured.archives + ("workspace" to archive.copy(sha256 = "foreign"))))) {
            val bytes = Json.encodeToString(ManagedLaneCaptureOracle.serializer(), foreign).encodeToByteArray()
            assertFails { project(original = bytes, pin = ReleaseLocks.sha256(bytes)) }
        }
        assertEquals(sourceHome.toString(),proof.getValue("sourceManagedHome").jsonPrimitive.content)
        assertEquals(receipt,proof.getValue("managedRestoreStartupReceiptSha256").jsonPrimitive.content)
        for (foreign in listOf(readback.copy(sourceLaneId=targetLane.laneId),
            readback.copy(sourceContainerName="worklane-foreign"),
            readback.copy(sourceManagedHome=targetHome.toString()),
            readback.copy(sourceManifestSha256=targetManifest),
            readback.copy(sourceGeneration=targetId))) assertFails { project(foreign) }
        assertFails { project(stop="not-a-stopped-proof") }
        assertFails { qualificationManagedSourceLaneDocument(readback,sourceId,sourceId,
            sourceLane,targetLane,sourceHome,targetHome,sourceManifest,targetManifest,stopped,receipt,captureSha,capture) }
    }

    @Test fun `mail native output path is absolute while SOGo QClient output is case-local`(): Unit {
        val caseRoot = Files.createTempDirectory("mail-sogo-owner-projection-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val mail = Files.createDirectory(caseRoot.resolve("mailserver--workflow--headless--native"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val sogo = Files.createDirectory(caseRoot.resolve("sogo--workflow--headless--native"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        for (dir in listOf(mail,sogo)) Files.createDirectory(dir.resolve("owner-proofs"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val mailContext = QualificationMailSogoCaseInputs.mailInstall(mail)
        assertEquals(mail.resolve("owner-proofs/mail-original-oracle.json").toString(),
            mailContext.getValue("originalMailOracleFile").jsonPrimitive.content)
        val sogoContext = QualificationMailSogoCaseInputs.sogoInstall(sogo,ByteArray(4096) { 1 })
        assertEquals("/case/owner-proofs/sogo-original-oracle.json",
            sogoContext.getValue("originalSogoOracleFile").jsonPrimitive.content)
        assertEquals("/case/owner-proofs/sogo-original-attachment.bin",
            sogoContext.getValue("originalMailAttachmentFile").jsonPrimitive.content)
        // A pre-existing native oracle is not another CREATE_NEW opportunity.
        ReleasePrivateFiles.save(mail.resolve("owner-proofs/mail-original-oracle.json"),byteArrayOf(1))
        assertFailsWith<IllegalArgumentException> { QualificationMailSogoCaseInputs.mailInstall(mail) }
    }

    @Test fun `Office restored browser bridge excludes files-native and binds both selected hosts`(): Unit {
        val isolation = "a".repeat(64)
        val office = buildJsonObject {
            put("originalHost", "office.datamancy.net"); put("port", 443)
            put("address", "10.9.0.2"); put("isolationProofSha256", isolation)
        }
        val files = buildJsonObject {
            put("originalHost", "files.datamancy.net"); put("port", 443)
            put("address", "10.9.0.2"); put("isolationProofSha256", isolation)
        }
        val pair: Map<String,JsonElement> = mapOf("bridge" to office,
            "bridges" to JsonObject(mapOf("files.datamancy.net" to files)))
        val leaves = setOf("office.datamancy.net", "files.datamancy.net",
            "files-native.datamancy.net").associateWith { "b".repeat(64) }
        assertEquals(pair, qualificationOfficeBrowserBridgeProjection(pair,isolation,leaves))
        assertEquals(setOf("files.datamancy.net"), pair.getValue("bridges").jsonObject.keys)
        val foreign = pair + ("bridges" to JsonObject(mapOf("files.datamancy.net" to files,
            "files-native.datamancy.net" to files)))
        assertFailsWith<IllegalArgumentException> {
            qualificationOfficeBrowserBridgeProjection(foreign,isolation,leaves)
        }
        assertFailsWith<IllegalArgumentException> {
            qualificationOfficeBrowserBridgeProjection(pair,"c".repeat(64),leaves)
        }
        assertFailsWith<IllegalArgumentException> {
            qualificationOfficeBrowserBridgeProjection(pair,isolation,leaves - "files-native.datamancy.net")
        }
    }

    @Test fun `Files native producer CA retains scoped client path and host native path without browser bridge`(): Unit {
        val dir = Files.createTempDirectory("office-native-projection-")
        val proofs = Files.createDirectory(dir.resolve("owner-proofs"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val file = proofs.resolve("files-native-api-ca.pem")
        val bytes = "unit-only-singleton-native-ca".encodeToByteArray()
        ReleasePrivateFiles.save(file,bytes)
        try {
            val generation = "q-111111111111"
            val bundle = "a".repeat(64)
            val isolation = "b".repeat(64)
            val leaf = "c".repeat(64)
            val ca = ReleaseLocks.sha256(bytes)
            val api = buildJsonObject {
                put("originalHost","files-native.datamancy.net"); put("port",443)
                put("address","10.9.0.2"); put("caFile","/case/owner-proofs/files-native-api-ca.pem")
                put("caSha256",ca); put("leafSha256",leaf); put("generationId",generation)
                put("bundleSha256",bundle); put("isolationProofSha256",isolation)
            }
            val projection = QualificationOfficeInputs(mapOf("nativeApi" to api),
                listOf(ActivationInput(file.toString(),ca)))
            val client = qualificationFilesNativeCaseProjection(projection,dir,generation,bundle,
                isolation,leaf,QualificationExecutionMode.QCLIENT_RUNNER).getValue("nativeApi").jsonObject
            assertEquals("/case/owner-proofs/files-native-api-ca.pem",client.getValue("caFile").jsonPrimitive.content)
            val host = qualificationFilesNativeCaseProjection(projection,dir,generation,bundle,
                isolation,leaf,QualificationExecutionMode.HOST_NATIVE).getValue("nativeApi").jsonObject
            assertEquals(file.toString(),host.getValue("caFile").jsonPrimitive.content)
            assertEquals(client - "caFile",host - "caFile")
            assertFailsWith<IllegalArgumentException> {
                qualificationFilesNativeCaseProjection(projection,dir,generation,bundle,
                    isolation,"d".repeat(64),QualificationExecutionMode.QCLIENT_RUNNER)
            }
            assertFailsWith<IllegalArgumentException> {
                qualificationFilesNativeCaseProjection(projection,dir,generation,bundle,
                    "d".repeat(64),leaf,QualificationExecutionMode.QCLIENT_RUNNER)
            }
            assertFailsWith<IllegalArgumentException> {
                qualificationFilesNativeCaseProjection(QualificationOfficeInputs(mapOf("nativeApi" to api),
                    listOf(ActivationInput(file.toString(),"d".repeat(64)))),dir,generation,bundle,
                    isolation,leaf,QualificationExecutionMode.QCLIENT_RUNNER)
            }
        } finally {
            Files.deleteIfExists(file); Files.deleteIfExists(proofs); Files.deleteIfExists(dir)
        }
    }

    @Test fun `teardown cannot move from retained owner thread`(): Unit {
        val driver = QualificationCaseSafetyDriver()
        val failure = AtomicReference<Throwable?>()
        val outside = Thread {
            try { driver.close(false, false, stop = { error("no stop") }, remove = { error("no bridge") }) }
            catch (error: Throwable) { failure.set(error) }
        }
        outside.start(); outside.join()
        assertEquals(IllegalStateException::class, failure.get()?.let { it::class })
        assertEquals(null to null, driver.close(false, false,
            stop = { error("no stop") }, remove = { error("no bridge") }))
    }

    @Test fun `two cases close client before the original bridge with no duplicate teardown`(): Unit {
        val events = mutableListOf<String>()
        for (invocation in listOf(first, second)) {
            val driver = QualificationCaseSafetyDriver()
            val fence = ActivationInput("/protected/$invocation/fenced.json", "a".repeat(64))
            val removal = ActivationInput("/protected/$invocation/removed.json", "b".repeat(64))
            val closed = driver.close(true, true,
                stop = { events += "$invocation:stop"; fence to true },
                remove = { actual ->
                    assertEquals(fence, actual)
                    events += "$invocation:remove"
                    removal to true
                })
            assertEquals(fence to removal, closed)
            assertFailsWith<IllegalStateException> { driver.close(true, true,
                stop = { error("replayed stop") }, remove = { error("replayed bridge") }) }
        }
        assertEquals(listOf("$first:stop", "$first:remove", "$second:stop", "$second:remove"), events)
    }

    @Test fun `unknown client stop cannot issue bridge removal or authorize next source effect`(): Unit {
        val events = mutableListOf<String>()
        val driver = QualificationCaseSafetyDriver()
        assertFailsWith<IllegalArgumentException> {
            driver.close(true, true, stop = { events += "unknown stop"; null to false },
                remove = { events += "forbidden remove"; null to true })
        }
        assertEquals(listOf("unknown stop"), events)
        assertFailsWith<IllegalStateException> {
            driver.close(true, true, stop = { events += "replayed stop"; null to true },
                remove = { events += "replayed remove"; null to true })
        }
        assertEquals(listOf("unknown stop"), events)
    }

    @Test fun `lost start acknowledgement adopts original identity without a second start`(): Unit {
        val events = mutableListOf<String>()
        val identity = ActivationInput("/protected/original/fenced.json", "d".repeat(64))
        val removal = ActivationInput("/protected/original/removed.json", "e".repeat(64))
        val closed = QualificationCaseSafetyDriver().close(true, true,
            stop = { events += "observe original intent and CID, then stop"; identity to true },
            remove = { observed -> assertEquals(identity, observed); events += "remove original bridge"; removal to true })
        assertEquals(identity to removal, closed)
        assertEquals(listOf("observe original intent and CID, then stop", "remove original bridge"), events)
    }

    @Test fun `unknown original removal CAS cannot be retried with a new operation`(): Unit {
        val driver = QualificationCaseSafetyDriver()
        val fence = ActivationInput("/protected/original/fenced.json", "d".repeat(64))
        val events = mutableListOf<String>()
        assertFailsWith<IllegalArgumentException> {
            driver.close(true, true,
                stop = { events += "fence original client"; fence to true },
                remove = { assertEquals(fence, it); events += "observe uncertain removal"; null to false })
        }
        assertEquals(listOf("fence original client", "observe uncertain removal"), events)
        assertFailsWith<IllegalStateException> { driver.close(false, true,
            stop = { error("unexpected second stop") }, remove = { events += "second CAS"; null to true }) }
        assertEquals(listOf("fence original client", "observe uncertain removal"), events)
    }

    @Test fun `backup fault fixture projection is owner issued and distinct from selected enrollment`() {
        val generation = Path.of("/private/release-generations/q-111111111111")
        val invocation = "case-12345678-1234-1234-1234-123456789abc"
        val bundle = "a".repeat(64)
        val id = QualificationBackupScheduleFault.fixtureId(generation.fileName.toString(),invocation,bundle)
        val issued = ActivationInput(QualificationBackupScheduleFault.root(id)
            .resolve("binding.json").toString(),"b".repeat(64))
        val empty = kotlinx.serialization.json.buildJsonObject {}
        val projected = qualificationBackupFaultProjection(generation,invocation,bundle,issued,empty)
        assertEquals(id,projected.getValue("faultFixtureId").jsonPrimitive.content)
        assertNotEquals(generation.resolve("backup-schedule/binding.json").toString(),issued.path)
        assertFails { qualificationBackupFaultProjection(generation,invocation,bundle,
            issued.copy(path=generation.resolve("backup-schedule/binding.json").toString()),empty) }
        assertFails { qualificationBackupFaultProjection(generation,invocation,bundle,issued,
            kotlinx.serialization.json.buildJsonObject { put("faultFixtureId",id) }) }
    }

    @Test fun `backup owner completion binds case identity and distinct real systemd invocations`() {
        val generation = "q-111111111111"
        val invocation = "case-12345678-1234-1234-1234-123456789abc"
        val bundle = "a".repeat(64)
        val fixture = QualificationBackupScheduleFault.fixtureId(generation,invocation,bundle)
        val expected = "b".repeat(64)
        val root = QualificationBackupScheduleFault.root(fixture)
        val pin = ActivationInput(root.resolve("owner-result.json").toString(),"c".repeat(64))
        val receipt = QualificationBackupFaultOwnerResult(fixtureId=fixture,bindingSha256=expected,
            generation=generation,bundleSha256=bundle,invocationId=invocation,
            controllerSha256="d".repeat(64),startIntentSha256="e".repeat(64),
            guardUnit="guard",alertUnit="alert",guardTemplateSha256="f".repeat(64),
            alertTemplateSha256="0".repeat(64),guardInvocationId="1".repeat(32),
            alertInvocationId="2".repeat(32),guardResultSha256="3".repeat(64),
            alertSha256="4".repeat(64))
        qualificationBackupFaultOwnerLink(receipt,pin,fixture,expected,generation,bundle,invocation)
        assertFails { qualificationBackupFaultOwnerLink(receipt.copy(alertInvocationId=receipt.guardInvocationId),
            pin,fixture,expected,generation,bundle,invocation) }
        assertFails { qualificationBackupFaultOwnerLink(receipt.copy(slotCount=1),
            pin,fixture,expected,generation,bundle,invocation) }
        assertFails { qualificationBackupFaultOwnerLink(receipt,
            pin.copy(path="/source-host/owner-result.json"),fixture,expected,generation,bundle,invocation) }
    }

    @Test fun `LiveKit room proof projection binds original room and forbids caller authority`() {
        val dir = Path.of("/private/cases/livekit--workflow--web--browser")
        val invocation = "case-12345678-1234-1234-1234-123456789abc"
        val localIntent = qualificationLiveKitPrepareIntent(invocation,"RESTORE",
            "q-111111111111","q-222222222222","!Original123:matrix.datamancy.net","c".repeat(64))
        assertEquals(setOf("schemaVersion","action","invocationId","phase","sourceGenerationId",
            "targetGenerationId","roomId","selectedManifestSha256"),localIntent.keys)
        assertEquals("PREPARE_ORIGINAL_ROOM",localIntent.getValue("action").jsonPrimitive.content)
        assertEquals("c".repeat(64),localIntent.getValue("selectedManifestSha256").jsonPrimitive.content)
        assertFails { qualificationLiveKitPrepareIntent(invocation,"RESTORE",
            "q-111111111111","q-222222222222","!Original123:matrix.datamancy.net","bad") }
        val result = kotlinx.serialization.json.buildJsonObject {
            put("schemaVersion",1); put("invocationId","case-12345678-1234-1234-1234-123456789abc")
            put("phase","RESTORE"); put("sourceGenerationId","q-111111111111")
            put("targetGenerationId","q-222222222222")
            put("roomId","!Original123:matrix.datamancy.net")
            put("sourceBundleSha256","a".repeat(64)); put("releaseCandidateSha256","b".repeat(64))
            put("selectedManifestSha256","c".repeat(64)); put("selectedLivekitContainerId","native-container")
            put("ownerOriginalReceiptSha256","d".repeat(64)); put("readerOriginalReceiptSha256","e".repeat(64))
            put("ownerIntentSha256","f".repeat(64)); put("roomCreated",false)
            put("invalidTokenDenied",true); put("nativeRoomReadback",true); put("ownerEffectFenced",true)
        }
        val localPin = ActivationInput(dir.resolve("owner-proofs/livekit-room-prepare.intent.json").toString(),
            "1".repeat(64))
        val nativePin = ActivationInput(dir.resolve("owner-proofs/livekit-room.intent.json").toString(),
            "f".repeat(64))
        val nativeIntent = kotlinx.serialization.json.buildJsonObject {
            put("schemaVersion",1)
            for (field in listOf("invocationId","phase","sourceGenerationId","targetGenerationId",
                "sourceBundleSha256","releaseCandidateSha256","selectedManifestSha256","roomId",
                "selectedLivekitContainerId","ownerOriginalReceiptSha256","readerOriginalReceiptSha256"))
                put(field,result.getValue(field))
            put("localPrepareIntentSha256",localPin.sha256)
        }
        qualificationLiveKitRoomIntentLink(localPin,nativePin,nativeIntent,result)
        assertFails { qualificationLiveKitRoomIntentLink(localPin.copy(sha256="2".repeat(64)),
            nativePin,nativeIntent,result) }
        assertFails { qualificationLiveKitRoomIntentLink(localPin,nativePin.copy(sha256="3".repeat(64)),
            nativeIntent,result) }
        assertFails { qualificationLiveKitRoomIntentLink(localPin,nativePin,
            kotlinx.serialization.json.JsonObject(nativeIntent + ("roomId" to
                kotlinx.serialization.json.JsonPrimitive("!Foreign123:matrix.datamancy.net"))),result) }
        val projected = qualificationLiveKitRoomProjection(dir,kotlinx.serialization.json.buildJsonObject {},
            result,"a".repeat(64),"WEB","RESTORE","q-222222222222","q-111111111111",
            "!Original123:matrix.datamancy.net","case-12345678-1234-1234-1234-123456789abc")
        assertEquals("/case/owner-proofs/livekit-room.result.json",
            projected.getValue("originalRtcRoomProofFile").jsonPrimitive.content)
        assertFails { qualificationLiveKitRoomProjection(dir,kotlinx.serialization.json.buildJsonObject {},
            result,"a".repeat(64),"WEB","RESTORE","q-222222222222","q-111111111111",
            "!Wrong123:matrix.datamancy.net","case-12345678-1234-1234-1234-123456789abc") }
        assertFails { qualificationLiveKitRoomProjection(dir,kotlinx.serialization.json.buildJsonObject {
            put("originalRtcRoomProofFile","/tmp/caller.json")
        }, result,"a".repeat(64),"WEB","RESTORE","q-222222222222","q-111111111111",
            "!Original123:matrix.datamancy.net","case-12345678-1234-1234-1234-123456789abc") }
        val host = qualificationLiveKitRoomProjection(dir,kotlinx.serialization.json.buildJsonObject {},
            result,"a".repeat(64),"HEADLESS","RESTORE","q-222222222222","q-111111111111",
            "!Original123:matrix.datamancy.net","case-12345678-1234-1234-1234-123456789abc")
        assertEquals(dir.resolve("owner-proofs/livekit-room.result.json").toString(),
            host.getValue("originalRtcRoomProofFile").jsonPrimitive.content)
    }

    @Test fun `Matrix original media key projection refuses caller or foreign path`() {
        val root = Path.of("/private/release-generations/q-123456789abc")
        val expected = root.resolve("matrix/original-client/media-key.hex").toString()
        val owner = ActivationInput(expected, "a".repeat(64))
        assertEquals(mapOf("originalClientMediaKeyFile" to kotlinx.serialization.json.JsonPrimitive(expected)),
            qualificationMatrixInstallKeyProjection(root, null, owner))
        assertEquals(mapOf("originalClientMediaKeyFile" to kotlinx.serialization.json.JsonPrimitive(expected)),
            qualificationMatrixInstallKeyProjection(root, kotlinx.serialization.json.JsonPrimitive(expected), owner))
        assertFails { qualificationMatrixInstallKeyProjection(root,
            kotlinx.serialization.json.JsonPrimitive("/source-host/media-key.hex"), owner) }
        assertFails { qualificationMatrixInstallKeyProjection(root, null,
            ActivationInput("/source-host/media-key.hex", "a".repeat(64))) }
        assertFails { qualificationMatrixInstallKeyProjection(root, null,
            ActivationInput(expected, "NOT_A_SHA")) }
    }

    @Test fun `host RSS bridge has no synthetic client fence and still removes its own bridge`(): Unit {
        val driver = QualificationCaseSafetyDriver()
        val removal = ActivationInput("/protected/host/removal.json", "c".repeat(64))
        val (client, bridge) = driver.close(false, true,
            stop = { error("Host case has no QClient") }, remove = { observed ->
                assertNull(observed)
                removal to true
            })
        assertNull(client)
        assertEquals(removal, bridge)
    }
}
