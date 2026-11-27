package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import kotlin.test.*

/** Cross-language source test. No endpoint, executable, login, restore or service is ever run. */
class QualificationNativeBaoCaseInputsTest {
    @TempDir lateinit var temp: Path
    private val project = QualificationNativeBaoCaseInputs
    private val acceptance = Path.of("../acceptance").toRealPath()
    private val json = Json { encodeDefaults = true }
    private val dirMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val source = "q-000000000001"
    private val target = "q-000000000002"
    private val fingerprint = "a".repeat(64)
    private val issuer = "b".repeat(64)
    private val sourceBundle = "c".repeat(64)
    private val leaf = "d".repeat(64)
    private val snapshot = KopiaSnapshotReceipt(id = "cap-000000000001", generation = source, bundleSha256 = sourceBundle,
        snapshotId = "b".repeat(32), rootObjectId = "c".repeat(20), manifestSha256 = "e".repeat(64), files = 1,
        plaintextBytes = 64, image = "localhost/kopia@sha256:${"f".repeat(64)}", imageId = "a".repeat(64))
    private val definitions: List<JsonObject> by lazy { json.parseToJsonElement(Files.readString(
        acceptance.resolve("cases/manifest.json"))).jsonObject.getValue("cases").jsonArray.map { it.jsonObject } }

    private fun dir(path: Path): Path = Files.createDirectory(path, dirMode)
    private fun bytes(path: Path, raw: ByteArray): String {
        ReleasePrivateFiles.save(path, raw)
        return ReleaseLocks.sha256(raw)
    }
    private fun <T: JsonElement> write(path: Path, obj: T) = bytes(path, obj.toString().encodeToByteArray())
    private fun executable(path: Path): String {
        val digest = bytes(path, "offline inert tool fixture\n".encodeToByteArray())
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
        return digest
    }
    private fun actualDefinition(web: Boolean) = definitions.single {
        it["serviceId"] == JsonPrimitive("keykeeper") && it["surface"] == JsonPrimitive(if (web) "WEB" else "HEADLESS")
    }
    private fun selection(web: Boolean) = requireNotNull(project.select(actualDefinition(web),
        if (web) QualificationExecutionMode.QCLIENT_RUNNER else QualificationExecutionMode.HOST_NATIVE))

    private inner class Fixture(val web: Boolean, val restore: Boolean) {
        val selected = selection(web)
        val root = dir(temp.resolve(target))
        val case = dir(temp.resolve(selected.key))
        val custody = dir(dir(root.resolve("qualification-native-bao")).resolve(selected.key))
        val browser = temp.resolve("chromium")
        val ca = "configured CA placeholder used only by offline admission".encodeToByteArray()
        val phase = if (restore) "RESTORE" else "INSTALL"
        val kind = if (web) "ui" else "cli"
        val targetBundle = buildJsonObject {
            put("request", buildJsonObject {
                put("id", target)
                if (restore) put("recoveredBaoOriginal", buildJsonObject { put("sha256", issuer) })
            })
            put("members", buildJsonArray { add(buildJsonObject {
                put("runtimeFingerprint", fingerprint); put("spec", buildJsonObject {
                    put("name", "$target-v2"); put("networks", buildJsonArray { add("bao-web") })
                    put("fragmentBinding", buildJsonObject { put("recipe", NativeBaoPrincipalCandidate.RECIPE); put("phase", phase) })
                    put("processes", buildJsonArray { listOf("bao", "keycloak").forEach { process ->
                        add(buildJsonObject { put("id", process); put("oneShot", false) })
                    } })
                })
            }) })
            if (restore) put("recoverySourceKopia", json.encodeToJsonElement(KopiaSnapshotReceipt.serializer(), snapshot))
        }
        val bundleSha = write(root.resolve("bundle.json"), targetBundle)
        val owner = QualificationNativeBaoCaseInputs.OwnerInput(target, bundleSha, fingerprint, phase, ca, leaf)
        fun caller(name: String, subject: String, n: Int) = QualificationNativeBaoCaseInputs.Caller(subject, "20000000-0000-4000-8000-00000000000$n", name,
            bytes(custody.resolve("$name.password"), "offline-test-only-$n".encodeToByteArray()),
            write(custody.resolve("$name.totp.json"), buildJsonObject {
                put("seed", (if (n == 1) "A" else "B").repeat(24)); put("algorithm", "sha1")
            }))
        val receipt = QualificationNativeBaoCaseInputs.Custody(2, NativeBaoPrincipalCandidate.RECIPE, target, bundleSha,
            fingerprint, phase, selected.key, NativeBaoCandidate.ISSUER, NativeBaoCandidate.HUMAN_CLIENT,
            NativeBaoCandidate.HUMAN_MOUNT, NativeBaoPrincipalCandidate.LOGIN_ROLE, NativeBaoPrincipalCandidate.GROUP,
            "30000000-0000-4000-8000-000000000001",
            caller("member", "10000000-0000-4000-8000-000000000001", 1),
            caller("outsider", "10000000-0000-4000-8000-000000000002", 2),
            bytes(custody.resolve("observer.token"), "offline-observer-not-a-real-token".encodeToByteArray()), executable(browser),
            if (web) null else executable(custody.resolve("bao")))
        val oracle = buildJsonObject {
            put("schemaVersion", 2); put("generationId", source); put("sourceBundleSha256", sourceBundle)
            put("clusterId", "offline-test-cluster"); put("path", "demos/acceptance-$kind-${"a".repeat(24)}")
            put("version", 2); put("valueSha256", "b".repeat(64)); put("grantSha256", "c".repeat(64))
            put("identitySha256", "d".repeat(64))
            val identities = listOf(receipt.applicationGroupId, receipt.member.subject, receipt.member.entityId,
                receipt.outsider.subject, receipt.outsider.entityId)
            put("callersSha256", ReleaseLocks.sha256(JsonArray(identities.map(::JsonPrimitive)).toString().encodeToByteArray()))
        }
        val recovery = if (restore) QualificationNativeBaoCaseInputs.Recovery(snapshot, issuer, oracle, "$target-v2") else null
        val originalPaths = if (restore) dir(temp.resolve("original-case")) else null
        val sourceFields = originalPaths?.let {
            mapOf("sourceInvocation" to JsonPrimitive(it.resolve("intent.json").toString()),
                "sourceObservation" to JsonPrimitive(it.resolve("native-result.json").toString()))
        }.orEmpty()
        val caseFields = mapOf("serviceId" to JsonPrimitive("keykeeper"), "surface" to JsonPrimitive(selected.surface),
            "journey" to JsonPrimitive("workflow"), "variant" to JsonPrimitive(selected.variant))
        fun invocation(id: String, generation: String, ph: String, contextSha: String) = JsonObject(caseFields + buildJsonObject {
            put("invocationId", id); put("contextSha256", contextSha)
            put("binding", buildJsonObject { put("phase", ph); put("generationId", generation)
                put("candidate", "offline-test"); put("trialId", "offline-test") })
            put("requiredAssertions", actualDefinition(web).getValue(if (ph == "INSTALL") "assertions" else "restoreAssertions"))
        })

        fun newRestoreEvidence(ageTarget: String = target) {
            val proofRoot = dir(root.resolve("bao-custody"))
            val snapshotSha = KopiaGenerationStore.receiptHash(snapshot)
            val plan = BaoLocalAgeGrantPlan(source, target, snapshotSha,
                ActivationInput(root.parent.resolve(source).resolve("bao-custody/$source-original-init.age").toString(), "e".repeat(64)),
                "a".repeat(64), "b".repeat(64), "c".repeat(64), issuer)
            val planSha = bytes(proofRoot.resolve("$target-local-age-decrypt.intent.json"), json.encodeToString(plan).encodeToByteArray())
            val age = BaoLocalAgeDecryptResult(sourceGeneration = source, targetGeneration = ageTarget, snapshotSha256 = snapshotSha,
                encryptedArchiveSha256 = plan.ciphertext.sha256, originalInitSha256 = plan.originalInitSha256,
                decryptedOriginalInitSha256 = plan.originalInitSha256, localAgeIdentitySha256 = plan.localAgeIdentitySha256,
                recipientSha256 = plan.recipientSha256, originalIssuerResultSha256 = issuer)
            bytes(proofRoot.resolve("$target-local-age-decrypt.result.json"), json.encodeToString(age).encodeToByteArray())
            val start = QuadletMemberStart(bundleSha256 = bundleSha, member = "$target-v2", process = "bao",
                installedAuditSha256 = "b".repeat(64), containerId = "c".repeat(64), status = RuntimeStatus("bao", "running", null))
            val startSha = bytes(root.resolve("quadlet-member-$target-v2-bao.result.json"), json.encodeToString(start).encodeToByteArray())
            val unseal = BaoRestoredUnsealResult(target, bundleSha, issuer, planSha, start.containerId, startSha,
                ReleaseLocks.sha256(ca), leaf)
            bytes(proofRoot.resolve("$target-restore-unseal.result.json"), json.encodeToString(unseal).encodeToByteArray())
        }
        fun emit(record: QualificationNativeBaoCaseInputs.Custody = receipt): JsonObject {
            val pin = bytes(custody.resolve("caller-custody.result.json"), json.encodeToString(record).encodeToByteArray())
            return buildJsonObject { put(project.custodyField, pin) }
        }
        fun project(original: JsonObject = emit(), proposed: JsonObject = JsonObject(original + sourceFields),
            recoveryInputs: QualificationNativeBaoCaseInputs.Recovery? = recovery): JsonObject =
            QualificationNativeBaoCaseInputs.project(selected, owner, root, case, original, proposed, recoveryInputs,
                browser, caseView = case) // temporary case root models /case without a mount

        fun parityContext(changedEntity: Boolean = false, extraAuthority: Boolean = false,
            admission: String? = null): Pair<JsonObject, Path> {
            val parity = dir(temp.resolve(project.parityKey))
            val inputs = dir(root.resolve("qualification-native-bao").resolve(project.parityKey))
            fun fixtureFile(name: String) = bytes(inputs.resolve(name), "offline-inert-$name".encodeToByteArray())
            val assignment = if (!restore || extraAuthority) fixtureFile("assignment.token") else null
            val state = QualificationNativeBaoCaseInputs.ParityCustody(2, NativeBaoPrincipalCandidate.RECIPE, project.parityProfile,
                target, bundleSha, fingerprint, phase, receipt.applicationGroupId,
                receipt.member.copy(passwordSha256 = fixtureFile("oidc.password"), totpSha256 = fixtureFile("oidc.totp.json")),
                QualificationNativeBaoCaseInputs.JwtCaller(receipt.outsider.subject,
                    if (changedEntity) receipt.member.entityId else receipt.outsider.entityId, fixtureFile("jwt.client-secret")),
                fixtureFile("control.client-secret"), fixtureFile("observer.token"), assignment,
                fixtureFile("keycloak-ca.pem"), leaf, receipt.browserSha256)
            val digest = bytes(inputs.resolve("parity-custody.result.json"), json.encodeToString(state).encodeToByteArray())
            val original = buildJsonObject { put(project.parityCustodyField, digest) }
            val authorized = if (admission != null) {
                val setup = BaoPrincipalSetupResult(target = BaoInfraTarget(source, sourceBundle, "$source-v2",
                    fingerprint, fingerprint, fingerprint, "192.0.2.1", fingerprint, leaf), reviewSha256 = fingerprint,
                    observedSha256 = fingerprint, realmSha256 = fingerprint, issuerCaSha256 = state.keycloakCaSha256,
                    appGroupId = state.groupId, links = 2)
                val oidc = QualificationNativeBaoCaseInputs.PrincipalReadback(state.oidc.subject, state.oidc.entityId,
                    "10000000-1000-1000-1000-111111111111", "auth_oidc_12345678")
                val jwt = QualificationNativeBaoCaseInputs.PrincipalReadback(state.jwt.subject,
                    if (admission == "foreign-actor") state.oidc.entityId else state.jwt.entityId,
                    "10000000-1000-1000-1000-222222222222", "auth_jwt_12345678")
                val logins = listOf(oidc, jwt).mapIndexed { i, actor ->
                    QualificationNativeBaoCaseInputs.LoginEvidence("10000000-1000-1000-1000-30000000000$i", actor)
                }
                val grantRequest = "10000000-1000-1000-1000-400000000000"
                val authentication = QualificationNativeBaoCaseInputs.AuthenticationEvidence(NativeBaoCandidate.ISSUER,
                    NativeBaoPrincipalCandidate.LOGIN_ROLE, NativeBaoPrincipalCandidate.SESSION,
                    NativeBaoPrincipalCandidate.SESSION_SECONDS, logins)
                val grants = QualificationNativeBaoCaseInputs.GrantEvidence(grantRequest, state.groupId,
                    NativeBaoPrincipalCandidate.POLICY, listOf(oidc.entityId, jwt.entityId))
                val audit = QualificationNativeBaoCaseInputs.AuditEvidence("private/", false,
                    if (admission == "uncorrelated-audit") logins.dropLast(1) else logins, grantRequest)
                val reads = mapOf("authentication" to json.encodeToString(authentication),
                    "role-grant" to json.encodeToString(grants), "native-audit" to json.encodeToString(audit)).map { (name, data) ->
                    val path = inputs.resolve("$name.readback.json")
                    val pin = bytes(path, data.encodeToByteArray())
                    if (admission == "missing-$name") Files.delete(path)
                    if (admission == "changed-$name") Files.writeString(path, "{}")
                    pin
                }
                val gate = QualificationNativeBaoCaseInputs.Admission(2, NativeBaoPrincipalCandidate.RECIPE,
                    target, bundleSha, fingerprint, phase, project.parityKey, digest, setup.observedSha256, state.groupId,
                    oidc, jwt, null, reads[0], reads[1], reads[2])
                val gatePin = bytes(inputs.resolve("principal-admission.result.json"), json.encodeToString(gate).encodeToByteArray())
                project.admit(owner, root, project.parityKey, JsonObject(original +
                    (project.admissionField to JsonPrimitive(gatePin))), setup)
            } else original
            val parityRecovery = recovery?.copy(originalOracle = buildJsonObject {
                put("schemaVersion", 2); put("generationId", source); put("sourceBundleSha256", sourceBundle)
                put("profile", project.parityProfile); put("groupId", receipt.applicationGroupId)
                put("oidcEntityId", receipt.member.entityId); put("jwtEntityId", receipt.outsider.entityId)
                put("record", "demos/authorization-${"a".repeat(24)}"); put("valueSha256", fingerprint)
                put("actorPolicySha256", fingerprint); put("clusterId", "offline-original-cluster")
            })
            return project.projectParity(owner, root, parity, authorized, JsonObject(authorized + sourceFields), parityRecovery, browser) to parity
        }

        fun pythonReader(context: JsonObject) {
            val contextSha = write(case.resolve("context.json"), context)
            val inv = invocation("case-offline-target", target, phase, contextSha)
            val intentSha = write(case.resolve("intent.json"), inv)
            val proofs = dir(case.resolve("owner-proofs"))
            fun proof(name: String, data: JsonObject) = buildJsonObject {
                put("path", "owner-proofs/$name.json"); put("sha256", write(proofs.resolve("$name.json"), data))
            }
            val ingress = if (web) proof("ingress-intent", buildJsonObject { put("scope", "offline fixture") }) else JsonNull
            val stopped = if (restore) proof("source-stopped", buildJsonObject {
                put("schemaVersion", 2); put("snapshotSha256", KopiaGenerationStore.receiptHash(snapshot))
                put("fences", buildJsonArray { add("offline fixture") }); put("source", buildJsonObject {
                    put("id", source); put("bundleSha256", sourceBundle)
                }); put("target", buildJsonObject { put("id", target); put("bundleSha256", bundleSha) })
            }) else JsonNull
            val readiness = if (restore) proof("private-readiness", buildJsonObject {
                put("name", "$target-v2"); put("fingerprint", fingerprint); put("maintenanceId", JsonNull)
                put("statuses", buildJsonArray { listOf("bao", "keycloak").forEach { process ->
                    add(buildJsonObject { put("id", process); put("state", "running") })
                } })
            }) else JsonNull
            write(case.resolve("qualification-case-gate.json"), buildJsonObject {
                put("schemaVersion", 2); put("invocationId", "case-offline-target"); put("caseIntentSha256", intentSha)
                put("contextSha256", contextSha); put("mode", selected.mode.name)
                put("client", if (web) buildJsonObject { put("scope", "offline fixture") } else JsonNull)
                put("ingress", ingress); put("sourceStopped", stopped); put("privateReadiness", readiness)
            })
            if (originalPaths != null) {
                val old = invocation("case-offline-source", source, "INSTALL", "a".repeat(64))
                write(originalPaths.resolve("intent.json"), old)
                val oracleSha = write(originalPaths.resolve("oracle.json"), oracle)
                write(originalPaths.resolve("native-result.json"), JsonObject(caseFields + buildJsonObject {
                    put("schemaVersion", 2); put("invocationId", "case-offline-source"); put("generationId", source); put("phase", "INSTALL")
                    put("artifacts", buildJsonObject { put("oracle.json", oracleSha) })
                    put("assertions", buildJsonObject { old.getValue("requiredAssertions").jsonArray.forEach { put(it.jsonPrimitive.content, true) } })
                }))
            }
            val proc = ProcessBuilder("/usr/bin/python3", "-B", "-c", PYTHON, acceptance.toString(), case.toString(), selected.url)
                .redirectError(ProcessBuilder.Redirect.DISCARD).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
            try {
                assertTrue(proc.waitFor(10, TimeUnit.SECONDS), "offline reader timed out")
                assertEquals(0, proc.exitValue(), "real dispatcher/reader refused the scoped wire context")
            } finally { if (proc.isAlive) proc.destroyForcibly().waitFor() }
        }
    }

    @Test fun cliInstall() { Fixture(web = false, restore = false).apply { pythonReader(project()) } }
    @Test fun uiInstall() { Fixture(web = true, restore = false).apply { pythonReader(project()) } }
    @Test fun cliRestore() { Fixture(web = false, restore = true).apply { newRestoreEvidence(); pythonReader(project()) } }
    @Test fun uiRestore() { Fixture(web = true, restore = true).apply { newRestoreEvidence(); pythonReader(project()) } }

    @Test fun parityInstallUsesOnlyFixedScopedInputs() {
        Fixture(false, false).apply {
            val (context, parity) = parityContext(admission = "all-readbacks")
            assertEquals(setOf("fixture", "bundle", "endpoint", "browserTool"), context.keys)
            val fixture = json.parseToJsonElement(Files.readString(parity.resolve("native-bao-inputs/principal-fixture.json"))).jsonObject
            assertEquals(JsonPrimitive(project.parityProfile), fixture["profile"])
            assertEquals(receipt.member.entityId, fixture.getValue("oidc").jsonObject.getValue("entityId").jsonPrimitive.content)
            assertTrue(fixture.getValue("assignmentToken").jsonObject.getValue("path").jsonPrimitive.content.endsWith("/assignment.token"))
            assertFalse(fixture.toString().contains("offline-inert"))
        }
    }
    @Test fun parityRestoreSuppliesNoAssignmentAuthority() {
        Fixture(false, true).apply {
            newRestoreEvidence()
            val (context, parity) = parityContext(admission = "all-readbacks")
            assertTrue(context.keys.containsAll(listOf("sourceInvocation", "sourceObservation", "recovery")))
            val fixture = json.parseToJsonElement(Files.readString(parity.resolve("native-bao-inputs/principal-fixture.json"))).jsonObject
            assertFalse("assignmentToken" in fixture)
        }
    }
    private fun refusedParityAdmission(fault: String) = Fixture(false, false).apply {
        assertFails(fault) { parityContext(admission = fault) }
        assertFalse(Files.exists(temp.resolve(project.parityKey).resolve("native-bao-inputs")))
    }.let { Unit }
    @Test fun parityAdmissionRequiresAuthenticationEvidence() = refusedParityAdmission("missing-authentication")
    @Test fun parityAdmissionRequiresRoleGrantEvidence() = refusedParityAdmission("missing-role-grant")
    @Test fun parityAdmissionRequiresNativeAuditEvidence() = refusedParityAdmission("missing-native-audit")
    @Test fun parityAdmissionRejectsChangedAuditEvidence() = refusedParityAdmission("changed-native-audit")
    @Test fun parityAdmissionRejectsUncorrelatedAuditEvidence() = refusedParityAdmission("uncorrelated-audit")
    @Test fun parityAdmissionRejectsForeignActorEvidence() = refusedParityAdmission("foreign-actor")
    @Test fun parityCannotMergeActors() { Fixture(false, false).apply { assertFails { parityContext(changedEntity = true) } } }
    @Test fun parityRejectsWriterOnRestore() { Fixture(false, true).apply { assertFails { parityContext(extraAuthority = true) } } }
    @Test fun parityExactSelectorRejectsHistoricalAndWrongMode() {
        val old = definitions.single { it["serviceId"] == JsonPrimitive("human-agent-authorization") }
        assertFalse(project.selectParity(old, QualificationExecutionMode.HOST_NATIVE))
        val current = JsonObject(old + ("url" to JsonPrimitive(NativeBaoCandidate.ORIGIN)) + ("runnerFiles" to buildJsonArray {
            listOf("runners/human_agent_bao.py", "runners/keykeeper_bao.py", "runners/d05_identity_common.py").forEach { add(it) }
        }))
        assertTrue(project.selectParity(current, QualificationExecutionMode.HOST_NATIVE))
        assertFails { project.selectParity(current, QualificationExecutionMode.QCLIENT_RUNNER) }
    }

    @Test fun wrongGenerationRejected() = refused { emit(receipt.copy(generation = source)) }
    @Test fun wrongRuntimeRejected() = refused { emit(receipt.copy(runtimeFingerprint = "f".repeat(64))) }
    @Test fun wrongPhaseRejected() = refused { emit(receipt.copy(phase = "RESTORE")) }
    @Test fun wrongRoleRejected() = refused { emit(receipt.copy(role = "wrong-role")) }
    @Test fun wrongSurfaceRejected() = refused { emit(receipt.copy(evidenceKey = selection(true).key)) }
    @Test fun equalSubjectsRejected() = refused { emit(receipt.copy(outsider = receipt.outsider.copy(subject = receipt.member.subject))) }
    @Test fun mergedEntitiesRejected() = refused { emit(receipt.copy(outsider = receipt.outsider.copy(entityId = receipt.member.entityId))) }
    @Test fun wrongApplicationGroupRejected() = refused { emit(receipt.copy(applicationGroup = "foreign-role")) }
    @Test fun v1CustodyRejected() = refused { emit(receipt.copy(schemaVersion = 1, recipe = NativeBaoCandidate.RECIPE)) }
    @Test fun missingCustodyRejected() = refused { buildJsonObject { put(project.custodyField, "0".repeat(64)) } }
    @Test fun changedObserverRejected() = refused { emit(receipt.copy(observerSha256 = "0".repeat(64))) }
    @Test fun changedCredentialRejected() = refused { emit(receipt.copy(member = receipt.member.copy(passwordSha256 = "0".repeat(64)))) }
    @Test fun hardLinkedCredentialRejected() = refused {
        Files.createLink(custody.resolve("additional-link"), custody.resolve("member.password"))
        emit()
    }
    @Test fun missingCredentialRejected() = refused {
        Files.delete(custody.resolve("member.password"))
        emit()
    }
    @Test fun extraContextRejected() {
        Fixture(false, false).apply {
            val original = emit()
            assertFails { project(original, JsonObject(original + ("passwordFile" to JsonPrimitive("foreign")))) }
            assertFalse(Files.exists(case.resolve("native-bao-inputs")))
        }
    }
    @Test fun wrongLocalAgeTargetRejected() = missingRestore { newRestoreEvidence(ageTarget = source) }
    @Test fun missingLocalAgeProofRejected() = missingRestore { }
    @Test fun wrongOriginalCallersRejected() {
        Fixture(false, true).apply {
            newRestoreEvidence()
            assertFails { project(recoveryInputs = requireNotNull(recovery).copy(
                originalOracle = JsonObject(oracle + ("callersSha256" to JsonPrimitive("0".repeat(64)))))) }
            assertFalse(Files.exists(case.resolve("native-bao-inputs")))
        }
    }
    @Test fun legacySelectorUntouched() {
        val def = actualDefinition(false)
        assertNull(project.select(JsonObject(def - "runnerFiles" + ("url" to JsonPrimitive("https://keykeeper.datamancy.net/"))),
            QualificationExecutionMode.HOST_NATIVE))
        assertFails { project.select(def, QualificationExecutionMode.QCLIENT_RUNNER) }
    }
    private fun refused(original: Fixture.() -> JsonObject) {
        Fixture(false, false).apply {
            val untrusted = original()
            assertFails { project(untrusted) }
            assertFalse(Files.exists(case.resolve("native-bao-inputs")))
        }
    }
    private fun missingRestore(setup: Fixture.() -> Unit) {
        Fixture(false, true).apply {
            val original = emit()
            setup()
            assertFails { project(original) }
            assertFalse(Files.exists(case.resolve("native-bao-inputs")))
        }
    }

    companion object {
        private val PYTHON = """
            import importlib.util, json, pathlib, sys
            from unittest.mock import patch
            suite, root, url = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
            sys.path.insert(0, str(suite / 'runners'))
            import keykeeper_bao as bao
            spec = importlib.util.spec_from_file_location('runner', suite / 'scripts/qualified-runner.py')
            runner = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(runner)
            inv = runner.load(root / 'intent.json')
            adapter = suite / 'runners/keykeeper-native.py'
            env = {'P0V3_CASE_ARTIFACT_DIR': str(root), 'P0V3_CASE_CONTEXT': str(root / 'context.json'),
                   'P0V3_CASE_NATIVE_RESULT': str(root / 'native-result.json'), 'P0V3_CASE_GATE_REQUIRED': '1',
                   'P0V3_CASE_PHASE': inv['binding']['phase'], 'P0V3_CASE_GENERATION': inv['binding']['generationId'],
                   'P0V3_CASE_URL': url, 'P0V3_CASE_ADAPTER': str(adapter), 'P0V3_CASE_ADAPTER_SHA256': runner.file_digest(adapter)}
            for label, key in (('INVOCATION_ID', 'invocationId'), ('ID', 'serviceId'), ('SURFACE', 'surface'),
                               ('JOURNEY', 'journey'), ('VARIANT', 'variant')):
                env['P0V3_CASE_' + label] = inv[key]
            if inv['surface'] == 'WEB':
                env['P0V3_QCLIENT_INVOCATION_ID'] = inv['invocationId']
            class ReadOnlyDone(Exception): pass
            def read_admission(argv, **kwargs):
                assert argv[0] == str(adapter) and argv[1] == '--request'
                request = runner.load(argv[2])
                restore, path = bao.admission(request, inv['surface'])
                assert restore == (inv['binding']['phase'] == 'RESTORE') and path.startswith('demos/acceptance-')
                ctx = request['context']
                assert bao.credentials(ctx['member'])[0] == 'member' and bao.credentials(ctx['outsider'])[0] == 'outsider'
                bao.pin(ctx['endpoint']['ca']); bao.pin(ctx['observerToken']); bao.tool(ctx['browserTool'])
                if inv['surface'] == 'HEADLESS': bao.tool(ctx['baoTool'])
                raise ReadOnlyDone
            try:
                with patch.object(runner.subprocess, 'run', side_effect=read_admission):
                    runner.run(env)
            except ReadOnlyDone:
                assert not (root / 'adapter-result.json').exists()
            else:
                raise AssertionError('reader was not dispatched')
        """.trimIndent()
    }
}
