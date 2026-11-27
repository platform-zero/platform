package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class QualifiedCaseExecutorTest {
    private val json = Json { encodeDefaults = true }
    private fun hash(path: Path) = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
        .joinToString("") { "%02x".format(it) }
    private data class Fixture(val root: Path, val inventory: Path, val manifest: Path, val runner: Path,
        val binding: ExecutionBinding, val journal: Path, val head: String, val cases: Int, val firstCase: String,
        val rssInputs: Path)
    private val syntheticRssOperation = object : RssQualificationCaseOperation {
        override fun beginPhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
            inventorySha256: String, manifestSha256: String, bundleSha256: String,
            intentSha256: String): RssQualificationPhaseClaim {
            assertFalse(Files.exists(phaseIntentPath))
            return RssQualificationPhaseClaim(invocation.binding.trialId, invocation.binding.generationId,
                invocation.binding.phase, invocation.stagedOnly, bundleSha256, inventorySha256,
                manifestSha256, intentSha256, "f".repeat(64))
        }
        override fun completePhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
            phaseClaimSha256: String, resultSha256: String): RssQualificationPhaseCompletion {
            assertEquals(resultSha256, hash(phaseResultPath))
            assertTrue(Files.exists(phaseIntentPath))
            return RssQualificationPhaseCompletion(invocation.binding.trialId, invocation.binding.generationId,
                invocation.binding.phase, phaseClaimSha256, resultSha256)
        }
        override fun begin(invocation: CaseInvocation, caseDir: Path, intentSha256: String,
            contextSha256: String, bundleSha256: String, phaseClaimSha256: String): RssQualificationClaim {
            assertEquals(intentSha256, hash(caseDir.resolve("intent.json")))
            assertEquals(contextSha256, hash(caseDir.resolve("context.json")))
            return RssQualificationClaim(invocation.invocationId, invocation.binding.generationId, invocation.serviceId,
                bundleSha256, intentSha256, contextSha256, "d".repeat(64), phaseClaimSha256)
        }
        override fun complete(invocation: CaseInvocation, caseDir: Path, claimSha256: String,
            phaseClaimSha256: String, resultSha256: String): RssQualificationCompletion {
            assertEquals(resultSha256, hash(caseDir.resolve("result.json")))
            assertEquals("f".repeat(64), phaseClaimSha256)
            assertTrue(Files.exists(caseDir.resolve("native-result.json")))
            return RssQualificationCompletion(invocation.invocationId, claimSha256, resultSha256)
        }
    }
    private val syntheticNativeOperation = object : NativeQualificationCaseOperation {
        override fun beginNative(invocation: CaseInvocation, caseDir: Path, caseIntentSha256: String,
            contextSha256: String, targetMemberName: String,
            targetFingerprint: String): NativeQualificationCaseClaim {
            assertEquals(caseIntentSha256, hash(caseDir.resolve("intent.json")))
            assertEquals(contextSha256, hash(caseDir.resolve("context.json")))
            assertFalse(Files.exists(caseDir.resolve("native-result.json")))
            val record = caseDir.parent.parent.resolve("native-claim-${invocation.invocationId}.json")
            Files.writeString(record, json.encodeToString(invocation) + "\n" + caseIntentSha256 + "\n" + contextSha256)
            Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-------"))
            return NativeQualificationCaseClaim(invocation.invocationId, invocation.binding.generationId,
                invocation.serviceId, invocation.binding.trialId, invocation.binding.candidate,
                invocation.manifestSha256, targetMemberName, targetFingerprint, invocation.binding.phase,
                caseIntentSha256, contextSha256, hash(record))
        }
        override fun complete(invocation: CaseInvocation, caseDir: Path, claimSha256: String,
            resultSha256: String): NativeQualificationCaseCompletion {
            assertEquals(resultSha256, hash(caseDir.resolve("result.json")))
            assertTrue(Files.exists(caseDir.resolve("native-result.json")))
            return NativeQualificationCaseCompletion(invocation.invocationId, claimSha256, resultSha256)
        }
    }
    private fun fixture(mode: String = "good", withAdapter: Boolean = false,
        nativeCaseMode: Boolean = false, ownerCaseMode: Boolean = false, block: (Fixture) -> Unit) {
        val root = Files.createTempDirectory("qualified-runner-unit-")
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
        try {
            val cases = Files.createDirectory(root.resolve("cases"))
            val runner = cases.resolve("runner.py")
            Files.writeString(runner, """#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused')
import hashlib, json, os, pathlib, sys, time
mode = '$mode'
assert not os.environ.get('OPENAI_API_KEY') and not os.environ.get('P0V3_HOST_SECRET')
assert 'P0V3_QUALIFICATION_CONTROL' not in os.environ and os.read(0, 1) == b''
if mode == 'zero-only': raise SystemExit(0)
if mode == 'failed': raise SystemExit(7)
if mode == 'timeout':
 ready = pathlib.Path(os.environ['P0V3_CASE_ARTIFACT_DIR']) / 'ready'
 ready.write_text('unit runner ready'); ready.chmod(0o600)
 time.sleep(30)
d = pathlib.Path(os.environ['P0V3_CASE_ARTIFACT_DIR'])
assert pathlib.Path(os.environ['HOME']) == d / 'home'
assert pathlib.Path(os.environ['TMPDIR']) == d / 'tmp'
assert pathlib.Path(os.environ['XDG_RUNTIME_DIR']) == d / 'runtime'
assert os.environ['PATH'] == '/usr/bin:/bin'
p = d / 'protocol.json'
p.write_text('UNIT FIXTURE ONLY - not service evidence')
p.chmod(0o600)
artifacts = {'protocol.json': hashlib.sha256(p.read_bytes()).hexdigest()}
intent = json.loads((d / 'intent.json').read_text())
if (pathlib.Path(__file__).name == 'qualified-runner.py' and intent['serviceId'] in ('alloy', 'grafana') or
    intent['serviceId'] == 'onlyoffice' and intent['surface'] == 'WEB'):
 oracle = d / 'oracle.json'; oracle.write_text('{"unit":"original synthetic source"}'); oracle.chmod(0o600)
 artifacts['oracle.json'] = hashlib.sha256(oracle.read_bytes()).hexdigest()
assert os.environ['P0V3_CASE_KEY'] == d.name
if pathlib.Path(__file__).name == 'qualified-runner.py' and intent['serviceId'] in ('alloy', 'loki', 'node-exporter', 'onlyoffice', 'opensearch', 'crowdsec', 'qbittorrent'):
 assert len(os.environ['P0V3_NATIVE_CASE_CLAIM_SHA256']) == 64
 assert os.environ['P0V3_NATIVE_CASE_CLAIM_SHA256'] != 'a' * 64  # caller environment is never inherited
# Deliberately synthetic unit observations: never a native service attestation.
result = {'schemaVersion': 2, 'invocationId': os.environ['P0V3_CASE_INVOCATION_ID'],
 'serviceId': os.environ['P0V3_CASE_ID'], 'surface': os.environ['P0V3_CASE_SURFACE'],
 'generationId': os.environ['P0V3_CASE_GENERATION'], 'phase': os.environ['P0V3_CASE_PHASE'],
 'journey': os.environ['P0V3_CASE_JOURNEY'], 'variant': os.environ['P0V3_CASE_VARIANT'],
 'assertions': {name: True for name in intent['requiredAssertions']}, 'artifacts': artifacts}
if mode == 'wrong-invocation': result['invocationId'] = 'other'
if mode == 'wrong-generation': result['generationId'] = 'other'
if mode == 'wrong-phase': result['phase'] = 'RESTORE'
if mode == 'false-assertion': result['assertions'][next(iter(result['assertions']))] = False
if mode == 'wrong-variant': result['variant'] = 'API36'
if mode == 'wrong-android-api' and result['variant'] == 'API34': result['variant'] = 'API36'
if mode == 'wrong-journey': result['journey'] = 'other'
if mode == 'legacy-observation': result['schemaVersion'] = 1
if mode == 'extra-assertion': result['assertions']['extra'] = True
if mode == 'missing-assertion': result['assertions'] = {}
if mode == 'missing-artifact': result['artifacts'] = {}
if mode == 'bad-hash': result['artifacts']['protocol.json'] = 'a' * 64
if mode == 'bad-mode': p.chmod(0o644)
if mode == 'linked': p.rename(d / 'original'); p.symlink_to(d / 'original')
if mode == 'hardlink': os.link(p, d / 'second')
if mode == 'traversal': result['artifacts'] = {'../outside': 'a' * 64}
if mode == 'reserved': result['artifacts'] = {'intent.json': 'a' * 64}
if mode == 'reserved-tree': result['artifacts'] = {'control-requests/00000001.ready': 'a' * 64}
if mode == 'reserved-owner-native': result['artifacts'] = {'owner-native/nq-aaaaaaaaaaaa.request.json': 'a' * 64}
if mode == 'reserved-gate': result['artifacts'] = {'qualification-case-gate.json': 'a' * 64}
if mode == 'absolute': result['artifacts'] = {str(p): artifacts['protocol.json']}
if mode == 'changed-data': p.write_text('changed after hashing')
if mode == 'oversized':
 with p.open('ab') as f: f.truncate(64 * 1024 * 1024 + 1)
native = pathlib.Path(os.environ['P0V3_CASE_NATIVE_RESULT'])
native.write_text(json.dumps(result)); native.chmod(0o600)
if mode == 'bad-native-mode': native.chmod(0o644)
if mode == 'bad-native-json': native.write_text('{')
if mode == 'change-runner': pathlib.Path(__file__).write_text('# modified runner')
if mode == 'change-manifest': (pathlib.Path(__file__).parent / 'manifest.json').write_text('{}')
if mode == 'change-inventory': (pathlib.Path(__file__).parent.parent / 'inventory.json').write_text('{}')
""")
            if (mode == "bad-interpreter") Files.writeString(runner, "#!/nonexistent-qualification-interpreter\n")
            runner.toFile().setExecutable(true)
            if (nativeCaseMode || ownerCaseMode) {
                val scripts = Files.createDirectory(root.resolve("scripts"))
                val native = scripts.resolve("qualified-runner.py")
                Files.writeString(native, Files.readString(runner))
                native.toFile().setExecutable(true)
                val source = listOf(Path.of("cases"), Path.of("acceptance/cases"))
                    .first { Files.isRegularFile(it.resolve("official-clients.json")) }
                // Synthetic metadata for unit runners only: never official APK acquisition evidence.
                val classification = json.parseToJsonElement(Files.readString(source.resolve("official-clients.json"))).jsonObject
                Files.writeString(cases.resolve("official-clients.json"), JsonObject(classification +
                    ("classificationComplete" to JsonPrimitive(true))).toString())
                Files.writeString(cases.resolve("android-apps.json"), kotlinx.serialization.json.buildJsonObject {
                    put("apps", kotlinx.serialization.json.JsonArray(CompletionRequirements.androidTargets.sorted().map { target ->
                        kotlinx.serialization.json.buildJsonObject {
                            put("serviceIds", kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive(target))))
                            put("packageName", "unit.synthetic." + target.replace('-', '_'))
                            put("sha256", "a".repeat(64)); put("signerSha256", "b".repeat(64))
                        }
                    }))
                }.toString())
            }
            val inventory = Inventory(1, "unit-fixtures-not-a-release", CompletionRequirements.products.sorted())
            val requirements = CompletionRequirements.current()
            val manifest = CoverageManifest(2, requirements.journeys.groupBy { it.key.target }.map { (id, rows) ->
                Target(id, rows.map { it.key.surface }.toSet())
            }, requirements.journeys.map {
                FunctionalCase(it.key.target, it.key.surface, "unit fixture",
                    if (ownerCaseMode || nativeCaseMode && it.key.target in QualifiedCaseExecutor.nativeQualificationProducts &&
                        it.key.surface == Surface.HEADLESS && it.key.variant == CaseVariant.NATIVE)
                        "scripts/qualified-runner.py" else "cases/runner.py",
                    if (it.key.surface == Surface.HEADLESS) null else "https://v3-unit.datamancy.net/", it.installAssertions,
                    it.key.journey, it.key.variant, it.restoreAssertions,
                    adapter = if (withAdapter || it.key.target in QualifiedCaseExecutor.rssExclusionProducts)
                        "cases/runner.py" else null,
                    runnerFiles = if (ownerCaseMode || nativeCaseMode && it.key.target in QualifiedCaseExecutor.nativeQualificationProducts &&
                        it.key.surface == Surface.HEADLESS && it.key.variant == CaseVariant.NATIVE)
                        setOf("cases/official-clients.json", "cases/android-apps.json") else emptySet(),
                    implementedPhases = if (ownerCaseMode || nativeCaseMode && it.key.target in QualifiedCaseExecutor.nativeQualificationProducts &&
                        it.key.surface == Surface.HEADLESS && it.key.variant == CaseVariant.NATIVE)
                        ExecutionPhase.entries.toSet() else emptySet())
            })
            val rssInputs = root.resolve("rss-inputs.json")
            val inputMap = JsonObject(manifest.cases.filter { it.serviceId in QualifiedCaseExecutor.rssExclusionProducts ||
                nativeCaseMode && it.runner == "scripts/qualified-runner.py" }
                .associate { case ->
                    val context = if (case.serviceId in QualifiedCaseExecutor.rssExclusionProducts) {
                        JsonObject(mapOf("bundleSha256" to JsonPrimitive("e".repeat(64))))
                    } else if (case.serviceId == "onlyoffice") {
                        JsonObject(mapOf(
                            "targetGeneration" to JsonPrimitive("install-one"),
                            "callbackDeploymentName" to JsonPrimitive("install-one-canonical-release-v2"),
                            "callbackRuntimeFingerprint" to JsonPrimitive("e".repeat(64)),
                            "backendImageId" to JsonPrimitive("f".repeat(64)),
                            "nativeTargets" to JsonObject(mapOf("onlyoffice" to JsonObject(mapOf(
                                "targetMemberName" to JsonPrimitive("install-one-canonical-release-v2"),
                                "targetFingerprint" to JsonPrimitive("e".repeat(64)),
                                "processId" to JsonPrimitive("seafile-backend")))))))
                    } else {
                        val process = when (case.serviceId) {
                            "node-exporter" -> "node"
                            "crowdsec" -> "guard"
                            else -> case.serviceId
                        }
                        val target = JsonObject(mapOf(
                            "targetMemberName" to JsonPrimitive("install-one-native-observability"),
                            "targetFingerprint" to JsonPrimitive("e".repeat(64)),
                            "processId" to JsonPrimitive(process)))
                        JsonObject(mapOf("nativeTargets" to JsonObject(mapOf(case.serviceId to target))))
                    }
                    case.evidenceKey() to context
                })
            Files.writeString(rssInputs, json.encodeToString(inputMap))
            Files.setPosixFilePermissions(rssInputs, PosixFilePermissions.fromString("rw-------"))
            val inventoryPath = root.resolve("inventory.json")
            val manifestPath = cases.resolve("manifest.json")
            Files.writeString(inventoryPath, json.encodeToString(inventory))
            Files.writeString(manifestPath, json.encodeToString(manifest))
            val h = "a".repeat(64)
            val candidate = CandidateIdentity(h, h, h, QualifiedCaseExecutor.definitionSha256(inventoryPath, manifestPath), h)
            val binding = ExecutionBinding("trial-one", "install-one", ExecutionPhase.INSTALL, candidate)
            val journal = root.resolve("qualification.jsonl")
            val head = QualificationJournal.begin(journal, QualificationTrial(1, binding.trialId, candidate,
                TrialOutcome.RUNNING, binding.generationId, "restore-one")).head
            block(Fixture(root, inventoryPath, manifestPath, runner, binding, journal, head, manifest.cases.size,
                manifest.cases.minWith(compareBy(FunctionalCase::serviceId, { it.surface.name }, { it.journey }, { it.variant?.name })).evidenceKey(),
                rssInputs))
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    private fun execute(f: Fixture, name: String = "artifacts", timeout: Long = 10) = QualifiedCaseExecutor.executePending(
        f.inventory, f.manifest, f.root.resolve(name), f.binding, f.journal, f.head, timeout,
        mapOf("PATH" to "/untrusted/path", "HOME" to "/not-a-test-home", "XDG_RUNTIME_DIR" to "/not-a-test-runtime",
            "OPENAI_API_KEY" to "must-not-be-inherited", "P0V3_HOST_SECRET" to "must-not-be-inherited"),
        inputPath = f.rssInputs, rssOperation = syntheticRssOperation)

    @Test fun `new source suite makes declared adapter executable without changing dirty source or hiding gaps`() {
        fixture(nativeCaseMode = true) { f ->
            val adapter = f.root.resolve("cases/adapter.py")
            Files.writeString(adapter, "#!/usr/bin/python3\nprint('unit adapter only')\n")
            val oldMode = PosixFilePermissions.fromString("rw-rw-r--")
            Files.setPosixFilePermissions(adapter, oldMode)
            Files.setPosixFilePermissions(f.root.resolve("cases"),
                PosixFilePermissions.fromString("rwxrwxr-x"))
            val original = json.decodeFromString<CoverageManifest>(Files.readString(f.manifest))
            Files.writeString(f.manifest, json.encodeToString(original.copy(cases = original.cases.map { case ->
                if (case.runner == "scripts/qualified-runner.py")
                    case.copy(adapter = "cases/adapter.py", implementedPhases = emptySet()) else case
            })))
            Files.writeString(f.root.resolve("cases/unlisted.txt"), "not declared for staging")
            val parent = Files.createTempDirectory("suite-stage-owner-")
            Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwx------"))
            try {
                val dest = parent.resolve("never-reuse-suite")
                val staged = QualifiedCaseExecutor.stageSourceSuite(f.inventory, f.manifest, dest)
                assertEquals(dest.resolve("inventory.json").toString(), staged.inventoryPath)
                assertEquals(dest.resolve("cases/manifest.json").toString(), staged.manifestPath)
                val sidecar = dest.resolve("preflight-definition-v2.json")
                assertEquals(sidecar.toString(), staged.definitionPath)
                assertTrue(Files.readAllBytes(sidecar).contentEquals(QualifiedCaseExecutor.definitionPreimage(
                    Path.of(staged.inventoryPath), Path.of(staged.manifestPath))))
                assertEquals(staged.definitionSha256, hash(sidecar))
                assertEquals(PosixFilePermissions.fromString("rw-r--r--"), Files.getPosixFilePermissions(sidecar))
                assertEquals(QualifiedCaseExecutor.definitionSha256(Path.of(staged.inventoryPath),
                    Path.of(staged.manifestPath)), staged.definitionSha256)
                assertTrue(staged.coverageGaps.any { it.contains("adapter phase implementation incomplete") })
                assertTrue(Files.isExecutable(dest.resolve("cases/adapter.py")))
                assertEquals(PosixFilePermissions.fromString("rwxr-xr-x"),
                    Files.getPosixFilePermissions(dest.resolve("cases/adapter.py")))
                assertEquals(PosixFilePermissions.fromString("rw-r--r--"),
                    Files.getPosixFilePermissions(dest.resolve("inventory.json")))
                assertEquals(PosixFilePermissions.fromString("rwxr-xr-x"),
                    Files.getPosixFilePermissions(dest.resolve("cases")))
                assertEquals(oldMode, Files.getPosixFilePermissions(adapter))
                assertFalse(Files.isExecutable(adapter))
                assertFalse(Files.exists(dest.resolve("cases/unlisted.txt")))
                assertFailsWith<Exception> { QualifiedCaseExecutor.stageSourceSuite(f.inventory, f.manifest, dest) }
                Files.setPosixFilePermissions(dest.resolve("cases/adapter.py"),
                    PosixFilePermissions.fromString("rw-r--r--"))
                assertFailsWith<IllegalArgumentException> {
                    QualifiedCaseExecutor.verifyInstalledSources(dest, Path.of(staged.inventoryPath),
                        Path.of(staged.manifestPath), staged.definitionSha256)
                }
            } finally {
                Files.walk(parent).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
            }
        }
    }

    @Test fun `source suite refuses undeclared local import before narrowing checkout`() {
        fixture(nativeCaseMode = true) { f ->
            Files.writeString(f.root.resolve("cases/adapter.py"), "import internal_helper\n")
            Files.writeString(f.root.resolve("cases/internal_helper.py"), "VALUE = 1\n")
            val original = json.decodeFromString<CoverageManifest>(Files.readString(f.manifest))
            Files.writeString(f.manifest, json.encodeToString(original.copy(cases = original.cases.map { case ->
                if (case.runner == "scripts/qualified-runner.py") case.copy(adapter = "cases/adapter.py") else case
            })))
            val parent = Files.createTempDirectory("suite-stage-unpinned-")
            Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwx------"))
            try {
                val destination = parent.resolve("fresh")
                val error = assertFailsWith<IllegalArgumentException> {
                    QualifiedCaseExecutor.stageSourceSuite(f.inventory, f.manifest, destination)
                }
                assertTrue(error.message.orEmpty().contains("cases/internal_helper.py"))
                assertFalse(Files.exists(destination))
            } finally {
                Files.delete(parent)
            }
        }
    }

    @Test fun `source suite refuses linked declared dependency before creating destination`() {
        fixture(nativeCaseMode = true) { f ->
            val adapter = f.root.resolve("cases/adapter.py")
            Files.createSymbolicLink(adapter, f.root.resolve("cases/runner.py"))
            val original = json.decodeFromString<CoverageManifest>(Files.readString(f.manifest))
            Files.writeString(f.manifest, json.encodeToString(original.copy(cases = original.cases.map { case ->
                if (case.runner == "scripts/qualified-runner.py") case.copy(adapter = "cases/adapter.py") else case
            })))
            val parent = Files.createTempDirectory("suite-stage-linked-")
            Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwx------"))
            try {
                val destination = parent.resolve("fresh")
                assertFailsWith<Exception> { QualifiedCaseExecutor.stageSourceSuite(f.inventory, f.manifest, destination) }
                assertFalse(Files.exists(destination))
            } finally {
                Files.walk(parent).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
            }
        }
    }

    @Test fun `owner definition sidecar preserves original hash bytes and rejects replay`() {
        fixture { f ->
            val manifest = json.decodeFromString<CoverageManifest>(Files.readString(f.manifest))
            val dependencies = manifest.cases.flatMap { it.executableFiles() }.toSet()
                .associateWith { hash(f.root.resolve(it)) }
            val raw = QualifiedCaseExecutor.definitionSidecarBytes(Files.readAllBytes(f.inventory),
                Files.readAllBytes(f.manifest), dependencies, manifest.schemaVersion)
            val sha = MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it) }
            assertTrue(raw.contentEquals(QualifiedCaseExecutor.definitionPreimage(f.inventory,f.manifest)))
            assertEquals(QualifiedCaseExecutor.definitionSha256(f.inventory,f.manifest),sha)
            assertEquals(f.binding.candidate.acceptanceSha256, sha)
            val path = f.root.resolve("phase-${f.binding.trialId}-install.definition-v2.json")
            QualifiedCaseExecutor.saveDefinitionSidecar(path, raw, sha)
            assertTrue(Files.readAllBytes(path).contentEquals(raw))
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(path))
            assertFailsWith<Exception> { QualifiedCaseExecutor.saveDefinitionSidecar(path, raw, sha) }
            assertTrue(Files.readAllBytes(path).contentEquals(raw))
        }
    }

    @Test fun `owner prepare sees immutable definition preimage before any case start`() {
        fixture(withAdapter = true, nativeCaseMode = true, ownerCaseMode = true) { f ->
            val sidecar = f.root.resolve("phase-${f.binding.trialId}-install.definition-v2.json")
            var prepared = false
            val owner = object : QualificationCaseRuntime {
                override fun prepare(caseDir: Path, case: FunctionalCase, invocationId: String,
                    proposed: ControlPin): ControlCasePrepared {
                    prepared = true
                    assertTrue(Files.isRegularFile(sidecar))
                    assertEquals(f.binding.candidate.acceptanceSha256, hash(sidecar))
                    throw IllegalStateException("synthetic stop before any owner case effect")
                }
                override fun start(invocation: CaseInvocation, caseDir: Path): ControlCaseStarted = error("No start")
                override fun await(invocation: CaseInvocation, caseDir: Path): ControlCaseAwaited = error("No await")
                override fun fence(invocation: CaseInvocation, caseDir: Path): ControlCaseFenced = error("No fence")
                override fun native(caseDir: Path, family: String, request: ControlPin,
                    progress: () -> Unit): ControlCaseNativeReply = error("No native actor")
            }
            assertFailsWith<IllegalStateException> {
                QualifiedCaseExecutor.execute(f.inventory, f.manifest, f.root.resolve("owner-artifacts"),
                    f.binding, inputPath = f.rssInputs, rssOperation = syntheticRssOperation,
                    nativeOperation = syntheticNativeOperation, caseLifecycle = owner, definitionSidecar = sidecar)
            }
            assertTrue(prepared)
            assertTrue(Files.isRegularFile(sidecar))
        }
    }

    @Test fun `CASE_PREPARE cannot drop all or change one selected predecessor field`() {
        val generated = JsonObject(mapOf(
            "sourceNativeOracleFile" to JsonPrimitive("/current/seafile-native/oracle.json"),
            "hubBrowserSourceOracleFile" to JsonPrimitive("/current/hub-web/oracle.json")))
        val proposed = JsonObject(generated + ("callerInput" to JsonPrimitive("original")))
        // An owner may append credential fields, but cannot replace or omit executor originals.
        QualifiedCaseExecutor.requirePreparedPredecessors(proposed,
            JsonObject(proposed + ("ownerCredential" to JsonPrimitive("/private/credential"))))
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.requirePreparedPredecessors(proposed, JsonObject(emptyMap()))
        }
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.requirePreparedPredecessors(proposed, JsonObject(mapOf(
                "sourceNativeOracleFile" to JsonPrimitive("/changed/oracle.json"),
                "hubBrowserSourceOracleFile" to generated.getValue("hubBrowserSourceOracleFile"))))
        }
        QualifiedCaseExecutor.requirePreparedPredecessors(JsonObject(emptyMap()), JsonObject(emptyMap()))
    }

    @Test fun `only C1 may append exact Worklane and TUIOS RESTORE source proof after prepare`() {
        val selected = Coverage.manifest(Path.of("cases/manifest.json")).cases.filter {
            it.serviceId in setOf("worklane", "tuios") && it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE
        }
        assertEquals(2, selected.size)
        for (definition in selected) verifyManagedPreparedCase(definition.copy(adapter = "runners/legacy-unit.py"))
    }

    @Test fun `single-generation production executor fences newly declared saved RESTORE before claims or artifacts`() = fixture { f ->
        val declarations = Coverage.manifest(Path.of("cases/manifest.json"))
        // A disposable attempted catalog, not a change or credit to the checkout manifest.
        val cases = declarations.cases.map { case ->
            if (QualificationExecutionPolicy.savedManagedRestore(case, ExecutionPhase.RESTORE))
                case.copy(implementedPhases = case.implementedPhases + ExecutionPhase.RESTORE) else case
        }
        assertEquals(2, cases.count { QualificationExecutionPolicy.savedManagedRestore(it, ExecutionPhase.RESTORE) })
        assertTrue(cases.any { it.serviceId == "pi" })
        val input = f.root.resolve("forged-managed-input.json")
        val key = cases.first { QualificationExecutionPolicy.savedManagedRestore(it, ExecutionPhase.RESTORE) }.evidenceKey()
        Files.writeString(input, """{"$key":{"managedSavedRestoreIntentSha256":"${"a".repeat(64)}"}}""")
        Files.setPosixFilePermissions(input, PosixFilePermissions.fromString("rw-------"))
        val injection = assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("unadmitted-install"),
                f.binding, f.journal, f.head, inputPath = input)
        }
        assertTrue(injection.message.orEmpty().contains("Executor-owned case context field"))
        assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.intent.json")))
        for (rows in listOf(cases, cases.filterNot { it.serviceId == "pi" })) {
            Files.writeString(f.manifest, json.encodeToString(declarations.copy(cases = rows)))
            val binding = f.binding.copy(generationId = "restore-one", phase = ExecutionPhase.RESTORE)
            val artifacts = f.root.resolve("unadmitted-restore")
            val failure = assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.executePending(f.inventory, f.manifest, artifacts, binding, f.journal, f.head)
            }
            assertTrue(failure.message.orEmpty().contains("separately admitted Pi RESTORE target"))
            val direct = assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.execute(f.inventory, f.manifest, artifacts, binding)
            }
            assertTrue(direct.message.orEmpty().contains("separately admitted Pi RESTORE target"))
            assertFalse(Files.exists(artifacts))
            assertFalse(Files.exists(f.root.resolve("phase-trial-one-restore.intent.json")))
            assertEquals("pi", QualificationExecutionPolicy.predecessor(cases.first {
                QualificationExecutionPolicy.savedManagedRestore(it, ExecutionPhase.RESTORE)
            })?.service)
        }
    }

    @Test fun `saved prepared reader reopens exact scoped proof chain and rejects proposal or file substitution`() = fixture { f ->
        val declarations = Coverage.manifest(Path.of("cases/manifest.json"))
        val selected = declarations.cases.filter { QualificationExecutionPolicy.savedManagedRestore(it, ExecutionPhase.RESTORE) }
        assertEquals(2, selected.size)
        val stopped = "a".repeat(64)
        val cid = "b".repeat(64)
        val input = f.root.resolve("saved-input.json")
        for (definition in selected) {
            val case = Files.createDirectory(f.root.resolve(definition.evidenceKey()))
            val owner = Files.createDirectory(case.resolve("owner-proofs"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            val pins = mutableMapOf<String, JsonPrimitive>()
            fun save(key: String, text: String): String {
                val path = owner.resolve(RunnerInputs.managedSavedProofFiles[key] ?: "target-isolation.json")
                Files.writeString(path, text)
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
                return hash(path).also { pins[key] = JsonPrimitive(it) }
            }
            val intent = save("managedSavedRestoreIntentSha256", """{"protocol":"managed-saved-restore-v1","source":{"id":"install-one"},"target":{"id":"restore-one"},"sourceContainerId":"$stopped","sourceStoppedProofSha256":"$stopped"}""")
            val cold = save("managedSavedRestoreColdSha256", """{"intentSha256":"$intent","targetContainerId":"$cid"}""")
            save("managedSavedRestoreResultSha256", """{"intentSha256":"$intent","coldResultSha256":"$cold","targetContainerId":"$cid"}""")
            val auxKey = "managedSavedRestoreAuxiliarySha256"
            val aux = """{"intentSha256":"$intent","nativeContext":{}}"""
            save(auxKey, aux)
            save(RunnerInputs.targetIsolationPin, """{"sourceGeneration":"install-one","targetGeneration":"restore-one","sourceStoppedProofSha256":"$stopped","targetIngressAbsent":true}""")
            val proposed = JsonObject(mapOf("sourceInvocation" to JsonPrimitive("/offline-original/intent.json"),
                "sourceObservation" to JsonPrimitive("/offline-original/native-result.json")))
            val returned = JsonObject(proposed + pins)
            fun verify(context: JsonObject = returned, proposal: JsonObject = proposed, selectedCase: FunctionalCase = definition,
                phase: ExecutionPhase = ExecutionPhase.RESTORE) = QualifiedCaseExecutor.requirePreparedCaseContext(
                proposal, context, selectedCase, phase, case, "restore-one")
            verify()
            for (key in pins.keys) {
                val injected = JsonObject(proposed + (key to pins.getValue(key)))
                assertFailsWith<IllegalArgumentException> { verify(proposal = injected) }
                assertFailsWith<IllegalArgumentException> { verify(JsonObject(returned - key)) }
                Files.writeString(input, json.encodeToString(mapOf(definition.evidenceKey() to JsonObject(mapOf(key to pins.getValue(key))))))
                Files.setPosixFilePermissions(input, PosixFilePermissions.fromString("rw-------"))
                assertFailsWith<IllegalArgumentException> { RunnerInputs.read(input, setOf(definition.evidenceKey())) }
            }
            assertFailsWith<IllegalArgumentException> { verify(phase = ExecutionPhase.INSTALL) }
            assertFailsWith<IllegalArgumentException> { verify(selectedCase = definition.copy(serviceId = "pi")) }
            assertFailsWith<IllegalArgumentException> { verify(JsonObject(returned + ("sourceObservation" to JsonPrimitive("foreign")))) }
            assertFailsWith<IllegalArgumentException> { verify(JsonObject(returned + ("managedSourceLaneProofSha256" to JsonPrimitive(stopped)))) }
            save(auxKey, """{"intentSha256":"$stopped","nativeContext":{}}""")
            assertFailsWith<IllegalArgumentException> { verify() } // bytes changed
            assertFailsWith<IllegalArgumentException> { verify(JsonObject(proposed + pins)) } // foreign chain even with new hash
            save(auxKey, aux)
            val auxPath = owner.resolve(RunnerInputs.managedSavedProofFiles.getValue(auxKey))
            Files.createLink(owner.resolve("other.json"), auxPath)
            assertFailsWith<IllegalArgumentException> { verify() }
        }
    }

    private fun verifyManagedPreparedCase(definition: FunctionalCase) {
        val root = Files.createTempDirectory("managed-source-proof-unit-")
        try {
            val case = root.resolve(definition.evidenceKey())
            val owner = case.resolve("owner-proofs")
            Files.createDirectory(case)
            Files.createDirectory(owner)
            Files.setPosixFilePermissions(owner, PosixFilePermissions.fromString("rwx------"))
            val path = owner.resolve("managed-source-lane.json")
            Files.writeString(path, "{\"schemaVersion\":1}")
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
            val keys = mapOf("managedSourceLaneProofFile" to JsonPrimitive(path.toString()),
                "managedSourceLaneProofSha256" to JsonPrimitive(hash(path)))
            val returned = JsonObject(keys)
            val empty = JsonObject(emptyMap())
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.requirePreparedCaseContext(JsonObject(keys), returned,
                    definition, ExecutionPhase.RESTORE, case)
            }
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.requirePreparedCaseContext(empty, returned, definition, ExecutionPhase.INSTALL, case)
            }
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.requirePreparedCaseContext(empty, empty, definition, ExecutionPhase.RESTORE, case)
            }
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.requirePreparedCaseContext(empty, returned,
                    definition.copy(serviceId = "pi"), ExecutionPhase.RESTORE, case)
            }
            QualifiedCaseExecutor.requirePreparedCaseContext(empty, returned, definition, ExecutionPhase.RESTORE, case)
            for (changed in listOf(
                JsonObject(mapOf("managedSourceLaneProofFile" to keys.getValue("managedSourceLaneProofFile"))),
                JsonObject(keys + ("managedSourceLaneProofSha256" to JsonPrimitive("a".repeat(64)))),
                JsonObject(keys + ("managedSourceLaneProofFile" to JsonPrimitive(owner.resolve("other.json").toString()))))) {
                assertFailsWith<Exception> {
                    QualifiedCaseExecutor.requirePreparedCaseContext(empty, changed, definition, ExecutionPhase.RESTORE, case)
                }
            }
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.requirePreparedCaseContext(empty, returned, definition, ExecutionPhase.RESTORE, case)
            }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `closed current-phase WEB and NATIVE predecessors reopen exact raw evidence before use`() {
        // Synthetic case-only source fixtures, not service receipts or qualification evidence.
        val root = Files.createTempDirectory("predecessor-raw-unit-")
        try {
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
            val digest = "a".repeat(64)
            val binding = ExecutionBinding("trial", "install-one", ExecutionPhase.INSTALL,
                CandidateIdentity(digest, digest, digest, digest, digest))
            fun put(path: Path, text: String) {
                Files.writeString(path, text)
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
            }
            fun synthetic(service: String, surface: Surface, variant: CaseVariant): Pair<FunctionalCase, QualifiedCaseResult> {
                val selected = FunctionalCase(service, surface, "synthetic", "scripts/qualified-runner.py",
                    assertions = setOf("original"), journey = "workflow", variant = variant,
                    adapter = "runners/${service}-unit.py")
                val dir = Files.createDirectory(root.resolve(selected.evidenceKey()))
                Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
                val context = dir.resolve("context.json"); put(context, "{}")
                val invocation = CaseInvocation("case-01234567-89ab-cdef-0123-456789abcdef", binding,
                    service, surface, digest, digest, digest, setOf("original"), "workflow", variant, hash(context))
                val intent = dir.resolve("intent.json"); put(intent, json.encodeToString(invocation))
                val oracle = dir.resolve("oracle.json"); put(oracle, "{\"synthetic\":true}")
                val original = NativeCaseObservation(2, invocation.invocationId, service, surface,
                    binding.generationId, binding.phase, mapOf("original" to true), mapOf("oracle.json" to hash(oracle)),
                    "workflow", variant)
                val observation = dir.resolve("native-result.json"); put(observation, json.encodeToString(original))
                val result = QualifiedCaseResult(invocation, true, true, 0, digest, hash(observation),
                    original.artifacts, null)
                put(dir.resolve("result.json"), json.encodeToString(result))
                val client = if (QualificationExecutionPolicy.mode(selected) != QualificationMode.HOST_NATIVE)
                    ControlClientNative("synthetic-cid", 123, 123L, "10.0.0.2", "synthetic-image") else null
                val ingress = if (client != null) {
                    val proofs = Files.createDirectory(dir.resolve("owner-proofs"))
                    Files.setPosixFilePermissions(proofs, PosixFilePermissions.fromString("rwx------"))
                    val file = proofs.resolve("ingress-intent.json"); put(file, "synthetic ingress original")
                    ControlPin("owner-proofs/ingress-intent.json", hash(file))
                } else null
                val gate = ControlCaseGate(2, invocation.invocationId,
                    if (client != null) "QCLIENT_RUNNER" else "HOST_NATIVE", hash(intent), hash(context),
                    client, ingress, null, null)
                put(dir.resolve("qualification-case-gate.json"), json.encodeToString(gate))
                val fence = if (client != null) {
                    val file = dir.resolve("client-fence-unit.json"); put(file, "synthetic fence")
                    ControlPin(file.toString(), hash(file))
                } else null
                val removal = if (client != null) {
                    val file = dir.resolve("bridge-removal-unit.json"); put(file, "synthetic removal")
                    ControlPin(file.toString(), hash(file))
                } else null
                put(dir.resolve("case-closure.json"), json.encodeToString(ControlCaseFenced(invocation.invocationId,
                    fence, removal)))
                return selected to result
            }
            val sources = listOf(synthetic("onlyoffice", Surface.WEB, CaseVariant.BROWSER),
                synthetic("huly", Surface.WEB, CaseVariant.BROWSER),
                synthetic("jupyterhub", Surface.WEB, CaseVariant.BROWSER),
                synthetic("seafile", Surface.HEADLESS, CaseVariant.NATIVE))
            val results = sources.map { it.second }
            for ((case, result) in sources) {
                val (dir, digests) = QualifiedCaseExecutor.completedSource(root, results, binding, case, true)
                assertEquals(case.evidenceKey(), dir.fileName.toString())
                assertEquals(hash(dir.resolve("oracle.json")), digests.first)
                assertEquals(result.observationSha256, digests.second)
                assertFailsWith<Exception> { QualifiedCaseExecutor.completedSource(root, results,
                    binding.copy(phase = ExecutionPhase.RESTORE), case, true) }
                assertFailsWith<Exception> { QualifiedCaseExecutor.completedSource(root, emptyList(), binding, case, true) }
            }
            val (office, _) = sources.first()
            val officeDir = root.resolve(office.evidenceKey())
            val closure = officeDir.resolve("case-closure.json")
            val originalClosure = Files.readString(closure)
            put(closure, "{}")
            assertFailsWith<Exception> { QualifiedCaseExecutor.completedSource(root, results, binding, office, true) }
            put(closure, originalClosure)
            Files.delete(closure)
            assertFailsWith<Exception> { QualifiedCaseExecutor.completedSource(root, results, binding, office, true) }
            put(closure, originalClosure)
            put(officeDir.resolve("oracle.json"), "{\"synthetic\":false}")
            assertFailsWith<Exception> { QualifiedCaseExecutor.completedSource(root, results, binding, office, true) }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `legacy phase serialization omits C2 closure and controlled phase binds exact closure map`() {
        val hash = "a".repeat(64)
        val binding = ExecutionBinding("trial", "q-012345abcdef", ExecutionPhase.INSTALL,
            CandidateIdentity(hash, hash, hash, hash, hash))
        val phase = PhaseExecution(PhaseInvocation(binding, "/private/artifacts", hash), false, 0, null, "pending")
        assertFalse(json.encodeToString(phase).contains("caseClosureSha256"))
        assertFalse(json.encodeToString(phase).contains("portableCaseOnly"))
        assertTrue(json.encodeToString(phase.copy(caseClosureSha256 = mapOf("one" to hash)))
            .contains("caseClosureSha256"))
        val engineering = phase.copy(invocation = phase.invocation.copy(stagedOnly = true, portableCaseOnly = true))
        assertTrue(json.encodeToString(engineering).contains("\"portableCaseOnly\":true"))
        val error = assertFailsWith<IllegalArgumentException> { QualifiedCaseExecutor.verifyPhase(engineering) }
        assertEquals("A scoped engineering case is not qualification evidence", error.message)
    }

    @Test fun `missing fixed native controller callback refuses the whole suite before any runner`(): Unit =
        fixture(withAdapter = true, nativeCaseMode = true) { f ->
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("native-unadmitted"),
                    f.binding, f.journal, f.head, inputPath = f.rssInputs, rssOperation = syntheticRssOperation)
            }
            assertFalse(Files.exists(f.root.resolve("native-unadmitted")))
            assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.intent.json")))
        }

    @Test fun `caller cannot predeclare future original Alloy observation SHA before its native case runs`(): Unit =
        fixture(withAdapter = true, nativeCaseMode = true) { f ->
            val loki = Coverage.manifest(f.manifest).cases.single { it.serviceId == "loki" &&
                it.surface == Surface.HEADLESS && it.variant == CaseVariant.NATIVE }.evidenceKey()
            val inputs = json.parseToJsonElement(Files.readString(f.rssInputs)).jsonObject
            val original = inputs.getValue(loki).jsonObject
            val forged = JsonObject(inputs + (loki to JsonObject(original +
                ("alloySourceObservationSha256" to JsonPrimitive("0".repeat(64))))))
            Files.writeString(f.rssInputs, json.encodeToString(forged))
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("future-sha"),
                    f.binding, f.journal, f.head, inputPath = f.rssInputs,
                    rssOperation = syntheticRssOperation, nativeOperation = syntheticNativeOperation)
            }
            assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.intent.json")))
        }

    @Test fun `native case claim is post intent context and trusted env not caller environment`(): Unit =
        fixture(withAdapter = true, nativeCaseMode = true) { f ->
            val outcome = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("native-case"),
                f.binding, f.journal, f.head, inputPath = f.rssInputs, rssOperation = syntheticRssOperation,
                nativeOperation = syntheticNativeOperation,
                ambientEnvironment = mapOf("P0V3_NATIVE_CASE_CLAIM_SHA256" to "a".repeat(64),
                    "OPENAI_API_KEY" to "never-inherit"))
            val nativeFailure = if (outcome.passed) "" else {
                val failures = Files.walk(f.root.resolve("native-case")).use { paths ->
                    paths.filter { it.fileName.toString() == "result.json" }.toList().mapNotNull { path ->
                        val result = json.decodeFromString<QualifiedCaseResult>(Files.readString(path))
                        if (result.passed) null else "${path.parent.fileName}: ${result.failureType}; " +
                            Files.readString(path.parent.resolve("runner.log")).takeLast(1200)
                    }
                }
                "Synthetic native qualification failed after ${outcome.cases} cases: ${outcome.failureType}; $failures"
            }
            assertTrue(outcome.passed, nativeFailure)
            QualifiedCaseExecutor.verifyPhase(outcome)
            val privateCase = f.root.resolve("native-case/alloy-headless-native")
            assertTrue(Files.exists(privateCase.parent))
            assertTrue(Files.list(f.root).use { paths -> paths.anyMatch { it.fileName.toString().startsWith("native-claim-") } })
        }

    @Test fun `native controller wrong intent digest refuses runner even if caller preloads a claim`(): Unit =
        fixture(withAdapter = true, nativeCaseMode = true) { f ->
            val wrong = object : NativeQualificationCaseOperation by syntheticNativeOperation {
                override fun beginNative(invocation: CaseInvocation, caseDir: Path, caseIntentSha256: String,
                    contextSha256: String, targetMemberName: String,
                    targetFingerprint: String): NativeQualificationCaseClaim = syntheticNativeOperation
                    .beginNative(invocation, caseDir, caseIntentSha256, contextSha256, targetMemberName, targetFingerprint)
                    .copy(caseIntentSha256 = "0".repeat(64))
            }
            val outcome = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("bad-native"),
                f.binding, f.journal, f.head, inputPath = f.rssInputs, rssOperation = syntheticRssOperation,
                nativeOperation = wrong,
                ambientEnvironment = mapOf("P0V3_NATIVE_CASE_CLAIM_SHA256" to "a".repeat(64)))
            assertFalse(outcome.passed)
            assertFailsWith<Exception> { QualifiedCaseExecutor.executePending(f.inventory, f.manifest,
                f.root.resolve("replayed-native"), f.binding, f.journal, f.head, inputPath = f.rssInputs,
                rssOperation = syntheticRssOperation, nativeOperation = syntheticNativeOperation) }
            assertFalse(Files.exists(f.root.resolve("replayed-native")))
        }

    @Test fun `native controller partial claim and changed context never authorize a replay`(): Unit =
        fixture(withAdapter = true, nativeCaseMode = true) { f ->
            val interrupted = object : NativeQualificationCaseOperation by syntheticNativeOperation {
                override fun beginNative(invocation: CaseInvocation, caseDir: Path, caseIntentSha256: String,
                    contextSha256: String, targetMemberName: String,
                    targetFingerprint: String): NativeQualificationCaseClaim {
                    syntheticNativeOperation.beginNative(invocation, caseDir, caseIntentSha256, contextSha256,
                        targetMemberName, targetFingerprint)
                    Files.writeString(caseDir.resolve("context.json"), "{\"tampered\":true}")
                    throw IllegalStateException("lost protected native-claim acknowledgement")
                }
            }
            val outcome = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("partial-native"),
                f.binding, f.journal, f.head, inputPath = f.rssInputs, rssOperation = syntheticRssOperation,
                nativeOperation = interrupted)
            assertFalse(outcome.passed)
            assertTrue(Files.list(f.root).use { paths -> paths.anyMatch { it.fileName.toString().startsWith("native-claim-") } })
            assertFailsWith<Exception> { QualifiedCaseExecutor.executePending(f.inventory, f.manifest,
                f.root.resolve("no-retry"), f.binding, f.journal, f.head, inputPath = f.rssInputs,
                rssOperation = syntheticRssOperation, nativeOperation = syntheticNativeOperation) }
        }

    @Test fun `RSS phase cannot qualify from a saved green result without controller phase completion`(): Unit = fixture { f ->
        val failedCompletion = object : RssQualificationCaseOperation by syntheticRssOperation {
            override fun completePhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
                phaseClaimSha256: String, resultSha256: String): RssQualificationPhaseCompletion =
                error("synthetic lost phase completion acknowledgement")
        }
        assertFailsWith<IllegalStateException> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("uncertain-phase"),
                f.binding, f.journal, f.head, inputPath = f.rssInputs, rssOperation = failedCompletion)
        }
        val saved = json.decodeFromString<PhaseExecution>(Files.readString(f.root.resolve("phase-trial-one-install.result.json")))
        assertTrue(saved.passed)
        assertFailsWith<Exception> { QualifiedCaseExecutor.verifyPhase(saved) }
        assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.rss-completion.json")))
    }

    @Test fun `short qualification journal lock rejects an unresolved phase before any new runner`(): Unit = fixture { f ->
        val pending = f.root.resolve("phase-trial-one-install.intent.json")
        Files.writeString(pending, json.encodeToString(PhaseInvocation(f.binding, f.root.resolve("uncertain").toString(), f.head)))
        Files.setPosixFilePermissions(pending, PosixFilePermissions.fromString("rw-------"))
        assertFailsWith<IllegalArgumentException> { execute(f, "refused-by-intent") }
        assertFalse(Files.exists(f.root.resolve("refused-by-intent")))
        assertTrue(Files.exists(pending))
    }

    @Test fun `RSS exclusion requires a bound controller claim before its qualified runner may start`(): Unit =
        fixture(withAdapter = true) { f ->
            assertFailsWith<IllegalArgumentException> {
                QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("unlocked"),
                    f.binding, f.journal, f.head, inputPath = f.rssInputs)
            }
            assertFalse(Files.exists(f.root.resolve("unlocked")))
            assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.intent.json")))
        }

    @Test fun `native assertion evidence is invocation bound and retained for both phases without replay`() = fixture(withAdapter = true) { f ->
        val passed = execute(f)
        assertTrue(passed.passed)
        assertEquals(f.cases, passed.cases)
        QualifiedCaseExecutor.verifyPhase(passed)
        val context = f.root.resolve("artifacts/${f.firstCase}/context.json")
        val originalContext = Files.readString(context)
        Files.writeString(context, "{\"changed\":true}")
        assertFailsWith<IllegalArgumentException> { QualifiedCaseExecutor.verifyPhase(passed) }
        Files.writeString(context, originalContext)
        assertFailsWith<Exception> { execute(f, "forbidden-replay") }
        assertFalse(Files.exists(f.root.resolve("forbidden-replay")))
        val restore = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("restored"),
            f.binding.copy(generationId = "restore-one", phase = ExecutionPhase.RESTORE), f.journal, f.head,
            inputPath = f.rssInputs, rssOperation = syntheticRssOperation)
        assertTrue(restore.passed)
        val restoredContext = Files.readString(f.root.resolve("restored/${f.firstCase}/context.json"))
        assertTrue(restoredContext.contains(f.root.resolve("artifacts/${f.firstCase}/intent.json").toString()))
        assertTrue(restoredContext.contains(f.root.resolve("artifacts/${f.firstCase}/native-result.json").toString()))
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.single().outcome)
        val bindingPath = f.root.resolve("binding.json")
        Files.writeString(bindingPath, json.encodeToString(f.binding))
        Files.setPosixFilePermissions(bindingPath, PosixFilePermissions.fromString("rw-------"))
        assertEquals(f.binding, QualifiedCaseExecutor.binding(bindingPath))
        val native = f.root.resolve("artifacts/${f.firstCase}/protocol.json")
        Files.writeString(native, "tampered")
        assertFailsWith<IllegalArgumentException> { QualifiedCaseExecutor.verifyPhase(passed) }
        assertFailsWith<IllegalArgumentException> { QualifiedCaseExecutor.verifyPhase(passed.copy(passed = false)) }
    }

    @Test fun `staged install and restore are separate single use slots and never replace qualified installation`() = fixture { f ->
        val stage = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("stage"),
            f.binding, f.journal, f.head, stagedOnly = true,
            inputPath = f.rssInputs, rssOperation = syntheticRssOperation)
        assertTrue(stage.passed && stage.invocation.stagedOnly)
        assertTrue(Files.exists(f.root.resolve("staged-trial-one-install.result.json")))
        assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.result.json")))
        assertFailsWith<Exception> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("stage-replay"),
                f.binding, f.journal, f.head, stagedOnly = true)
        }
        val restoreBinding = f.binding.copy(generationId = "restore-one", phase = ExecutionPhase.RESTORE)
        assertFailsWith<Exception> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("not-qualified"),
                restoreBinding, f.journal, f.head)
        }
        for (generation in listOf(f.binding.generationId, "restore-one", "../foreign")) assertFailsWith<Exception> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("bad-staged-target"),
                restoreBinding.copy(generationId = generation), f.journal, f.head, stagedOnly = true)
        }
        val restored = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("staged-restore"),
            restoreBinding.copy(generationId = "staged-restore-one"), f.journal, f.head, stagedOnly = true,
            inputPath = f.rssInputs, rssOperation = syntheticRssOperation)
        assertTrue(restored.passed && restored.invocation.stagedOnly)
        assertTrue(execute(f).passed)
    }

    @Test fun `adapter and transitive helper bytes are part of immutable definition`() = fixture { f ->
        val manifest = Coverage.manifest(f.manifest)
        val helper = f.root.resolve("helper.py")
        Files.writeString(helper, "# unit helper one")
        val adapted = manifest.copy(cases = manifest.cases.map { it.copy(adapter = "cases/runner.py", runnerFiles = setOf("helper.py")) })
        Files.writeString(f.manifest, json.encodeToString(adapted))
        val first = QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest)
        assertTrue(first != f.binding.candidate.acceptanceSha256)
        Files.writeString(helper, "# unit helper two")
        assertTrue(first != QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest))
        Files.delete(helper)
        assertTrue(Coverage.gaps(Coverage.inventory(f.inventory), adapted, f.root).any { it.contains("helper.py") })
    }

    @Test fun `explicit context is scoped hashed and cannot select a foreign installation oracle`() = fixture("zero-only") { f ->
        val path = f.root.resolve("inputs.json")
        val rss = json.parseToJsonElement(Files.readString(f.rssInputs)) as JsonObject
        val scopedInput = JsonObject(rss + (f.firstCase to JsonObject(mapOf("credentialFile" to JsonPrimitive("/unit/one-only")))))
        Files.writeString(path, json.encodeToString(scopedInput))
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        val outcome = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("scoped"),
            f.binding, f.journal, f.head, inputPath = path, rssOperation = syntheticRssOperation)
        assertFalse(outcome.passed)
        val context = f.root.resolve("scoped/${f.firstCase}/context.json")
        assertEquals("""{"credentialFile":"/unit/one-only"}""", Files.readString(context))
        val intent = json.decodeFromString<CaseInvocation>(Files.readString(context.parent.resolve("intent.json")))
        assertEquals(hash(context), intent.contextSha256)
        Files.writeString(path, json.encodeToString(JsonObject(rss +
            (f.firstCase to JsonObject(mapOf("sourceInvocation" to JsonPrimitive("/foreign")))))))
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("foreign"),
                f.binding, f.journal, f.head, inputPath = path, stagedOnly = true, rssOperation = syntheticRssOperation)
        }
        assertFalse(Files.exists(f.root.resolve("foreign")))
    }

    @Test fun `zero exits incorrect observations unsafe files and mutated inputs cannot qualify`() {
        for (mode in listOf("zero-only", "failed", "wrong-invocation", "wrong-generation", "wrong-phase", "false-assertion",
            "extra-assertion", "missing-assertion", "wrong-variant", "wrong-journey", "legacy-observation",
            "missing-artifact", "bad-hash", "bad-mode", "linked", "hardlink",
            "traversal", "absolute", "reserved", "reserved-tree", "reserved-owner-native", "reserved-gate", "changed-data", "oversized", "bad-native-mode", "bad-native-json",
            "change-runner", "change-manifest", "change-inventory")) fixture(mode) { f ->
            val result = execute(f)
            assertFalse(result.passed, mode)
            assertEquals(1, result.cases, "stop on first failed prerequisite: $mode")
            assertTrue(Files.exists(f.root.resolve("artifacts/${f.firstCase}/intent.json")))
            assertTrue(Files.exists(f.root.resolve("artifacts/${f.firstCase}/result.json")))
            assertFailsWith<Exception> { execute(f, "retry") }
            assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.single().outcome)
        }
    }

    @Test fun `timeout and process launch failures persist failed outcomes`() {
        fixture("timeout") { f ->
            val result = execute(f, timeout = 1)
            assertFalse(result.passed)
            val saved = json.decodeFromString<QualifiedCaseResult>(Files.readString(f.root.resolve("artifacts/${f.firstCase}/result.json")))
            assertFalse(saved.finished)
            assertEquals(null, saved.exitCode)
        }
        fixture("bad-interpreter") { f -> assertFalse(execute(f).passed) }
    }

    @Test fun `interruption retains phase failure and interrupt status instead of leaving a green result`() = fixture("timeout") { f ->
        val error = java.util.concurrent.atomic.AtomicReference<Throwable>()
        val interrupted = java.util.concurrent.atomic.AtomicBoolean()
        val worker = Thread {
            try { execute(f) } catch (failure: Throwable) { error.set(failure) }
            finally { interrupted.set(Thread.currentThread().isInterrupted) }
        }
        worker.start()
        try {
            val ready = f.root.resolve("artifacts/${f.firstCase}/ready")
            val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
            while (!Files.exists(ready) && worker.isAlive && System.nanoTime() < deadline) Thread.sleep(10)
            assertTrue(Files.exists(ready))
            worker.interrupt()
            worker.join(10000)
            assertFalse(worker.isAlive)
            assertTrue(error.get() is InterruptedException, error.get().toString())
            assertTrue(interrupted.get())
            val phase = json.decodeFromString<PhaseExecution>(Files.readString(f.root.resolve("phase-trial-one-install.result.json")))
            assertFalse(phase.passed)
            assertEquals("java.lang.InterruptedException", phase.failureType)
            assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.single().outcome)
        } finally { if (worker.isAlive) { worker.interrupt(); worker.join(10000) } }
    }

    @Test fun `admission rejects wrong or finished trials and restore without install`() = fixture { f ->
        for (binding in listOf(f.binding.copy(trialId = "foreign"), f.binding.copy(generationId = "foreign"),
            f.binding.copy(candidate = f.binding.candidate.copy(sitePolicySha256 = "b".repeat(64))),
            f.binding.copy(phase = ExecutionPhase.RESTORE, generationId = "restore-one"))) {
            assertFailsWith<Exception> {
                QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("no-effects"), binding, f.journal, f.head)
            }
            assertFalse(Files.exists(f.root.resolve("no-effects")))
        }
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("no-effects"), f.binding, f.journal, "bad")
        }
        val history = QualificationJournal.append(f.journal, f.head, QualificationEvent.FINISH,
            QualificationJournal.read(f.journal).trials.single().copy(outcome = TrialOutcome.INCONCLUSIVE, evidenceManifestSha256 = "a".repeat(64)))
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("no-effects"), f.binding, f.journal, history.head)
        }
    }

    @Test fun `malformed declarations are retained as failed phase not eligible for automatic rerun`() {
        fixture { f -> assertFalse(execute(f, timeout = 0).passed) }
        fixture { f -> Files.writeString(f.manifest, "{}"); assertFailsWith<Exception> { execute(f) } }
        fixture { f -> f.runner.toFile().setExecutable(false); assertFailsWith<Exception> { execute(f) } }
        fixture { f -> Files.writeString(f.inventory, "{}"); assertFailsWith<Exception> { execute(f) } }
        fixture { f -> Files.createDirectory(f.root.resolve("artifacts")); assertFalse(execute(f).passed) }
        fixture { f ->
            val root = f.root.resolve("public-parent")
            Files.createDirectory(root)
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwxr-xr-x"))
            val result = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, root.resolve("artifacts"), f.binding, f.journal, f.head,
                inputPath = f.rssInputs, rssOperation = syntheticRssOperation)
            assertFalse(result.passed)
        }
    }

    @Test fun `failed execution can be fixed and retried in fresh trials while original failure remains immutable`() = fixture("zero-only") { f ->
        // This entire pipeline uses unit runner fixtures, not services, installations or backups.
        val failedPhase = execute(f)
        assertFalse(failedPhase.passed)
        val failurePath = f.root.resolve("phase-trial-one-install.result.json")
        val failureBytes = Files.readAllBytes(failurePath)
        var history = QualificationJournal.read(f.journal)
        history = QualificationJournal.append(f.journal, history.head, QualificationEvent.FINISH,
            history.trials.single().copy(outcome = TrialOutcome.FAILED, evidenceManifestSha256 = hash(failurePath)))
        Files.writeString(f.runner, Files.readString(f.runner).replace("mode = 'zero-only'", "mode = 'good'"))
        val corrected = f.binding.candidate.copy(acceptanceSha256 = QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest))
        assertFalse(corrected == f.binding.candidate)
        val regression = QualifiedCaseExecutor.execute(f.inventory, f.manifest, f.root.resolve("regression"),
            f.binding.copy(trialId = "unit-regression", generationId = "unit-regression", candidate = corrected),
            inputPath = f.rssInputs, rssOperation = syntheticRssOperation, rssPhaseClaimSha256 = "f".repeat(64))
        assertTrue(regression.all { it.passed })
        history = QualificationJournal.append(f.journal, history.head, QualificationEvent.CORRECTION,
            correction = CorrectionRecord("fix-native-result", "trial-one", 1, f.binding.candidate, corrected,
                hash(failurePath), hash(f.root.resolve("regression/${f.firstCase}/result.json")), true))
        val required = Coverage.manifest(f.manifest).cases.map { it.evidenceKey() }.toSet()
        for (n in 2..3) {
            val trial = QualificationTrial(n, "trial-$n", corrected, TrialOutcome.RUNNING, "install-$n", "restore-$n")
            history = QualificationJournal.append(f.journal, history.head, QualificationEvent.BEGIN, trial)
            for (phase in ExecutionPhase.entries) {
                val generation = if (phase == ExecutionPhase.INSTALL) trial.installId else trial.restoreId
                val result = QualifiedCaseExecutor.executePending(f.inventory, f.manifest,
                    f.root.resolve("cycle-$n-${phase.name.lowercase()}"), ExecutionBinding(trial.id, generation, phase, corrected),
                    f.journal, history.head, inputPath = f.rssInputs, rssOperation = syntheticRssOperation)
                assertTrue(result.passed)
            }
            history = QualificationJournal.append(f.journal, history.head, QualificationEvent.FINISH,
                trial.copy(outcome = TrialOutcome.PASSED, snapshotId = "unit-snapshot-$n", cleanScopeVerified = true,
                    restoreIsolationVerified = true, installed = required.associateWith { CheckOutcome.PASSED },
                    restored = required.associateWith { CheckOutcome.PASSED },
                    unitLines = ReleaseGate.requiredRepositories.associateWith { UnitLines(90, 100, true) },
                    evidenceManifestSha256 = hash(f.root.resolve("phase-trial-$n-restore.result.json"))))
        }
        val assessment = QualificationPolicy.assess(corrected, required, history.trials, history.corrections)
        assertEquals(2, assessment.consecutivePasses)
        assertFalse(assessment.executionAttested)
        assertEquals(listOf("trial-one"), assessment.retainedFailureIds)
        assertTrue(failureBytes.contentEquals(Files.readAllBytes(failurePath)))
        assertEquals(TrialOutcome.FAILED, history.trials.first().outcome)
    }

    @Test fun `retained v1 phase evidence remains verifiable without v2 fields`() = fixture { f ->
        val mode = PosixFilePermissions.fromString("rwx------")
        val root = Files.createDirectory(f.root.resolve("historical-unit-phase"), PosixFilePermissions.asFileAttribute(mode))
        val dir = Files.createDirectory(root.resolve("ntfy-headless"), PosixFilePermissions.asFileAttribute(mode))
        fun save(name: String, text: String): String {
            val path = dir.resolve(name)
            Files.writeString(path, text)
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
            return hash(path)
        }
        val h = "a".repeat(64)
        val invocation = CaseInvocation("legacy-unit", f.binding, "ntfy", Surface.HEADLESS, h, h, h, setOf("native-readback"))
        val intent = json.encodeToString(invocation)
        assertFalse("journey" in intent || "variant" in intent)
        save("intent.json", intent)
        val logHash = save("runner.log", "HISTORICAL UNIT FIXTURE, NOT SERVICE EVIDENCE")
        val artifacts = mapOf("protocol.json" to save("protocol.json", "UNIT ONLY"))
        val observation = NativeCaseObservation(invocationId = invocation.invocationId, serviceId = invocation.serviceId,
            surface = invocation.surface, generationId = f.binding.generationId, phase = f.binding.phase,
            assertions = mapOf("native-readback" to true), artifacts = artifacts)
        val nativeHash = save("native-result.json", json.encodeToString(observation))
        val result = QualifiedCaseResult(invocation, true, true, 0, logHash, nativeHash, artifacts, null)
        save("result.json", json.encodeToString(result))
        val resultsHash = MessageDigest.getInstance("SHA-256").digest(json.encodeToString(listOf(result)).toByteArray())
            .joinToString("") { "%02x".format(it) }
        val phase = PhaseExecution(PhaseInvocation(f.binding, root.toString(), f.head), true, 1, resultsHash, null)
        QualifiedCaseExecutor.verifyPhase(phase)
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.single().outcome)
    }

    @Test fun `semantic and legacy admission failures happen before runner effects even when the new bytes are pinned`() {
        fixture { f ->
            val original = Coverage.manifest(f.manifest)
            for ((index, bad) in listOf(
                original.copy(schemaVersion = 1),
                original.copy(cases = original.cases.filterNot { it.variant == CaseVariant.API36 }),
                original.copy(cases = original.cases.map { it.copy(assertions = setOf("fake-green")) }),
                original.copy(cases = original.cases.map { it.copy(restoreAssertions = it.assertions) })
            ).withIndex()) {
                Files.writeString(f.manifest, json.encodeToString(bad))
                val candidate = f.binding.candidate.copy(acceptanceSha256 = QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest))
                val output = f.root.resolve("refused-$index")
                assertFailsWith<IllegalArgumentException> {
                    QualifiedCaseExecutor.execute(f.inventory, f.manifest, output, f.binding.copy(candidate = candidate))
                }
                assertFalse(Files.exists(output))
                assertFailsWith<IllegalArgumentException> { CaseExecutor.execute(f.inventory, f.manifest, output) }
                assertFalse(Files.exists(output))
            }
        }
    }

    @Test fun `RSS publisher and jobs have separate predeclared original bot custody slots`(): Unit = fixture { f ->
        val cases = listOf("mastodon-rss-publisher", "rss-jobs").map { product ->
            FunctionalCase(product, Surface.HEADLESS, "real native RSS workflow", "scripts/qualified-runner.py")
        }
        val generation = f.root.resolve("q-abcdef123456")
        val custody = generation.resolve("rss/qualification-custody")
        Files.createDirectories(custody)
        var parent = generation
        while (parent != custody) {
            Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwx------"))
            parent = if (parent == generation) parent.resolve("rss") else parent.resolve("qualification-custody")
        }
        Files.setPosixFilePermissions(custody, PosixFilePermissions.fromString("rwx------"))
        fun context(slot: String, account: String): kotlinx.serialization.json.JsonObject {
            val directory = custody.resolve(slot)
            Files.createDirectory(directory)
            Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
            val token = directory.resolve("bot.token")
            Files.writeString(token, "synthetic test-only token")
            Files.setPosixFilePermissions(token, PosixFilePermissions.fromString("rw-------"))
            return kotlinx.serialization.json.buildJsonObject {
                put("fixtureId", slot); put("fixtureSyntheticAccount", account)
                put("fixtureSyntheticTokenFile", token.toString())
            }
        }
        val first = context("rssq-aaaaaaaaaaaa", "rssq_aaaaaaaaaaaa")
        val second = context("rssq-bbbbbbbbbbbb", "rssq_bbbbbbbbbbbb")
        QualifiedCaseExecutor.requireQualifiedContexts(cases,
            mapOf(cases[0].evidenceKey() to first, cases[1].evidenceKey() to second))
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.requireQualifiedContexts(cases,
                mapOf(cases[0].evidenceKey() to first, cases[1].evidenceKey() to first))
        }
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.requireQualifiedContexts(cases,
                mapOf(cases[0].evidenceKey() to first, cases[1].evidenceKey() to
                    kotlinx.serialization.json.buildJsonObject {
                        put("fixtureId", "rssq-bbbbbbbbbbbb")
                        put("fixtureSyntheticAccount", "rssq_bbbbbbbbbbbb")
                        put("fixtureSyntheticTokenFile", "/run/secrets/foreign.token")
                    }))
        }
    }

    @Test fun `qualified runners require distinct per case context before any effect`() = fixture { f ->
        val cases = Coverage.manifest(f.manifest).cases.take(2).map { it.copy(runner = "scripts/qualified-runner.py") }
        assertFailsWith<IllegalArgumentException> { QualifiedCaseExecutor.requireQualifiedContexts(cases, emptyMap()) }
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.requireQualifiedContexts(cases, mapOf(cases.first().evidenceKey() to kotlinx.serialization.json.JsonObject(emptyMap())))
        }
        assertFailsWith<IllegalArgumentException> {
            QualifiedCaseExecutor.requireQualifiedContexts(cases, cases.associate { it.evidenceKey() to kotlinx.serialization.json.JsonObject(emptyMap()) })
        }
        val scoped = kotlinx.serialization.json.buildJsonObject { put("endpoint", "https://owned.datamancy.net/") }
        QualifiedCaseExecutor.requireQualifiedContexts(cases, cases.associate { it.evidenceKey() to scoped })
        assertFalse(Files.exists(f.root.resolve("unscoped-artifacts")))
    }

    @Test fun `API34 observations cannot be relabelled as API36 and each variant has its own evidence`() {
        fixture("wrong-android-api") { f ->
            val failed = execute(f)
            assertFalse(failed.passed)
            // Pure synthetic fixtures retain declared order; production uses typed predecessors.
            val cases = Coverage.manifest(f.manifest).cases
            val firstAndroid = cases.first { it.variant == CaseVariant.API34 }
            assertEquals(cases.indexOf(firstAndroid) + 1, failed.cases)
            val result = json.decodeFromString<QualifiedCaseResult>(Files.readString(
                f.root.resolve("artifacts/${firstAndroid.evidenceKey()}/result.json")))
            assertEquals(CaseVariant.API34, result.invocation.variant)
            assertFalse(result.passed)
            assertFalse(Files.exists(f.root.resolve("artifacts/${firstAndroid.copy(variant = CaseVariant.API36).evidenceKey()}")))
        }
        fixture { f ->
            assertTrue(execute(f).passed)
            val cases = Coverage.manifest(f.manifest).cases.filter { it.serviceId == "ntfy" && it.surface == Surface.ANDROID }
            val invocations = cases.map { case -> json.decodeFromString<CaseInvocation>(Files.readString(
                f.root.resolve("artifacts/${case.evidenceKey()}/intent.json"))) }
            assertEquals(setOf(CaseVariant.API34, CaseVariant.API36), invocations.map { it.variant }.toSet())
            assertEquals(2, invocations.map { it.invocationId }.toSet().size)
        }
    }

    @Test fun `v2 definition digests include the compiled semantic policy`() = fixture { f ->
        val definition = """{"inventorySha256":"${hash(f.inventory)}","manifestSha256":"${hash(f.manifest)}","runnerHashes":{"cases/runner.py":"${hash(f.runner)}"},"requirementsSha256":"${CompletionRequirements.sha256()}"}"""
        val expected = MessageDigest.getInstance("SHA-256").digest(definition.toByteArray()).joinToString("") { "%02x".format(it) }
        assertEquals(expected, QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest))
    }

    @Test fun `historical definition digests do not silently acquire new requirements fields`() = fixture { f ->
        Files.writeString(f.manifest, json.encodeToString(CoverageManifest(1, listOf(Target("ntfy", setOf(Surface.HEADLESS))),
            listOf(FunctionalCase("ntfy", Surface.HEADLESS, "legacy", "cases/runner.py")))))
        val oldDefinition = """{"inventorySha256":"${hash(f.inventory)}","manifestSha256":"${hash(f.manifest)}","runnerHashes":{"cases/runner.py":"${hash(f.runner)}"}}"""
        val expected = MessageDigest.getInstance("SHA-256").digest(oldDefinition.toByteArray()).joinToString("") { "%02x".format(it) }
        assertEquals(expected, QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest))
    }

    @Test fun `runner only edits change definition identity even with unchanged case declarations`() = fixture { f ->
        val manifestHash = hash(f.manifest)
        Files.writeString(f.runner, Files.readString(f.runner) + "\n# a test implementation correction\n")
        assertEquals(manifestHash, hash(f.manifest))
        assertFalse(f.binding.candidate.acceptanceSha256 == QualifiedCaseExecutor.definitionSha256(f.inventory, f.manifest))
        assertFailsWith<IllegalArgumentException> { execute(f) }
        assertFalse(Files.exists(f.root.resolve("phase-trial-one-install.intent.json")))
        assertFalse(Files.exists(f.root.resolve("artifacts")))
    }

    @Test fun `CLI cannot execute or claim qualification without supervised private control`() {
        val errors = mutableListOf<String>()
        assertEquals(2, runQualifiedExecutionGate(emptyList(), errors::add, {}))
        assertEquals(1, runQualifiedExecutionGate(List(6) { "missing" }, errors::add, {}))
        fixture { f ->
            val binding = f.root.resolve("binding.json")
            Files.writeString(binding, json.encodeToString(f.binding))
            Files.setPosixFilePermissions(binding, PosixFilePermissions.fromString("rw-------"))
            val args = listOf(f.inventory.toString(), f.manifest.toString(), binding.toString(), f.journal.toString(), f.head,
                f.root.resolve("artifacts").toString())
            val output = mutableListOf<String>()
            assertEquals(1, runQualifiedExecutionGate(args, errors::add, output::add))
            assertTrue(output.isEmpty())
            assertTrue(errors.last().startsWith("NOT QUALIFIED:"))
            assertFalse(Files.exists(f.root.resolve("artifacts")))
            assertEquals(1, runQualifiedExecutionGate(args, errors::add, {}))
        }
        fixture("zero-only") { f ->
            val binding = f.root.resolve("binding.json")
            Files.writeString(binding, json.encodeToString(f.binding))
            Files.setPosixFilePermissions(binding, PosixFilePermissions.fromString("rw-------"))
            assertEquals(1, runQualifiedExecutionGate(listOf(f.inventory.toString(), f.manifest.toString(), binding.toString(),
                f.journal.toString(), f.head, f.root.resolve("artifacts").toString()), errors::add, {}))
        }
    }
}
