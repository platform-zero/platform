package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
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
        val binding: ExecutionBinding, val journal: Path, val head: String, val cases: Int, val firstCase: String)
    private fun fixture(mode: String = "good", withAdapter: Boolean = false, block: (Fixture) -> Unit) {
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
assert os.environ['P0V3_CASE_KEY'] == d.name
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
            val inventory = Inventory(1, "unit-fixtures-not-a-release", CompletionRequirements.products.sorted())
            val requirements = CompletionRequirements.current()
            val manifest = CoverageManifest(2, requirements.journeys.groupBy { it.key.target }.map { (id, rows) ->
                Target(id, rows.map { it.key.surface }.toSet())
            }, requirements.journeys.map {
                FunctionalCase(it.key.target, it.key.surface, "unit fixture", "cases/runner.py",
                    if (it.key.surface == Surface.HEADLESS) null else "https://v3-unit.datamancy.net/", it.installAssertions,
                    it.key.journey, it.key.variant, it.restoreAssertions,
                    adapter = if (withAdapter) "cases/runner.py" else null)
            })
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
                manifest.cases.minWith(compareBy(FunctionalCase::serviceId, { it.surface.name }, { it.journey }, { it.variant?.name })).evidenceKey()))
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    private fun execute(f: Fixture, name: String = "artifacts", timeout: Long = 10) = QualifiedCaseExecutor.executePending(
        f.inventory, f.manifest, f.root.resolve(name), f.binding, f.journal, f.head, timeout,
        mapOf("PATH" to "/untrusted/path", "HOME" to "/not-a-test-home", "XDG_RUNTIME_DIR" to "/not-a-test-runtime",
            "OPENAI_API_KEY" to "must-not-be-inherited", "P0V3_HOST_SECRET" to "must-not-be-inherited"))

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
            f.binding.copy(generationId = "restore-one", phase = ExecutionPhase.RESTORE), f.journal, f.head)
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
            f.binding, f.journal, f.head, stagedOnly = true)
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
            restoreBinding.copy(generationId = "staged-restore-one"), f.journal, f.head, stagedOnly = true)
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
        Files.writeString(path, """{"${f.firstCase}":{"credentialFile":"/unit/one-only"}}""")
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        val outcome = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("scoped"),
            f.binding, f.journal, f.head, inputPath = path)
        assertFalse(outcome.passed)
        val context = f.root.resolve("scoped/${f.firstCase}/context.json")
        assertEquals("""{"credentialFile":"/unit/one-only"}""", Files.readString(context))
        val intent = json.decodeFromString<CaseInvocation>(Files.readString(context.parent.resolve("intent.json")))
        assertEquals(hash(context), intent.contextSha256)
        Files.writeString(path, """{"${f.firstCase}":{"sourceInvocation":"/foreign"}}""")
        val staged = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, f.root.resolve("foreign"),
            f.binding, f.journal, f.head, inputPath = path, stagedOnly = true)
        assertFalse(staged.passed)
    }

    @Test fun `zero exits incorrect observations unsafe files and mutated inputs cannot qualify`() {
        for (mode in listOf("zero-only", "failed", "wrong-invocation", "wrong-generation", "wrong-phase", "false-assertion",
            "extra-assertion", "missing-assertion", "wrong-variant", "wrong-journey", "legacy-observation",
            "missing-artifact", "bad-hash", "bad-mode", "linked", "hardlink",
            "traversal", "absolute", "reserved", "changed-data", "oversized", "bad-native-mode", "bad-native-json",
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
        fixture { f -> Files.writeString(f.manifest, "{}"); assertFalse(execute(f).passed) }
        fixture { f -> f.runner.toFile().setExecutable(false); assertFalse(execute(f).passed) }
        fixture { f -> Files.writeString(f.inventory, "{}"); assertFalse(execute(f).passed) }
        fixture { f -> Files.createDirectory(f.root.resolve("artifacts")); assertFalse(execute(f).passed) }
        fixture { f ->
            val root = f.root.resolve("public-parent")
            Files.createDirectory(root)
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwxr-xr-x"))
            val result = QualifiedCaseExecutor.executePending(f.inventory, f.manifest, root.resolve("artifacts"), f.binding, f.journal, f.head)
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
            f.binding.copy(trialId = "unit-regression", generationId = "unit-regression", candidate = corrected))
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
                    f.journal, history.head)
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

    @Test fun `API34 observations cannot be relabelled as API36 and each variant has its own evidence`() {
        fixture("wrong-android-api") { f ->
            val failed = execute(f)
            assertFalse(failed.passed)
            val cases = Coverage.manifest(f.manifest).cases.sortedWith(compareBy(FunctionalCase::serviceId,
                { it.surface.name }, { it.journey }, { it.variant?.name }))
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
        val result = execute(f)
        assertFalse(result.passed)
        assertEquals(0, result.cases)
        assertFalse(Files.exists(f.root.resolve("artifacts")))
    }

    @Test fun `CLI clearly distinguishes native phase verification from full stack qualification`() {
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
            assertEquals(0, runQualifiedExecutionGate(args, errors::add, output::add))
            assertTrue(output.single().contains("not independent acceptance or 2/2"))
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
