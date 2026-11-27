package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*

/** All records below are synthetic unit fixtures. No services, clients, containers or models are executed. */
class WholeTrialEvaluatorTest {
    private val json = QualificationEvidence.json
    private val evaluator = WholeTrialEvaluator(classificationComplete = true, requireLocalScopeEvidence = false) // Historical unit-only schemas; production requires scoped local decrypt.
    private fun directory(path: Path): Path = Files.createDirectory(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    private fun put(path: Path, text: String): EvidenceFile {
        Files.writeString(path, text)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        return EvidenceFile(path.toString(), QualificationEvidence.hash(text.toByteArray()))
    }
    private data class Fixture(val root: Path, val inventory: Path, val manifest: Path,
        val definition: CoverageManifest, val candidate: CandidateIdentity, val journal: Path)
    private fun fixture(block: (Fixture) -> Unit) {
        val root = Files.createTempDirectory("whole-trial-unit-", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        try {
            val cases = directory(root.resolve("cases"))
            val runner = cases.resolve("unit.py")
            put(runner, "#!/usr/bin/python3\nraise SystemExit('Synthetic definition only; never execute this fixture')\n")
            runner.toFile().setExecutable(true)
            val inventory = root.resolve("inventory.json")
            put(inventory, json.encodeToString(Inventory(1, "unit-only", CompletionRequirements.products.sorted())))
            val required = CompletionRequirements.current().journeys
            val definition = CoverageManifest(2, required.groupBy { it.key.target }.map { (id, rows) -> Target(id, rows.map { it.key.surface }.toSet()) },
                required.map { FunctionalCase(it.key.target, it.key.surface, "unit fixture", "cases/unit.py",
                    if (it.key.surface == Surface.HEADLESS) null else "https://v3-unit.datamancy.net/", it.installAssertions,
                    it.key.journey, it.key.variant, it.restoreAssertions) })
            val manifest = cases.resolve("manifest.json")
            put(manifest, json.encodeToString(definition))
            val h = "a".repeat(64)
            val candidate = CandidateIdentity(h, h, h, QualifiedCaseExecutor.definitionSha256(inventory, manifest), h)
            block(Fixture(root, inventory, manifest, definition, candidate, root.resolve("qualification.jsonl")))
        } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    private fun prepare(f: Fixture, ordinal: Int): Pair<String, TrialCompletionEvidence> {
        val pending = QualificationTrial(ordinal, "trial-$ordinal", f.candidate, TrialOutcome.RUNNING,
            "q-${(ordinal * 2).toString(16).padStart(12, '0')}", "q-${(ordinal * 2 + 1).toString(16).padStart(12, '0')}")
        val head = if (ordinal == 1) QualificationJournal.begin(f.journal, pending).head else {
            val old = QualificationJournal.read(f.journal)
            QualificationJournal.append(f.journal, old.head, QualificationEvent.BEGIN, pending).head
        }
        fun phase(kind: ExecutionPhase): String {
            val root = directory(f.root.resolve("artifacts-$ordinal-$kind"))
            val binding = ExecutionBinding(pending.id, if (kind == ExecutionPhase.INSTALL) pending.installId else pending.restoreId, kind, f.candidate)
            fun hash(path: Path) = QualificationEvidence.hash(Files.readAllBytes(path))
            val results = f.definition.cases.sortedWith(compareBy(FunctionalCase::serviceId, { it.surface.name }, { it.journey }, { it.variant?.name })).map { case ->
                val dir = directory(root.resolve(case.evidenceKey()))
                val invocation = CaseInvocation("unit-$ordinal-$kind-${case.evidenceKey()}", binding, case.serviceId, case.surface,
                    hash(f.inventory), hash(f.manifest), hash(f.root.resolve(case.runner)), case.requiredAssertions(kind), case.journey, case.variant)
                put(dir.resolve("intent.json"), json.encodeToString(invocation))
                val log = put(dir.resolve("runner.log"), "UNIT ONLY: no runner executed")
                val artifact = put(dir.resolve("unit.txt"), "UNIT ONLY: not native service evidence")
                val observation = NativeCaseObservation(2, invocation.invocationId, case.serviceId, case.surface, binding.generationId, kind,
                    invocation.requiredAssertions.associateWith { true }, mapOf("unit.txt" to artifact.sha256), case.journey, case.variant)
                val native = put(dir.resolve("native-result.json"), json.encodeToString(observation))
                QualifiedCaseResult(invocation, true, true, 0, log.sha256, native.sha256, observation.artifacts, null).also {
                    put(dir.resolve("result.json"), json.encodeToString(it))
                }
            }
            val invocation = PhaseInvocation(binding, root.toString(), head)
            put(f.root.resolve("phase-${pending.id}-${kind.name.lowercase()}.intent.json"), json.encodeToString(invocation))
            return put(f.root.resolve("phase-${pending.id}-${kind.name.lowercase()}.result.json"), json.encodeToString(
                PhaseExecution(invocation, true, results.size, QualificationEvidence.hash(json.encodeToString(results).toByteArray()), null))).sha256
        }
        val installed = phase(ExecutionPhase.INSTALL)
        val restored = phase(ExecutionPhase.RESTORE)
        val cap = "cap-${ordinal.toString(16).padStart(12, '0')}"
        fun bundle(id: String, lineage: JsonElement?): JsonObject = buildJsonObject {
            putJsonObject("request") {
                put("id", id); put("candidateSha256", if (lineage == null) WholeTrialEvaluator.candidateSha256(f.candidate) else "e".repeat(64))
                if (lineage != null) put("releaseCandidateSha256", WholeTrialEvaluator.candidateSha256(f.candidate))
                put("store", "CANONICAL_V2")
                putJsonArray("members") { add(buildJsonObject { put("name", "$id-cohort") }) }
            }
            putJsonArray("members") { add(buildJsonObject {
                putJsonObject("member") { put("name", "$id-cohort") }
                putJsonObject("spec") { put("name", "$id-cohort"); put("store", "CANONICAL_V2"); putJsonArray("processes") {
                    add(buildJsonObject { put("id", "unit"); put("oneShot", false) })
                } }
            }) }
            if (lineage == null) putJsonObject("ownership") { putJsonObject("assembly") { putJsonArray("members") {
                add(buildJsonObject { putJsonArray("primaryCapabilities") {
                    (CompletionRequirements.products + setOf("openbao", "keykeeper", "worklane", "tuios", "pi")).sorted().forEach { add(it) }
                } })
            } } } else put("recoverySourceKopia", lineage)
        }
        val source = put(f.root.resolve("source-$ordinal.json"), bundle(pending.installId, null).toString())
        val snapshotObject = buildJsonObject { put("id", cap); put("generation", pending.installId); put("bundleSha256", source.sha256); put("snapshotId", "a".repeat(32)) }
        val snapshot = put(f.root.resolve("snapshot-$ordinal.json"), snapshotObject.toString())
        val target = put(f.root.resolve("target-$ordinal.json"), bundle(pending.restoreId, snapshotObject).toString())
        fun outcome(name: String, action: String, sha: String, fence: Boolean = false) = put(f.root.resolve("$name-$ordinal.json"), buildJsonObject {
            put("action", action); put("bundleSha256", sha); put("passed", true)
            if (fence) putJsonObject("fences") { put("${pending.restoreId}-cohort", "00000000-0000-0000-0000-000000000001") }
        }.toString())
        val reports = ReleaseGate.requiredRepositories.associateWith { repository ->
            val llvm = repository == "worklane"
            val content = if (llvm) """{"type":"llvm.coverage.json.export","data":[{"totals":{"lines":{"covered":90,"count":100}}}]}"""
                else """<?xml version="1.0"?><!DOCTYPE report SYSTEM "https://never-fetch.invalid/report.dtd"><report><counter type="LINE" covered="90" missed="10"/></report>"""
            UnitReportEvidence(put(f.root.resolve("$repository-$ordinal.coverage"), content),
                if (llvm) UnitReportFormat.LLVM_COV_JSON else UnitReportFormat.JACOCO_XML, f.candidate.implementationSha256, true)
        }
        return head to TrialCompletionEvidence(trialId = pending.id, installPhaseSha256 = installed, restorePhaseSha256 = restored,
            installBundle = source, installStage = outcome("stage", "stage", source.sha256), snapshot = snapshot, restoreBundle = target,
            restoreStage = outcome("import", "restore-import", target.sha256, true), restoreIsolation = outcome("isolation", "isolate", target.sha256, true), unitReports = reports)
    }
    private fun finish(f: Fixture, input: Pair<String, TrialCompletionEvidence>) = evaluator.finish(f.inventory, f.manifest, f.journal, input.first, input.second)

    @Test fun `production local qualification rejects legacy evidence absent decrypt and fake offsite handoff`() = fixture { f ->
        val (head, old) = prepare(f, 1)
        val strict = WholeTrialEvaluator(classificationComplete = true, requireLocalScopeEvidence = true)
        assertFails { strict.finish(f.inventory, f.manifest, f.journal, head, old) }
        assertFails { strict.finish(f.inventory, f.manifest, f.journal, head,
            old.copy(schemaVersion = 3)) }
        assertFails { strict.finish(f.inventory, f.manifest, f.journal, head,
            old.copy(schemaVersion = 3, independentOffsiteCustodyVerified = true)) }
        assertFails { strict.finish(f.inventory, f.manifest, f.journal, head,
            old.copy(schemaVersion = 3, temporaryCredentialPolicy =
                TemporaryCredentialPolicy.AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED,
                localAgeDecryptReceipt = put(f.root.resolve("not-a-native-decrypt.json"), "{}"))) }
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.last().outcome)
    }

    @Test fun `restore must bind precisely the verified original observation not a caller supplied oracle`() {
        val source = Path.of("/unit/original-install")
        val key = "ntfy--workflow--headless--native"
        val correct = buildJsonObject {
            put("sourceInvocation", source.resolve(key).resolve("intent.json").toString())
            put("sourceObservation", source.resolve(key).resolve("native-result.json").toString())
        }
        evaluator.requireOriginalSourceContext(correct, source, key)
        for (bad in listOf(correct - "sourceObservation", correct + ("sourceObservation" to JsonPrimitive("/unit/foreign/native-result.json")),
            correct + ("sourceInvocation" to JsonPrimitive("/unit/foreign/intent.json")),
            correct + ("sourceObservation" to JsonPrimitive(true)))) {
            assertFailsWith<IllegalArgumentException> { evaluator.requireOriginalSourceContext(JsonObject(bad), source, key) }
        }
    }

    @Test fun `staged observations cannot be relabelled as qualifying installation phase`() = fixture { f ->
        val (head, evidence) = prepare(f, 1)
        val path = f.root.resolve("phase-trial-1-install.result.json")
        val phase = json.decodeFromString<PhaseExecution>(Files.readString(path))
        val staged = phase.copy(invocation = phase.invocation.copy(stagedOnly = true))
        put(f.root.resolve("phase-trial-1-install.intent.json"), json.encodeToString(staged.invocation))
        val changed = put(path, json.encodeToString(staged))
        assertFails { finish(f, head to evidence.copy(installPhaseSha256 = changed.sha256)) }
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.single().outcome)
    }

    @Test fun `whole trial evaluation verifies retained evidence and selects second not third installation`() = fixture { f ->
        val first = prepare(f, 1)
        assertFails { WholeTrialEvaluator(false).finish(f.inventory, f.manifest, f.journal, first.first, first.second) }
        if (!CompletionRequirements.current().androidClassificationComplete) {
            val request = f.root.resolve("completion-request.json")
            put(request, json.encodeToString(first.second))
            assertEquals(1, runWholeTrialGate("finish-qualified", listOf(f.inventory.toString(), f.manifest.toString(),
                request.toString(), f.journal.toString(), first.first), {}, { fail("Unclassified policy must not finish a trial") }))
            put(request, json.encodeToString(f.candidate))
            assertEquals(1, runWholeTrialGate("assess-qualified", listOf(f.inventory.toString(), f.manifest.toString(),
                request.toString(), f.journal.toString(), first.first), {}, { fail("Unclassified policy must not assess a pass") }))
        }
        assertEquals(2, runWholeTrialGate("finish-qualified", emptyList(), {}, {}))
        val one = finish(f, first)
        val assessed = evaluator.assess(f.inventory, f.manifest, f.journal, one.head, f.candidate)
        assertEquals(1, assessed.assessment.consecutivePasses); assertNull(assessed.activationGeneration)
        assertFails { finish(f, first) }
        val two = finish(f, prepare(f, 2))
        val qualified = evaluator.assess(f.inventory, f.manifest, f.journal, two.head, f.candidate)
        assertEquals(2, qualified.assessment.consecutivePasses)
        assertEquals(two.trials[1].installId, qualified.activationGeneration)
        assertEquals(2, qualified.evaluationHashes.size); assertFalse(qualified.independentAcceptance)
        assertEquals(OffsiteCustodyStatus.DEFERRED_UNVERIFIED, qualified.offsiteCustodyStatus)
        assertFalse(qualified.independentOffsiteCustodyVerified) // Unit-only legacy fixture; not a production local 2/2.
        val three = finish(f, prepare(f, 3))
        assertEquals(three.trials[1].installId, evaluator.assess(f.inventory, f.manifest, f.journal, three.head, f.candidate).activationGeneration)
        Files.writeString(Path.of(first.second.snapshot.path), "corrupted unit snapshot")
        assertFails { evaluator.assess(f.inventory, f.manifest, f.journal, three.head, f.candidate) }
    }

    @Test fun `missing modified and semantically foreign lifecycle records cannot finish a pending trial`() = fixture { f ->
        val (head, evidence) = prepare(f, 1)
        fun altered(pin: EvidenceFile, replacement: Pair<String, String>) = put(f.root.resolve("altered-${java.util.UUID.randomUUID()}.json"),
            Files.readString(Path.of(pin.path)).replace(replacement.first, replacement.second))
        val invalid = listOf(evidence.copy(schemaVersion = 3), evidence.copy(trialId = "foreign"),
            evidence.copy(installPhaseSha256 = "a".repeat(64)), evidence.copy(restorePhaseSha256 = "b".repeat(64)),
            evidence.copy(snapshot = altered(evidence.snapshot, "a".repeat(32) to "bad")),
            evidence.copy(installStage = altered(evidence.installStage, "true" to "false")),
            evidence.copy(restoreIsolation = altered(evidence.restoreIsolation, "isolate" to "restore-import")),
            evidence.copy(restoreStage = altered(evidence.restoreStage, "00000000-0000-0000-0000-000000000001" to "bad")),
            evidence.copy(restoreBundle = altered(evidence.restoreBundle, "\"oneShot\":false" to "\"oneShot\":true")),
            evidence.copy(installBundle = altered(evidence.installBundle, "CANONICAL_V2" to "LEGACY")),
            evidence.copy(unitReports = emptyMap()), evidence.copy(unitReports = evidence.unitReports.mapValues { it.value.copy(unitOnly = false) }))
        for (bad in invalid) assertFails { finish(f, head to bad) }
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.last().outcome)
        assertFalse(Files.exists(f.root.resolve("trial-trial-1.evaluation.json")))
        val report = evidence.unitReports.getValue("platform")
        assertFails { evaluator.unitLines(report.copy(implementationSha256 = "b".repeat(64)), f.candidate) }
        for (xml in listOf("<report/>", "<report><counter type=\"LINE\" covered=\"89\" missed=\"11\"/></report>",
            "<report><counter type=\"LINE\" covered=\"90\" missed=\"-1\"/></report>")) {
            val pin = put(f.root.resolve("bad-coverage.xml"), xml)
            assertFails { evaluator.unitLines(report.copy(report = pin), f.candidate) }
        }
        assertEquals(TrialOutcome.PASSED, finish(f, head to evidence).trials.last().outcome)
    }

    @Test fun `schema two qualifies full cycles without coverage reports and accepts low diagnostic coverage`() = fixture { f ->
        val (head, first) = prepare(f, 1)
        val noReports = first.copy(schemaVersion = 2, unitReports = emptyMap())
        val one = finish(f, head to noReports)
        assertEquals(1, evaluator.assess(f.inventory, f.manifest, f.journal, one.head, f.candidate).assessment.consecutivePasses)
        val (secondHead, second) = prepare(f, 2)
        val report = second.unitReports.getValue("platform")
        val low = report.copy(report = put(f.root.resolve("diagnostic-low.xml"),
            """<report><counter type="LINE" covered="1" missed="99"/></report>"""))
        assertFails { evaluator.unitLines(low, f.candidate) } // Legacy schema still enforces its original policy.
        val two = finish(f, secondHead to second.copy(schemaVersion = 2, unitReports = mapOf("platform" to low)))
        val verified = evaluator.assess(f.inventory, f.manifest, f.journal, two.head, f.candidate)
        assertEquals(2, verified.assessment.consecutivePasses)
        assertEquals(two.trials[1].installId, verified.activationGeneration)
        assertEquals(2, verified.evaluationHashes.size)
        assertEquals(1L, two.trials[1].unitLines.getValue("platform").covered)
    }

    @Test fun `schema two still rejects malformed foreign and incorrectly bound optional diagnostics`() = fixture { f ->
        val (head, evidence) = prepare(f, 1)
        val report = evidence.unitReports.getValue("platform")
        val malformed = report.copy(report = put(f.root.resolve("diagnostic-invalid.xml"),
            """<report><counter type="LINE" covered="1" missed="-1"/></report>"""))
        for (reports in listOf(mapOf("foreign" to report), mapOf("platform" to malformed),
            mapOf("platform" to report.copy(implementationSha256 = "b".repeat(64))),
            mapOf("platform" to report.copy(unitOnly = false)))) {
            assertFails { finish(f, head to evidence.copy(schemaVersion = 2, unitReports = reports)) }
        }
        assertEquals(TrialOutcome.RUNNING, QualificationJournal.read(f.journal).trials.single().outcome)
        assertFalse(Files.exists(f.root.resolve("trial-trial-1.evaluation.json")))
    }

    @Test fun `lost finish acknowledgement reconciles the exact retained evaluation without overwriting it`() = fixture { f ->
        val (head, evidence) = prepare(f, 1)
        val finished = finish(f, head to evidence)
        val evaluation = f.root.resolve("trial-trial-1.evaluation.json")
        val original = Files.readAllBytes(evaluation)
        // Unit-only simulation: restore the BEGIN bytes, retaining the already-written evaluation.
        val firstLine = Files.readString(f.journal).lineSequence().first() + "\n"
        put(f.journal, firstLine)
        assertEquals(finished.trials, finish(f, head to evidence).trials)
        assertContentEquals(original, Files.readAllBytes(evaluation))
        put(f.journal, firstLine)
        Files.writeString(evaluation, "{}")
        assertFails { finish(f, head to evidence) }
    }

    @Test fun `activation consumes exact second installation once without coverage quota after revalidating evidence and transaction claim`() = fixture { f ->
        val first = prepare(f, 1).let { it.first to it.second.copy(schemaVersion = 2, unitReports = emptyMap()) }
        finish(f, first)
        val second = prepare(f, 2).let { it.first to it.second.copy(schemaVersion = 2, unitReports = emptyMap()) }
        val history = finish(f, second)
        val authority = QualifiedActivation(evaluator, f.root.resolve("consumption"))
        val deployment = ActivationDeployment(history.trials[1].installId, second.second.installBundle.sha256,
            f.candidate.sitePolicySha256, "b".repeat(64))
        val wire = Json { encodeDefaults = false }
        val entries = mutableListOf<ActivationJournalEntry>()
        fun append(phase: String, permit: String? = null): ActivationJournalEntry {
            val entry = ActivationJournalEntry("activate-unit", "c".repeat(64), phase, null,
                if (phase in setOf("PREPARED", "FROZEN")) null else history.trials[1].snapshotId, entries.lastOrNull()?.hash ?: "0".repeat(64), "", deployment, permit)
            return entry.copy(hash = QualificationEvidence.hash(wire.encodeToString(entry).toByteArray())).also { entries += it }
        }
        for (phase in listOf("PREPARED", "FROZEN", "SNAPSHOT_VERIFIED", "STAGED", "CUTOVER_RESTRICTED", "ACCEPTED")) append(phase)
        val binding = ActivationBinding("activate-unit", "c".repeat(64), entries.last().hash, deployment)
        fun verify(value: ActivationBinding = binding) = authority.verify(f.inventory, f.manifest, f.journal, history.head, f.candidate, value)
        for (bad in listOf(binding.copy(transactionId = "../foreign"), binding.copy(deployment = deployment.copy(generationId = history.trials.first().installId)),
            binding.copy(deployment = deployment.copy(bundleSha256 = "f".repeat(64))), binding.copy(deployment = deployment.copy(sitePolicySha256 = "e".repeat(64))))) assertFails { verify(bad) }
        val permit = verify(); val permitHash = QualifiedActivation.digest(permit)
        assertEquals("trial-2", permit.secondTrialId)
        val claimed = append("ACTIVATION_STARTED", permitHash)
        val journalText = entries.joinToString("\n", postfix = "\n") { wire.encodeToString(it) }
        val claimPath = f.root.resolve("activation-claim.jsonl")
        var claim = put(claimPath, journalText)
        val consumptionRoot = directory(f.root.resolve("consumption"))
        fun consume(expected: String = permitHash) = authority.consume(f.inventory, f.manifest, f.journal, history.head,
            f.candidate, binding, expected, claim, consumptionRoot)
        assertFails { consume("f".repeat(64)) }
        assertFails { authority.consume(f.inventory, f.manifest, f.journal, history.head, f.candidate, binding,
            permitHash, claim, f.root) }
        for (bad in listOf(journalText.dropLast(1), journalText.substringAfter('\n'),
            journalText.replace(requireNotNull(history.trials[1].snapshotId), "changed"), journalText.replace("ACTIVATION_STARTED", "COMMITTED"))) {
            claim = put(claimPath, bad); assertFails { consume() }
            assertFalse(Files.exists(consumptionRoot.resolve("${deployment.generationId}.consumed.json")))
        }
        claim = put(claimPath, journalText)
        val consumed = consume()
        assertEquals(claimed.hash, consumed.activationJournalHead); assertEquals(permitHash, consumed.permitSha256)
        val retained = json.decodeFromString<RetainedActivationConsumption>(Files.readString(consumptionRoot.resolve("${deployment.generationId}.consumed.json")))
        assertEquals(permit, retained.permit); assertEquals(journalText, retained.claimJournal)
        assertFails { consume() }
        val candidatePath = f.root.resolve("activation-candidate.json")
        put(candidatePath, json.encodeToString(f.candidate))
        val args = listOf(f.inventory.toString(), f.manifest.toString(), candidatePath.toString(), f.journal.toString(), history.head, json.encodeToString(binding))
        assertEquals(2, runActivationGate("unknown", args, {}, {}))
        assertEquals(2, runActivationGate("activation-verify", emptyList(), {}, {}))
        assertEquals(2, runActivationGate("activation-consume", args, {}, {}))
        if (!CompletionRequirements.current().androidClassificationComplete) {
            assertEquals(1, runActivationGate("activation-verify", args, {}, { fail("Production classification incomplete") }))
            assertEquals(1, runActivationGate("activation-consume", args + listOf(permitHash, claim.path, claim.sha256, consumptionRoot.toString()), {}, { fail("Production classification incomplete") }))
        }
        Files.writeString(Path.of(second.second.snapshot.path), "changed after admission")
        assertFails { verify() }
    }

    @Test fun `private evidence rejects aliases public modes and absent content`() = fixture { f ->
        val path = f.root.resolve("evidence")
        val pin = put(path, "private unit data")
        assertEquals("private unit data", QualificationEvidence.read(pin).decodeToString())
        val link = f.root.resolve("alias")
        Files.createLink(link, path)
        assertFails { QualificationEvidence.read(pin) }; Files.delete(link)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        assertFails { QualificationEvidence.read(pin) }
        assertFails { QualificationEvidence.read(pin.copy(sha256 = "invalid")) }
        assertFails { WholeTrialEvaluator.candidateSha256(f.candidate.copy(implementationSha256 = "invalid")) }
        assertFails { WholeTrialEvaluator.candidateSha256(f.candidate.copy(independentOffsiteCustodyVerified = true)) }
        assertFalse(f.candidate.independentOffsiteCustodyVerified)
        assertEquals(OffsiteCustodyStatus.DEFERRED_UNVERIFIED, f.candidate.offsiteCustodyStatus)
        assertEquals(QualificationScope.LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE, f.candidate.qualificationScope)
    }
}
