package net.datamancy.acceptance

import java.nio.file.Path
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

@Serializable enum class UnitReportFormat { JACOCO_XML, LLVM_COV_JSON }
@Serializable data class UnitReportEvidence(val report: EvidenceFile, val format: UnitReportFormat,
    val implementationSha256: String, val unitOnly: Boolean)
@Serializable data class TrialCompletionEvidence(val schemaVersion: Int = 1, val trialId: String,
    val installPhaseSha256: String, val restorePhaseSha256: String,
    val installBundle: EvidenceFile, val installStage: EvidenceFile, val snapshot: EvidenceFile,
    val restoreBundle: EvidenceFile, val restoreStage: EvidenceFile, val restoreIsolation: EvidenceFile,
    val unitReports: Map<String, UnitReportEvidence>)
@Serializable data class TrialEvaluationRecord(val schemaVersion: Int = 1, val beginHead: String,
    val evidence: TrialCompletionEvidence, val trial: QualificationTrial)
@Serializable data class VerifiedQualification(val assessment: QualificationAssessment, val journalHead: String,
    val candidate: CandidateIdentity, val activationGeneration: String?, val evaluationHashes: Map<String, String>,
    val independentAcceptance: Boolean = false)

/** Reads concrete retained phase/lifecycle/build evidence; never executes a client or opens public writes. */
class WholeTrialEvaluator internal constructor(private val classificationComplete: Boolean) {
    companion object {
        fun production() = WholeTrialEvaluator(CompletionRequirements.current().androidClassificationComplete)
        /** Stable complete candidate identity used by the release generation binding. */
        fun candidateSha256(candidate: CandidateIdentity): String {
            require(candidate.valid())
            return QualificationEvidence.hash(QualificationEvidence.json.encodeToString(candidate).toByteArray())
        }
    }
    private val json = QualificationEvidence.json
    private fun obj(pin: EvidenceFile) = json.parseToJsonElement(QualificationEvidence.read(pin).decodeToString()).jsonObject
    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.also { require(it.isString) }.content
    private fun JsonObject.flag(key: String) = getValue(key).jsonPrimitive.also { require(!it.isString) }.boolean
    private fun JsonObject.optional(key: String) = get(key)?.takeUnless { it == JsonNull }

    fun unitLines(binding: UnitReportEvidence, candidate: CandidateIdentity): UnitLines {
        require(binding.unitOnly && binding.implementationSha256 == candidate.implementationSha256) { "Candidate-bound unit-only coverage required" }
        val bytes = QualificationEvidence.read(binding.report, 64L * 1024 * 1024)
        val (covered, total) = when (binding.format) {
            UnitReportFormat.JACOCO_XML -> {
                val factory = DocumentBuilderFactory.newInstance()
                factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                // JaCoCo emits a DOCTYPE; prohibit external resolution, not the declaration itself.
                factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
                factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
                factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
                factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
                factory.isXIncludeAware = false
                factory.isExpandEntityReferences = false
                val root = factory.newDocumentBuilder().parse(bytes.inputStream()).documentElement
                require(root.tagName == "report")
                val lines = (0 until root.childNodes.length).map { root.childNodes.item(it) }
                    .filterIsInstance<org.w3c.dom.Element>().filter { it.tagName == "counter" && it.getAttribute("type") == "LINE" }.single()
                val hit = lines.getAttribute("covered").toLong()
                val miss = lines.getAttribute("missed").toLong()
                require(hit >= 0 && miss >= 0)
                hit to Math.addExact(hit, miss)
            }
            UnitReportFormat.LLVM_COV_JSON -> {
                val root = json.parseToJsonElement(bytes.decodeToString()).jsonObject
                require(root.text("type") == "llvm.coverage.json.export")
                val lines = root.getValue("data").jsonArray.single().jsonObject.getValue("totals").jsonObject.getValue("lines").jsonObject
                fun number(key: String) = lines.getValue(key).jsonPrimitive.also { require(!it.isString) }.long
                number("covered") to number("count")
            }
        }
        return UnitLines(covered, total, true).also { require(it.sufficient()) { "Unit line coverage below policy" } }
    }

    private fun definitions(inventory: Path, manifest: Path, candidate: CandidateIdentity): CoverageManifest {
        require(classificationComplete) { "Official client classification is incomplete; whole-trial qualification refused" }
        require(QualifiedCaseExecutor.definitionSha256(inventory, manifest) == candidate.acceptanceSha256) { "Candidate acceptance definition changed" }
        val definition = Coverage.manifest(manifest)
        require(definition.schemaVersion == 2 && Coverage.gaps(Coverage.inventory(inventory), definition,
            manifest.toAbsolutePath().normalize().parent.parent).isEmpty()) { "Complete executable v2 coverage required" }
        return definition
    }

    private fun phase(journal: Path, pending: QualificationTrial, head: String, phase: ExecutionPhase,
        expectedHash: String, definition: CoverageManifest, inventory: Path, manifest: Path): Map<String, CheckOutcome> {
        val stem = "phase-${pending.id}-${phase.name.lowercase()}"
        val result = json.decodeFromString<PhaseExecution>(QualificationEvidence.read(EvidenceFile(
            journal.parent.resolve("$stem.result.json").toString(), expectedHash)).decodeToString())
        val invocation = json.decodeFromString<PhaseInvocation>(QualificationEvidence.bytes(journal.parent.resolve("$stem.intent.json")).decodeToString())
        require(!invocation.stagedOnly && invocation == result.invocation && invocation.journalHead == head && invocation.binding ==
            ExecutionBinding(pending.id, if (phase == ExecutionPhase.INSTALL) pending.installId else pending.restoreId, phase, pending.candidate)) {
            "Foreign phase or qualification head"
        }
        val results = QualifiedCaseExecutor.verifyPhase(result)
        val declared = definition.cases.associateBy { it.evidenceKey() }
        require(results.map { it.invocation.evidenceKey() }.toSet() == declared.keys && results.size == declared.size) { "Incomplete required phase case set" }
        val inventoryHash = QualificationEvidence.hash(java.nio.file.Files.readAllBytes(inventory))
        val manifestHash = QualificationEvidence.hash(java.nio.file.Files.readAllBytes(manifest))
        val suite = manifest.toAbsolutePath().normalize().parent.parent.toRealPath()
        for (entry in results) {
            val case = declared.getValue(entry.invocation.evidenceKey())
            require(entry.invocation.requiredAssertions == case.requiredAssertions(phase) &&
                entry.invocation.inventorySha256 == inventoryHash && entry.invocation.manifestSha256 == manifestHash &&
                entry.invocation.runnerSha256 == QualificationEvidence.hash(java.nio.file.Files.readAllBytes(suite.resolve(case.runner)))) {
                "Phase differs from pinned semantic definition"
            }
        }
        return declared.keys.associateWith { CheckOutcome.PASSED }
    }

    private fun members(bundle: JsonObject, generation: String, candidate: CandidateIdentity, restored: Boolean): Set<String> {
        val request = bundle.getValue("request").jsonObject
        val releaseCandidate = if (restored) request.text("releaseCandidateSha256") else request.text("candidateSha256")
        require(request.text("id") == generation && releaseCandidate == candidateSha256(candidate) &&
            request.text("candidateSha256").matches(Regex("[a-f0-9]{64}"))) { "Foreign generation candidate" }
        val pins = bundle.getValue("members").jsonArray
        require(pins.size in 1..64)
        val names = pins.map { value ->
            val pin = value.jsonObject
            val name = pin.getValue("member").jsonObject.text("name")
            val spec = pin.getValue("spec").jsonObject
            require(name.startsWith("$generation-") && name.matches(Regex("q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,23}")) && spec.text("name") == name)
            require((spec.optional("store") ?: JsonPrimitive("LEGACY")) == (request.optional("store") ?: JsonPrimitive("LEGACY")))
            if (restored) require(spec.getValue("processes").jsonArray.all { it.jsonObject.optional("oneShot") != JsonPrimitive(true) }) {
                "Restored generation still contains initializer processes"
            }
            name
        }
        require(names.distinct().size == names.size)
        require(request.getValue("members").jsonArray.map { it.jsonObject.text("name") }.toSet() == names.toSet())
        return names.toSet()
    }

    private fun outcome(pin: EvidenceFile, action: String, bundleHash: String, members: Set<String>? = null) {
        val value = obj(pin)
        require(value.text("action") == action && value.text("bundleSha256") == bundleHash && value.flag("passed")) { "Missing successful controller outcome" }
        if (members != null) require(value.getValue("fences").jsonObject.let { fences ->
            fences.keys == members && fences.values.all { it.jsonPrimitive.isString &&
                it.jsonPrimitive.content.matches(Regex("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")) }
        }) { "Complete target isolation required" }
    }

    private fun evaluate(inventory: Path, manifest: Path, journal: Path, pending: QualificationTrial,
        head: String, evidence: TrialCompletionEvidence): QualificationTrial {
        require(evidence.schemaVersion == 1 && evidence.trialId == pending.id && pending.outcome == TrialOutcome.RUNNING)
        val definition = definitions(inventory, manifest, pending.candidate)
        val installed = phase(journal, pending, head, ExecutionPhase.INSTALL, evidence.installPhaseSha256, definition, inventory, manifest)
        val restored = phase(journal, pending, head, ExecutionPhase.RESTORE, evidence.restorePhaseSha256, definition, inventory, manifest)
        val source = obj(evidence.installBundle)
        members(source, pending.installId, pending.candidate, false)
        require(source.optional("recoverySourceArchiveSha256") == null && source.optional("recoverySourceKopia") == null && source.optional("ownership") != null) {
            "Fresh ownership-bound installation required"
        }
        val capabilities = source.getValue("ownership").jsonObject.getValue("assembly").jsonObject.getValue("members").jsonArray
            .flatMap { it.jsonObject.getValue("primaryCapabilities").jsonArray.map { p -> p.jsonPrimitive.content } }
        require(capabilities.size == capabilities.distinct().size && capabilities.toSet() ==
            Coverage.inventory(inventory).products.toSet() + setOf("openbao", "keykeeper", "worklane", "tuios", "pi")) { "Incomplete canonical release capabilities" }
        outcome(evidence.installStage, "stage", evidence.installBundle.sha256)
        val snapshot = obj(evidence.snapshot)
        val snapshotId = snapshot.text("id")
        require(snapshotId.matches(Regex("cap-[a-f0-9]{12}")) && snapshot.text("generation") == pending.installId &&
            snapshot.text("bundleSha256") == evidence.installBundle.sha256 && snapshot.text("snapshotId").matches(Regex("[a-f0-9]{32,64}"))) {
            "Snapshot does not belong to the installed generation"
        }
        val target = obj(evidence.restoreBundle)
        val targets = members(target, pending.restoreId, pending.candidate, true)
        require(target.optional("ownership") == null && target.optional("recoverySourceArchiveSha256") == null &&
            target.getValue("recoverySourceKopia") == snapshot) { "Wrong restore lineage or inherited site authority" }
        outcome(evidence.restoreStage, "restore-import", evidence.restoreBundle.sha256, targets)
        outcome(evidence.restoreIsolation, "isolate", evidence.restoreBundle.sha256, targets)
        require(evidence.unitReports.keys == ReleaseGate.requiredRepositories)
        val lines = evidence.unitReports.mapValues { (repository, report) ->
            require(report.format == if (repository == "worklane") UnitReportFormat.LLVM_COV_JSON else UnitReportFormat.JACOCO_XML)
            unitLines(report, pending.candidate)
        }
        return pending.copy(outcome = TrialOutcome.PASSED, snapshotId = snapshotId, cleanScopeVerified = true,
            restoreIsolationVerified = true, installed = installed, restored = restored, unitLines = lines)
    }

    /** A retained evaluation can be reconciled after a lost FINISH acknowledgement; it is never overwritten. */
    fun finish(inventory: Path, manifest: Path, journal: Path, expectedHead: String, evidence: TrialCompletionEvidence): QualificationHistory {
        val history = QualificationJournal.read(journal, expectedHead)
        val pending = history.trials.last()
        val completed = evaluate(inventory, manifest, journal, pending, expectedHead, evidence)
        val record = TrialEvaluationRecord(beginHead = expectedHead, evidence = evidence, trial = completed)
        val encoded = json.encodeToString(record)
        val path = journal.parent.resolve("trial-${pending.id}.evaluation.json")
        if (java.nio.file.Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            require(QualificationEvidence.bytes(path).contentEquals(encoded.toByteArray())) { "Different or uncertain trial evaluation retained" }
        } else QualificationEvidence.save(path, encoded)
        return QualificationJournal.append(journal, expectedHead, QualificationEvent.FINISH,
            trial = completed.copy(evidenceManifestSha256 = QualificationEvidence.hash(encoded.toByteArray())))
    }

    fun assess(inventory: Path, manifest: Path, journal: Path, expectedHead: String, candidate: CandidateIdentity): VerifiedQualification =
        withAssessment(inventory, manifest, journal, expectedHead, candidate) { verified, _ -> verified }

    /** Keep qualification history locked through authority consumption, not just while calculating the streak. */
    internal fun <T> withAssessment(inventory: Path, manifest: Path, journal: Path, expectedHead: String,
        candidate: CandidateIdentity, action: (VerifiedQualification, QualificationHistory) -> T): T =
        QualificationJournal.withLockedHistory(journal, expectedHead) { history ->
            val definition = definitions(inventory, manifest, candidate)
            val assessment = QualificationPolicy.assess(candidate, definition.cases.map { it.evidenceKey() }.toSet(), history.trials, history.corrections)
            val hashes = linkedMapOf<String, String>()
            // Reverify the entire current passing streak, including later successes; never hide a later corrupt result.
            if (assessment.eligibleForAiEvaluation) {
                val first = history.trials.indexOfFirst { it.id == assessment.qualifyingTrialIds.first() }
                for (trial in history.trials.drop(first)) {
                    val bytes = QualificationEvidence.read(EvidenceFile(journal.parent.resolve("trial-${trial.id}.evaluation.json").toString(),
                        requireNotNull(trial.evidenceManifestSha256)))
                    val record = json.decodeFromString<TrialEvaluationRecord>(bytes.decodeToString())
                    val begin = history.entries.single { it.event == QualificationEvent.BEGIN && it.trial?.id == trial.id }
                    require(record.schemaVersion == 1 && record.beginHead == begin.sha256)
                    val checked = evaluate(inventory, manifest, journal, requireNotNull(begin.trial), begin.sha256, record.evidence)
                    require(record.trial == checked && checked.copy(evidenceManifestSha256 = trial.evidenceManifestSha256) == trial) { "Trial evaluation changed" }
                    hashes[trial.id] = trial.evidenceManifestSha256
                }
            }
            action(VerifiedQualification(assessment, history.head, candidate,
                assessment.qualifyingTrialIds.lastOrNull()?.let { id -> history.trials.single { it.id == id }.installId }, hashes), history)
        }
}
