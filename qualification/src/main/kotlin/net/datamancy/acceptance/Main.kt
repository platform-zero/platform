package net.datamancy.acceptance

import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonObject
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    exitProcess(when (args.firstOrNull()) {
        "requirements" -> runRequirementsGate(args.drop(1), System.err::println, ::println)
        "definition-preflight" -> runDefinitionPreflightGate(args.drop(1), System.err::println, ::println)
        "portable-projection-offline" -> runPortableProjectionOffline(args.drop(1), System.err::println, ::println)
        "stage-source-suite" -> runStageSourceSuiteGate(args.drop(1), System.err::println, ::println)
        "definition-preimage" -> runDefinitionPreimageGate(args.drop(1), System.err::println) {
            System.out.write(it); System.out.flush()
        }
        "execute" -> runExecutionGate(args.drop(1), System.err::println, ::println)
        "begin-qualified" -> runBeginQualifiedGate(args.drop(1), System.err::println, ::println)
        "execute-qualified" -> runQualifiedExecutionGate(args.drop(1), System.err::println, ::println)
        "check-appliance-browser-case", "execute-appliance-browser-case" -> runApplianceBrowserGate(
            args.first().startsWith("check-"), args.drop(1), System.err::println)
        "execute-portable-case" -> runPortableCaseGate(args.drop(1), System.err::println, ::println)
        "execute-staged" -> runQualifiedExecutionGate(args.drop(1), System.err::println, ::println, stagedOnly = true)
        "finish-qualified", "assess-qualified" -> runWholeTrialGate(args.first(), args.drop(1), System.err::println, ::println)
        "activation-verify", "activation-consume" -> runActivationGate(args.first(), args.drop(1), System.err::println, ::println)
        else -> runGate(args, System.err::println, ::println)
    })
}

internal fun runApplianceBrowserGate(checkOnly: Boolean, args: List<String>, error: (String) -> Unit): Int {
    if (args.size != 10) {
        error("Expected: MANIFEST CASE IMAGE IMAGE_SHA NEW_CASE_DIR CHROMIUM CHROMIUM_SHA PLAYWRIGHT NOTICE " +
            if (checkOnly) "--no-effects" else "<case-specific policy flag; Alertmanager/ntfy require their complete original policy records>")
        return 2
    }
    return try {
        val command = QualifiedCaseExecutor.applianceBrowserCommand(Path.of(args[0]), args[1], checkOnly, args.drop(2))
        val builder = ProcessBuilder(command).inheritIO().redirectInput(Path.of("/dev/null").toFile())
        // Do not inherit controller credentials, proxy switches, NODE_OPTIONS or PATH overrides.
        builder.environment().clear()
        builder.environment().putAll(mapOf("PATH" to "/usr/sbin:/usr/bin:/sbin:/bin", "LANG" to "C.UTF-8",
            "HOME" to System.getProperty("user.home")))
        // The only extra input is a path, not a recovery identity or a secret value.
        if (!checkOnly) System.getenv("P0_SITE_RECOVERY_STORE")?.let {
            builder.environment()["P0_SITE_RECOVERY_STORE"] = it
        }
        val child = builder.start()
        val stop = Thread { child.destroy(); child.waitFor(300, java.util.concurrent.TimeUnit.SECONDS) }
        Runtime.getRuntime().addShutdownHook(stop)
        try { child.waitFor() } finally {
            if (child.isAlive) stop.run()
            Runtime.getRuntime().removeShutdownHook(stop)
        }
    } catch (_: Exception) {
        error("Scoped appliance browser case refused; retain any original attempt")
        1
    }
}

/** Cross-reader check only. No socket connection, suite admission, or BEGIN. */
internal fun runPortableProjectionOffline(args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.size != 7) return 2
    return try {
        val site = PortableAcceptanceSite.read(Path.of(args[0]),args[1])
        site.requireBinding(args[2],args[3],args[4],args[5],args[6])
        site.requireRoute("https://${site.host("files")}","files")
        site.requireRoute("https://${site.host("office")}","office")
        output("OFFLINE portable projection verified: ${site.siteId} ${site.generation}")
        0
    } catch (failure: Exception) {
        error("Portable projection refused (${failure.javaClass.simpleName}); no qualification effect")
        1
    }
}

@Serializable internal data class QualificationBeginBinding(val schemaVersion: Int = 1,
    val trialId: String, val installId: String, val restoreId: String)

/** A definition identity is not a BEGIN, implementation claim, or phase result. */
@Serializable internal data class DefinitionPreflight(val schemaVersion: Int = 1,
    val definitionSha256: String?, val coverageGapCount: Int, val coverageGaps: List<String>,
    val qualificationEvidenceProduced: Boolean = false)

/** Compute the SAME inventory/manifest/runner/requirements digest as BEGIN, without
 * writing a sidecar, issuing a credential, or treating a missing phase as implemented.
 * A usable engineering hash is emitted even when coverage is incomplete; exit 1
 * and the exact gaps prevent interpreting it as qualification readiness. */
internal fun runDefinitionPreflightGate(args: List<String>, error: (String) -> Unit,
    output: (String) -> Unit): Int {
    if (args.size != 2) {
        error("Usage: acceptance definition-preflight <products.json> <cases/manifest.json>")
        return 2
    }
    return try {
        val inventory = Path.of(args[0]); val manifest = Path.of(args[1])
        val gaps = Coverage.gaps(Coverage.inventory(inventory), Coverage.manifest(manifest),
            manifest.toAbsolutePath().normalize().parent.parent)
        // Report missing implemented phases even when a runner is absent, so a
        // definition cannot be hashed. Never invent a digest for missing bytes.
        val definition = runCatching { QualifiedCaseExecutor.definitionSha256(inventory, manifest) }.getOrNull()
        output(QualificationEvidence.json.encodeToString(DefinitionPreflight(
            definitionSha256 = definition, coverageGapCount = gaps.size, coverageGaps = gaps)))
        if (gaps.isEmpty() && definition != null) 0 else 1
    } catch (_: Exception) {
        error("Definition preflight refused; no trial, qualification or phase result created")
        1
    }
}

/** New immutable source copy, not a chmod of the worktree or a BEGIN. Its
 * accurate nonzero coverage gaps remain visible and block qualification. */
internal fun runStageSourceSuiteGate(args:List<String>,error:(String)->Unit,
    output:(String)->Unit):Int {
    if(args.size!=3) {
        error("Usage: acceptance stage-source-suite <products> <manifest> <NEW-owned-destination>")
        return 2
    }
    return try {
        val staged=QualifiedCaseExecutor.stageSourceSuite(
            Path.of(args[0]),Path.of(args[1]),Path.of(args[2]))
        output(QualificationEvidence.json.encodeToString(staged))
        0 // Staging is not qualification readiness; gaps stay in the response.
    } catch(_:Exception) {
        error("Source suite staging refused; retain any partial copy, no replay or qualification")
        1
    }
}

/** Raw EXACT existing schema-2 producer bytes; stdout has NO transport LF.
 * Read-only engineering identity, never a qualification readiness assertion. */
internal fun runDefinitionPreimageGate(args:List<String>,error:(String)->Unit,
    output:(ByteArray)->Unit):Int {
    if(args.size!=2) {
        error("Usage: acceptance definition-preimage <products.json> <cases/manifest.json>")
        return 2
    }
    return try {
        val bytes=QualifiedCaseExecutor.definitionPreimage(Path.of(args[0]),Path.of(args[1]))
        val fields=QualificationEvidence.json.parseToJsonElement(
            bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(fields.keys==setOf("inventorySha256","manifestSha256","runnerHashes","requirementsSha256") &&
            bytes.isNotEmpty() && bytes.last()!='\n'.code.toByte()) {
            "Schema-2 original definition preimage required"
        }
        output(bytes)
        0
    } catch (_:Exception) {
        error("Definition preimage refused; no journal, credential or phase result created")
        1
    }
}

/** Durable BEGIN precedes *all* effects; no operator-provided success flags or
 * caller-selected prior passing pair. Exact candidate definition includes runner bytes.
 * The owner must retain returned head and use it for all following phase requests.
 */
internal fun runBeginQualifiedGate(args: List<String>, error: (String) -> Unit,
    output: (String) -> Unit): Int {
    if (args.size != 6) {
        error("Usage: acceptance begin-qualified <products> <manifest> <private-candidate> <private-journal> <NEW-or-expected-head> <private-trial-binding>")
        return 2
    }
    return try {
        val inventory = Path.of(args[0]); val manifest = Path.of(args[1])
        val candidate = QualificationEvidence.json.decodeFromString<CandidateIdentity>(
            QualificationEvidence.bytes(Path.of(args[2])).decodeToString(throwOnInvalidSequence = true))
        val binding = QualificationEvidence.json.decodeFromString<QualificationBeginBinding>(
            QualificationEvidence.bytes(Path.of(args[5])).decodeToString(throwOnInvalidSequence = true))
        require(binding.schemaVersion == 1 && candidate.valid() &&
            binding.trialId.matches(Regex("[a-z][a-z0-9-]{0,95}")) &&
            listOf(binding.installId, binding.restoreId).all { it.matches(Regex("q-[a-f0-9]{12}")) } &&
            binding.installId != binding.restoreId &&
            Coverage.gaps(Coverage.inventory(inventory), Coverage.manifest(manifest),
                manifest.toAbsolutePath().normalize().parent.parent).isEmpty() &&
            candidate.acceptanceSha256 == QualifiedCaseExecutor.definitionSha256(inventory, manifest)) {
            "Incomplete frozen candidate, executable coverage or fresh trial identity"
        }
        val journal = Path.of(args[3]); val before = args[4]
        val ordinal = if (before == "NEW") 1 else QualificationJournal.read(journal, before).trials.size + 1
        val trial = QualificationTrial(ordinal, binding.trialId, candidate, TrialOutcome.RUNNING,
            binding.installId, binding.restoreId)
        val history = if (before == "NEW") QualificationJournal.begin(journal, trial)
            else QualificationJournal.append(journal, before, QualificationEvent.BEGIN, trial)
        output(QualificationEvidence.json.encodeToString(mapOf("trialId" to trial.id,
            "journalHead" to history.head)))
        0
    } catch (interrupted: InterruptedException) {
        Thread.currentThread().interrupt(); error("Trial BEGIN interrupted; inspect journal before any retry"); 1
    } catch (_: Exception) {
        error("Trial BEGIN refused; inspect journal/intent before any new trial, never replay effects"); 1
    }
}

/** Non-secret binding JSON is passed directly; candidate, claim, history and consumption files remain private. */
internal fun runActivationGate(command: String, args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if ((command == "activation-verify" && args.size != 6) || (command == "activation-consume" && args.size != 10) ||
        command !in setOf("activation-verify", "activation-consume")) {
        error("Usage: acceptance activation-verify|activation-consume <products> <manifest> <private-candidate> <private-journal> <expected-head> <binding-json> [<permit-sha> <claim-journal> <claim-file-sha> <private-consumption-directory>]")
        return 2
    }
    return try {
        require(args[5].length in 1..4096)
        val json = QualificationEvidence.json
        val candidate = json.decodeFromString<CandidateIdentity>(QualificationEvidence.bytes(Path.of(args[2])).decodeToString())
        val binding = json.decodeFromString<ActivationBinding>(args[5])
        val authority = QualifiedActivation.production()
        if (command == "activation-verify") output(json.encodeToString(authority.verify(Path.of(args[0]), Path.of(args[1]),
            Path.of(args[3]), args[4], candidate, binding)))
        else output(json.encodeToString(authority.consume(Path.of(args[0]), Path.of(args[1]), Path.of(args[3]), args[4], candidate,
            binding, args[6], EvidenceFile(args[7], args[8]), Path.of(args[9]))))
        0
    } catch (interrupted: InterruptedException) {
        Thread.currentThread().interrupt(); error("Activation authorization interrupted; retained consumption must not be replayed"); 1
    } catch (_: Exception) { error("Activation authorization refused; evidence, transaction or single-use consumption is incomplete or changed"); 1 }
}

/** Controller-facing evidence consumption only. Does not launch runners or grant activation authority. */
internal fun runWholeTrialGate(command: String, args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.size != 5 || command !in setOf("finish-qualified", "assess-qualified")) {
        error("Usage: acceptance finish-qualified|assess-qualified <products.json> <cases/manifest.json> <private-evidence-or-candidate.json> <private-journal.jsonl> <expected-head-sha256>")
        return 2
    }
    return try {
        val json = QualificationEvidence.json
        val request = QualificationEvidence.bytes(Path.of(args[2])).decodeToString(throwOnInvalidSequence = true)
        val evaluator = WholeTrialEvaluator.production()
        if (command == "finish-qualified") {
            val history = evaluator.finish(Path.of(args[0]), Path.of(args[1]), Path.of(args[3]), args[4],
                json.decodeFromString<TrialCompletionEvidence>(request))
            output(json.encodeToString(mapOf("trialId" to history.trials.last().id, "journalHead" to history.head)))
            0
        } else {
            val verified = evaluator.assess(Path.of(args[0]), Path.of(args[1]), Path.of(args[3]), args[4],
                json.decodeFromString<CandidateIdentity>(request))
            output(json.encodeToString(verified))
            if (verified.assessment.eligibleForAiEvaluation) 0 else 1
        }
    } catch (_: Exception) {
        error("NOT QUALIFIED: whole-trial evidence or client classification incomplete; retain pending history and reconcile, never manufacture a passing result")
        1
    }
}

/** Emits the compiled minimum policy only; never manufactures executable cases or observations. */
internal fun runRequirementsGate(args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.isNotEmpty()) {
        error("Usage: acceptance requirements")
        return 2
    }
    output(CompletionRequirements.encoded())
    return 0
}

internal fun runQualifiedExecutionGate(args: List<String>, error: (String) -> Unit, output: (String) -> Unit,
                                      stagedOnly: Boolean = false): Int {
    if (args.size !in 6..7) {
        error("Usage: acceptance ${if (stagedOnly) "execute-staged" else "execute-qualified"} <products.json> <cases/manifest.json> <private-binding.json> <private-journal.jsonl> <expected-head-sha256> <new-private-artifact-dir> [private-case-context-map.json]")
        return 2
    }
    val result = try {
        val operation = if (stagedOnly) "execute-staged" else "execute-qualified"
        // Only the supervised controller supplies the private stdin bootstrap. Never expose it to runners.
        require(System.getenv("P0V3_QUALIFICATION_CONTROL") == "1") { "Private control required" }
        QualificationControlClient.open(operation, args).use { control ->
            val callbacks = QualificationControlOperations(control)
            QualifiedCaseExecutor.executePending(Path.of(args[0]), Path.of(args[1]), Path.of(args[5]),
                QualifiedCaseExecutor.binding(Path.of(args[2])), Path.of(args[3]), args[4],
                inputPath = args.getOrNull(6)?.let { Path.of(it) }, stagedOnly = stagedOnly,
                rssOperation = callbacks, nativeOperation = callbacks, caseLifecycle = callbacks)
        }
    } catch (_: Exception) {
        error("NOT QUALIFIED: phase admission or evidence failed; retain intents, diagnose and reconcile before a fresh attempt")
        return 1
    }
    if (!result.passed) {
        error("NOT QUALIFIED: native checks failed; correct the defect and use a fresh reconciled trial, not a phase replay")
        return 1
    }
    output("${result.cases} native assertion records verified for ${if (stagedOnly) "STAGED ONLY" else result.invocation.binding.phase}; automated evidence, not independent acceptance or 2/2 qualification")
    return 0
}

internal fun runPortableCaseGate(args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.size != 7) return 2
    return try {
        require(System.getenv("P0V3_QUALIFICATION_CONTROL") == "1") { "Original retained owner control required" }
        QualificationControlClient.open("execute-portable-case",args).use { control ->
            val result = QualifiedCaseExecutor.executePortableCase(Path.of(args[0]),Path.of(args[1]),Path.of(args[5]),
                control.binding,Path.of(args[3]),args[4],Path.of(args[6]),QualificationControlOperations(control))
            if (result.passed) { output("Selected portable case passed; no trial completion or qualification"); 0 }
            else { error("Selected portable case failed; retain the original evidence and do not replay"); 1 }
        }
    } catch (_: Exception) {
        error("Selected portable case refused; no qualification result")
        1
    }
}

internal fun runExecutionGate(args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.size != 3) {
        error("Usage: acceptance execute <platform/products.json> <cases/manifest.json> <new-private-artifact-dir>")
        return 2
    }
    val results = try {
        CaseExecutor.execute(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]))
    } catch (_: Exception) {
        error("NOT ACCEPTED: declared runners could not all execute; inspect private artifacts")
        return 1
    }
    val failed = results.filterNot(CaseResult::passed)
    if (failed.isNotEmpty()) {
        error("NOT ACCEPTED: ${failed.size} functional runner(s) exited unsuccessfully")
        return 1
    }
    output("${results.size} declared runners exited zero; this is NOT restore or 2/2 release evidence")
    return 0
}

/** Exit status alone never attests that the declared journeys actually ran. */
internal fun runGate(args: Array<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.size != 2) {
        error("Usage: acceptance <platform/products.json> <acceptance/cases/manifest.json>")
        return 2
    }
    val inventory = Coverage.inventory(Path.of(args[0]))
    val manifestPath = Path.of(args[1]).toAbsolutePath().normalize()
    val manifest = Coverage.manifest(manifestPath)
    val gaps = Coverage.gaps(inventory, manifest, manifestPath.parent.parent)
    if (gaps.isNotEmpty()) {
        error("NOT ACCEPTED: ${gaps.size} missing or invalid checks")
        gaps.forEach(error)
        return 1
    }
    // Structural completeness does not mean tests have run.
    output("Coverage declarations complete; execute every real runner before claiming acceptance")
    return 0
}
