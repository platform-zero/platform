package net.datamancy.acceptance

import java.nio.file.Path
import kotlinx.serialization.encodeToString
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    exitProcess(when (args.firstOrNull()) {
        "requirements" -> runRequirementsGate(args.drop(1), System.err::println, ::println)
        "execute" -> runExecutionGate(args.drop(1), System.err::println, ::println)
        "execute-qualified" -> runQualifiedExecutionGate(args.drop(1), System.err::println, ::println)
        "execute-staged" -> runQualifiedExecutionGate(args.drop(1), System.err::println, ::println, stagedOnly = true)
        "finish-qualified", "assess-qualified" -> runWholeTrialGate(args.first(), args.drop(1), System.err::println, ::println)
        "activation-verify", "activation-consume" -> runActivationGate(args.first(), args.drop(1), System.err::println, ::println)
        else -> runGate(args, System.err::println, ::println)
    })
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
        QualifiedCaseExecutor.executePending(Path.of(args[0]), Path.of(args[1]), Path.of(args[5]),
            QualifiedCaseExecutor.binding(Path.of(args[2])), Path.of(args[3]), args[4],
            inputPath = args.getOrNull(6)?.let { Path.of(it) }, stagedOnly = stagedOnly)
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
