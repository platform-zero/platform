package net.datamancy.acceptance

import java.nio.file.Path
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    exitProcess(if (args.firstOrNull() == "execute") runExecutionGate(args.drop(1), System.err::println, ::println)
        else runGate(args, System.err::println, ::println))
}

internal fun runExecutionGate(args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.size != 3) {
        error("Usage: acceptance execute <platform/services.json> <cases/manifest.json> <new-private-artifact-dir>")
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
        error("Usage: acceptance <platform/services.json> <acceptance/cases/manifest.json>")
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
