package net.datamancy.acceptance

import java.nio.file.Path
import kotlin.system.exitProcess

fun main(args: Array<String>) { exitProcess(runGate(args, System.err::println, ::println)) }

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
