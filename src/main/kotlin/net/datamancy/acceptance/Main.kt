package net.datamancy.acceptance

import java.nio.file.Path
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    if (args.size != 2) {
        System.err.println("Usage: acceptance <platform/services.json> <acceptance/cases/manifest.json>")
        exitProcess(2)
    }
    val inventory = Coverage.inventory(Path.of(args[0]))
    val manifestPath = Path.of(args[1]).toAbsolutePath().normalize()
    val manifest = Coverage.manifest(manifestPath)
    val gaps = Coverage.gaps(inventory, manifest, manifestPath.parent.parent)
    if (gaps.isNotEmpty()) {
        System.err.println("NOT ACCEPTED: ${gaps.size} missing or invalid checks")
        gaps.forEach { System.err.println("- $it") }
        exitProcess(1)
    }
    // Structural completeness does not mean tests have run.
    println("Coverage declarations complete; execute every real runner before claiming acceptance")
}
