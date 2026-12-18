package net.datamancy.acceptance

import kotlin.system.exitProcess

/** Read-only requirements export. No execution, activation or controller interface. */
fun main(args: Array<String>) {
    if (args.firstOrNull() != "requirements") {
        System.err.println("Usage: acceptance requirements")
        exitProcess(2)
    }
    exitProcess(runRequirementsGate(args.drop(1), System.err::println, ::println))
}

internal fun runRequirementsGate(args: List<String>, error: (String) -> Unit, output: (String) -> Unit): Int {
    if (args.isNotEmpty()) {
        error("Usage: acceptance requirements")
        return 2
    }
    output(CompletionRequirements.encoded())
    return 0
}
