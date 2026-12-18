package net.datamancy.platform

import java.nio.file.Path
import kotlin.system.exitProcess

internal object CompileCanonicalGuest {
    @JvmStatic fun main(args: Array<String>) {
        try {
            require(args.size == 4) { "Expected SELECTION OCI_DIR OUTPUT_DIR SKOPEO" }
            CanonicalGuestCompiler.compile(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]), args[3])
        } catch (e: Exception) {
            System.err.println("canonical guest: ${e.message}")
            e.stackTrace.firstOrNull { it.className.startsWith("net.datamancy.platform.") }?.let {
                System.err.println("canonical guest location: ${it.fileName}:${it.lineNumber}")
            }
            exitProcess(1)
        }
    }
}
