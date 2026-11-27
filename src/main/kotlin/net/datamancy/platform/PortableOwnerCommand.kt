package net.datamancy.platform

/** The installed owner/recovery parser. Syntactic refusal precedes any site lookup,
 * subprocess, lock or receipt read. Parsing never grants owner authority. */
@ConsistentCopyVisibility
internal data class PortableOwnerCommand private constructor(
    val operation: Operation,
    val site: String,
    val run: String,
    val bundle: String? = null,
    val episode: String? = null,
    val predecessor: String? = null,
    val capture: String? = null,
    val verification: String? = null,
    val target: String? = null,
    val invocation: String? = null,
) {
    enum class Operation(val suffix: String, val size: Int) {
        VERIFY_RELEASE("verify-release", 4), PREPARE("prepare-owned", 4), INSTALL_UNITS("install-quadlet", 5),
        SERVE("serve", 6), STATUS("status", 6), STOP("request-stop", 6), RESTART("restart", 7),
        CASE("request-case", 7), CAPTURE("capture", 7), VERIFY_CAPTURE("verify-capture", 8),
        IMPORT("import-capture", 9), RESTORE("restore", 6),
    }

    companion object {
        private val operations = Operation.entries.associateBy { "generation-portable-${it.suffix}" }
        private val siteId = Regex("[a-z](?:[a-z0-9-]{0,10}[a-z0-9])?")
        private val episodeId = Regex("e-[a-f0-9]{12}")
        private val captureId = Regex("cap-[a-f0-9]{12}")
        private val verificationId = Regex("ver-[a-f0-9]{12}")

        fun parse(args: Array<String>): PortableOwnerCommand? {
            if (args.firstOrNull() != "release") return null
            val operation = operations[args.getOrNull(1)] ?: return null
            require(args.size == operation.size) { "Wrong portable owner command argument count" }
            fun field(at: Int, name: String, shape: Regex) = args[at].also {
                require(shape.matches(it)) { "Invalid portable $name" }
            }
            val site = field(2,"site",siteId)
            val run = field(3,"run",PortableInstallContract.runId)
            val bundle = if (args.size > 4) field(4,"bundle digest",PortableInstallContract.digest) else null
            val episode = if (args.size > 5) field(5,"episode",episodeId) else null
            val base = PortableOwnerCommand(operation,site,run,bundle,episode)
            return when (operation) {
                Operation.RESTART -> base.copy(predecessor = field(6,"predecessor episode",episodeId).also {
                    require(it != episode) { "Portable restart requires a new episode" }
                })
                Operation.CASE -> base.copy(invocation = field(6,"invocation digest",PortableInstallContract.digest))
                Operation.CAPTURE, Operation.VERIFY_CAPTURE, Operation.IMPORT -> base.copy(
                    capture = field(6,"capture",captureId),
                    verification = if (args.size >= 8) field(7,"verification",verificationId) else null,
                    target = if (args.size == 9) field(8,"target run",PortableInstallContract.runId).also {
                        require(it != run) { "Portable import requires a different target run" }
                    } else null,
                )
                else -> base
            }
        }
    }
}
