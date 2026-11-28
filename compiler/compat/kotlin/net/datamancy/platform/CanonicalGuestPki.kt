package net.datamancy.platform

/** Same endpoint and file mapping for controller and guest. Material is never requested by the guest compiler. */
internal data class ServerTlsInputs(val host: String, val ca: String, val cert: String, val key: String) {
    fun bind(material: Map<String, String>) = mapOf(ca to material.getValue("ca.pem"),
        cert to material.getValue("web.pem"), key to material.getValue("web-key.pem"))
}

internal object CanonicalGuestPki {
    data class Output(val host: String, val kind: String, val name: String, val reader: String) {
        fun row() = "$host\t$kind\t$name\t$reader"
    }

    fun outputs(fragments: List<GraphFragment>): List<Output> {
        val pg = fragments.singleOrNull { it.product == "postgres" && it.revision == 1 } ?: return emptyList()
        val tls = FragmentRecipes.postgresTls
        val inputs = fragments.flatMap { it.inputs }.groupBy { it.name }
        val processes = fragments.flatMap { it.processes }
        require(tls.host in pg.processes.map { it.id } && tls.ca in pg.exportedInputs)
        fun output(name: String, kind: String, owner: String): Output {
            val uses = inputs.getValue(name)
            require(uses.all { it.owner == owner && it.purpose == FragmentInputPurpose.RUNTIME })
            val readers = processes.filter { p -> p.files.any { it.file == name } }
            require(readers.map { it.id }.toSet() == uses.flatMap { it.consumers }.toSet())
            // Public certificates can have multiple container UIDs; a private key cannot be made public to fit.
            val reader = if (kind == "key") readers.map { "${it.userId}:${it.groupId}" }.distinct().single() else "0:0"
            return Output(tls.host, kind, name, reader)
        }
        return buildList {
            add(output(tls.cert, "cert", pg.product)); add(output(tls.key, "key", pg.product))
            // A Postgres-only selection exports the CA but has no process mounting it.
            if (tls.ca in inputs) add(output(tls.ca, "ca", pg.product))
            fragments.singleOrNull { it.product == "firefly-iii" && it.revision == 5 }?.let { finance ->
                require(pg.product in finance.providers)
                add(output(FireflyCanonical.databaseCaInput, "ca", finance.product))
            }
        }.sortedBy { it.name }
    }
}
