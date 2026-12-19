package net.datamancy.platform

/** A consumer meets this daemon on an existing link, rather than extending the daemon's networks. */
internal data class GuestEndpoint(val provider: String, val daemon: String, val network: String)

internal object GuestNetworks {
    fun memberships(id: String, local: List<String>, attachments: Map<String, Set<String>>) =
        (local + attachments[id].orEmpty()).distinct()

    internal fun validateClosure(definitions: List<GraphFragment>): Map<String, Set<String>> {
        val providers = definitions.associateBy { it.product }
        require(providers.size == definitions.size) { "Select only one fragment revision per product" }
        val processes = definitions.flatMap { it.processes }
        require(processes.map { it.id }.distinct().size == processes.size) { "Duplicate guest process ID" }
        val attachments = linkedMapOf<String, MutableSet<String>>()
        for (f in definitions) {
            val missing = f.providers - providers.keys
            require(missing.isEmpty()) { "Missing providers for ${f.product}: ${missing.joinToString()}" }
            f.existingEndpoints?.let { links ->
                require(links.all { it.provider in f.providers && it.network in f.networks })
                require(links.map { it.provider }.toSet() == f.providerNetworks.filterValues { it.isNotEmpty() }.keys)
            }
            for (provider in f.providers) {
                val realProcesses = providers.getValue(provider).processes
                val explicit = f.providerProcesses[provider]
                require(realProcesses.map { it.id }.containsAll(explicit.orEmpty())) {
                    "${f.product} requires process IDs not supplied by $provider"
                }
                val networks = f.providerNetworks[provider].orEmpty()
                if (networks.isNotEmpty()) {
                    val endpoints = realProcesses.filter { !it.oneShot && it.id in (explicit ?: listOf(provider)) }
                    require(endpoints.isNotEmpty()) { "Provider network for ${f.product} has no $provider daemon to attach" }
                    val links = f.existingEndpoints?.filter { it.provider == provider }
                    if (links != null) {
                        require(links.map { it.daemon }.toSet() == endpoints.map { it.id }.toSet() &&
                            links.map { it.network }.toSet() == networks.toSet()) { "Incomplete endpoint binding for $provider" }
                    }
                    for (endpoint in endpoints) {
                        val scoped = if (links == null) networks else networks.filter { network ->
                            GuestEndpoint(provider, endpoint.id, network) in links
                        }.also { require(endpoint.networks.containsAll(it)) { "Cannot extend existing endpoint ${endpoint.id}" } }
                        attachments.getOrPut(endpoint.id, ::linkedSetOf).addAll(scoped)
                    }
                }
            }
            val own = f.install.processes.toSet()
            for (dep in f.install.dependencies.values.flatten().toSet() - own) {
                require(f.providers.any { provider -> dep in (f.providerProcesses[provider].orEmpty() + provider) &&
                    dep in providers.getValue(provider).install.processes }) {
                    "${f.product} requires undeclared or missing provider process $dep"
                }
            }
            for (input in f.inputs.filter { it.owner != f.product }) {
                val owner = providers.getValue(input.owner)
                require(input.name in owner.exportedInputs || (input.purpose == FragmentInputPurpose.RUNTIME &&
                    owner.inputs.any { it.name == input.name && it.owner == owner.product && it.purpose == input.purpose })) {
                    "${input.owner} neither declared nor exported site input ${input.name} for ${f.product}"
                }
            }
        }
        for ((name, uses) in definitions.flatMap { it.inputs }.groupBy { it.name }) {
            require(uses.map { it.owner to it.purpose }.distinct().size == 1) {
                "Conflicting owners or purposes for site input $name"
            }
        }
        GuestBootstrapLinks.validate(definitions, attachments)
        for ((name, uses) in definitions.flatMap { f -> f.networks.map { it to f } }.groupBy({ it.first }, { it.second })) {
            if (uses.size == 1) continue
            if (name == GuestBootstrapLinks.network) continue // validated above, including inherited links
            // A shared bus can have several declared peers (e.g. metrics-private), but no
            // fragment may join it merely by spelling the same network name.
            val connected = mutableSetOf(uses.first().product)
            do {
                val before = connected.size
                for (from in uses) for (to in uses) {
                    if (name !in from.providerNetworks[to.product].orEmpty()) continue
                    if (from.product in connected || to.product in connected) connected.addAll(listOf(from.product, to.product))
                }
            } while (connected.size != before)
            require(connected.size == uses.size) { "Undeclared peer of shared network $name: ${uses.map { it.product } - connected}" }
        }
        DependencyOrder.resolve(definitions.flatMap { it.install.dependencies.entries }.associate { it.toPair() })
        return attachments
    }
}
