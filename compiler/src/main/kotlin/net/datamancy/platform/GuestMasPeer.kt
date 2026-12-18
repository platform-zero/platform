package net.datamancy.platform

/** Build opt-in for a separate fresh disposable image, not a change to installed units. */
internal object GuestMasPeer {
    const val net = "mas-synapse-peer"
    fun wire(fs: List<GraphFragment>): List<GraphFragment> {
        require(fs.none { net in it.networks })
        val mas = fs.single { it.product == "matrix-authentication-service" }
        val synapse = fs.single { it.product == "synapse" }
        require(mas.id == "private-matrix-authentication-service" && mas.revision == 3 &&
            synapse.id == "private-synapse" && synapse.revision == 1 && "synapse" in mas.providers &&
            "synapse" !in mas.providerProcesses && "synapse" !in mas.providerNetworks)
        for ((f, id, port) in listOf(Triple(mas, "mas", 8080), Triple(synapse, "synapse", 8008))) {
            val p = f.processes.single { it.id == id }
            require(!p.oneShot && p.readinessHttpPort == port && id in f.restore.processes)
        }
        // validateClosure attaches the target provider's named daemon (not its jobs).
        // renderGuest already assigns both process short names on this private network.
        val projected = mas.copy(networks = mas.networks + net,
            providerNetworks = mas.providerNetworks + ("synapse" to listOf(net)),
            processes = mas.processes.map { if (it.id == "mas") it.copy(networks = it.networks + net) else it }).validate()
        return fs.map { if (it === mas) projected else it }
    }
}
