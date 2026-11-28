package net.datamancy.platform

/** Project the native single-site Frappe clients, retaining the Maria provider's exact CA. */
internal object GuestErpWiring {
    fun project(f: GraphFragment): GraphFragment {
        if (f.id != "private-erpnext" || f.revision != 1) return f
        val serving = setOf("backend", "worker", "scheduler")
        val ca = f.processes.single { it.id == "erp-native-site-install" }.files.single { it.file == "mariadb-ca.pem" }
        val input = f.inputs.single { it.name == ca.file && it.owner == "mariadb" && it.purpose == FragmentInputPurpose.RUNTIME }
        require(f.processes.filter { it.id in serving }.size == serving.size)
        return f.copy(inputs = f.inputs.map { if (it != input) it else it.copy(consumers = (it.consumers + serving).distinct()) },
            processes = f.processes.map { p -> if (p.id !in serving) p else {
                require(!p.oneShot && p.artifact == "erpnext" && p.files.none { it.target == ca.target })
                val args = when (p.id) {
                    "worker" -> listOf("worker", "--queue", "short,default,long")
                    "scheduler" -> listOf("schedule")
                    else -> emptyList()
                }
                if (args.isNotEmpty()) require(p.command == listOf("/run/secrets/process-init.py", "bench") + args)
                p.copy(files = p.files + ca, command = if (args.isEmpty()) p.command else ErpNextRuntime.frappeCommand(*args.toTypedArray()))
            } }).validate()
    }
}
