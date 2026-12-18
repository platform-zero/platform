package net.datamancy.platform

/** First schema-2 capability: CrowdSec decision management. An unknown product/mode is an
 * error, not permission to render its legacy (possibly dual-entrance) graph. */
internal object GuestCrowdsecAuth {
    val database = GuestDatabaseRequest("crowdsec", setOf("crowdsec-guard-init", "guard")) { _ ->
        append("crowdsec-crowdsec.env", "P0_DB_PASSWORD=$password\n")
        replace("crowdsec-crowdsec.yaml", "type: sqlite\n  db_path: /data/crowdsec.db",
            "type: postgresql\n  host: postgres\n  port: 5432\n  db_name: crowdsec\n  user: crowdsec\n" +
            "  password: '\${P0_DB_PASSWORD}'\n  sslmode: verify-full\n  ssl_ca_cert: $trust\n  max_open_conns: 6")
    }

    const val console = "guard-decisions"
    const val host = "decisions.p0.home.arpa"
    const val socket = "/run/p0-decisions/operator.sock"
    fun enabled(fs: List<GraphFragment>) = fs.any { f -> f.product == "crowdsec" && f.processes.any { it.id == console } }
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        val sso = mode == GuestAuthGraph.Mode.sso
        require(f.id == "private-crowdsec" && f.revision == 1 && f.providers == listOf("caddy"))
        val guard = f.processes.single { it.id == "guard" }
        // The synthetic log file is local: neither Caddy nor the web session needs the LAPI network.
        fun phase(p: FragmentPhaseGraph) = p.copy(processes = p.processes + listOfNotNull(console.takeIf { sso }),
            dependencies = p.dependencies.mapValues { (_, deps) -> deps - "caddy" } +
                (if (sso) mapOf(console to listOf("guard")) else emptyMap()))
        val base = f.copy(providers = emptyList(), providerNetworks = emptyMap(), install = phase(f.install), restore = phase(f.restore))
        if (!sso) return base.validate()
        val files = guard.files.filter { it.file in setOf("crowdsec-crowdsec.yaml", "crowdsec-ca.pem", "crowdsec-acquis.yaml", "crowdsec-profiles.yaml") }
        val worker = FragmentProcess(id = console, artifact = guard.artifact, userId = guard.userId,
            networks = guard.networks, memoryMiB = 128, entrypoint = "/usr/libexec/p0/guard-decisions",
            volumes = guard.volumes.filter { it.volume in setOf("crowdsec-data", "crowdsec-config") }, files = files,
            readiness = listOf("/bin/sh", "-ec", "test -S $socket"))
        return base.copy(processes = f.processes + worker, inputs = f.inputs.map { input ->
            if (files.any { it.file == input.name }) input.copy(consumers = input.consumers + console) else input
        }).validate()
    }
}
