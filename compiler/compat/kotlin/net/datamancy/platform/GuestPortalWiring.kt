package net.datamancy.platform

/** Homepage v1.13.2 initializes missing config from the image skeleton. Reuse
 * neither the sample links nor a writable config directory in the guest. */
internal object GuestPortalWiring {
    private val defaults = mapOf("bookmarks" to "[]\n", "docker" to "{}\n",
        "kubernetes" to "{}\n", "proxmox" to "{}\n")
    private val payload = defaults.mapKeys { (name, _) -> "portal-$name.yaml" }
    private val inputs = payload.keys.map { FragmentInput(it, "portal", FragmentInputPurpose.RUNTIME, listOf("portal")) }
    private fun matches(f: GraphFragment) = f.id == "private-portal" && f.product == "portal" && f.revision == 1

    fun project(f: GraphFragment): GraphFragment {
        if (!matches(f)) return f
        val p = f.processes.single()
        require(p.id == "portal" && p.readiness.isEmpty() && p.readinessHttpPort == 3000 &&
            p.readinessHttpPath == "/api/healthcheck")
        return f.copy(inputs = f.inputs + inputs, processes = listOf(p.copy(
            files = p.files + defaults.keys.map { RuntimeFile("portal-$it.yaml", "/app/config/$it.yaml") }
        ))).validate()
    }

    // The fragment's declared HTTP port still binds the ingress contract. Only the guest's
    // probe transport changes: Homepage accepts loopback:port but not the bare container IP.
    fun probe(p: RuntimeProcess): RuntimeProcess {
        require(p.id == "portal" && p.readiness.isEmpty() && p.readinessHttpPort == 3000 && p.readinessHttpPath == "/api/healthcheck")
        return p.copy(readinessHttpPort = null, readinessHttpPath = "/", readiness = listOf("/usr/bin/wget", "-q", "-O",
            "/dev/null", "http://127.0.0.1:3000/api/healthcheck"))
    }

    fun releaseInputs(f: GraphFragment): Map<String, String> =
        if (matches(f) && f.inputs.containsAll(inputs)) payload else emptyMap()
}
