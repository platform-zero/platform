package net.datamancy.platform

/** MAS remains the Matrix authentication service in both stacks. Native MAS
 * passwords on direct are not a fallback on the upstream-only SSO service. */
internal object GuestElementAuth {
    fun native(f: GraphFragment) = f.id == "private-matrix-authentication-service" && f.revision == 3 && "keycloak" !in f.providers
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-matrix-authentication-service" && f.revision == 3 && "keycloak" in f.providers)
        if (mode == GuestAuthGraph.Mode.sso) return f
        fun phase(p: FragmentPhaseGraph) = p.copy(dependencies = p.dependencies.mapValues { (_,v) -> v - "keycloak" })
        return f.copy(providers = f.providers - "keycloak", providerNetworks = f.providerNetworks - "keycloak",
            networks = f.networks - "identity-web", inputs = f.inputs.filterNot { it.owner == "keycloak" },
            processes = f.processes.map { it.copy(networks = it.networks - "identity-web", files = it.files.filterNot { m -> m.file == "identity-ca.pem" }) },
            install = phase(f.install), restore = phase(f.restore)).validate()
    }
}
