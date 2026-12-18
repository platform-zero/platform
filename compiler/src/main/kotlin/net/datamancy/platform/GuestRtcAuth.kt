package net.datamancy.platform

internal object GuestRtcAuth {
    fun unitRequest(p: RuntimeProcess) = if (p.id == "livekit" && p.entrypoint == "/livekit-server")
        GuestUnitRequest(interfaces = mapOf("qualification-web" to "rtcice0")) else null

    fun project(raw: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        if (mode == GuestAuthGraph.Mode.sso) return raw
        require(raw.id == "private-livekit-matrix-rtc" && raw.revision == 1)
        fun phase(p: FragmentPhaseGraph) = p.copy(dependencies = p.dependencies.mapValues { (_, deps) -> deps - "keycloak" })
        return raw.copy(providers = raw.providers - "keycloak", providerProcesses = raw.providerProcesses - "keycloak",
            inputs = raw.inputs.filterNot { it.name == "identity-ca.pem" }, processes = raw.processes.map { p ->
                p.copy(files = p.files.filterNot { it.file == "identity-ca.pem" })
            }, install = phase(raw.install), restore = phase(raw.restore)).validate()
    }
}
