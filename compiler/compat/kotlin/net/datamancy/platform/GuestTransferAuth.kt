package net.datamancy.platform

import kotlinx.serialization.json.*

/** A separate app client may bootstrap only the commissioned single-operator WebUI session. */
internal object GuestTransferAuth {
    const val origin = "https://qbittorrent.p0.home.arpa"
    const val clientId = "qbittorrent-web"
    const val start = "/p0/qbt/sign-in"
    const val callback = "/p0/qbt/callback"
    const val frontNetwork = "qbt-session-web"
    private const val backendNetwork = "qbt-session-native"
    const val adapter = "qbittorrent-session"
    const val dial = "$adapter:4182"
    private const val env = "qbittorrent-session.env"
    private const val secret = "{{p0:hex:oidc-qbittorrent-web}}"
    private const val ca = "identity-ca.pem"
    fun wired(f: GraphFragment?) = f?.product == "qbittorrent" && f.processes.any { it.id == adapter }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, secret, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-qbittorrent" && f.revision == 1)
        if (mode == GuestAuthGraph.Mode.direct) return f
        val process = FragmentProcess(adapter, adapter, 65532, entrypoint="/$adapter", environmentFile=env,
            files=listOf(RuntimeFile(ca,"/run/secrets/$ca")), memoryMiB=64, networks=listOf(frontNetwork,backendNetwork),
            readinessHttpPort=4182, readinessHttpPath="/ready")
        fun phase(p: FragmentPhaseGraph) = p.copy(processes=p.processes+adapter,
            dependencies=p.dependencies+(adapter to listOf("qbittorrent","caddy","keycloak")))
        return f.copy(artifacts=f.artifacts+adapter, providers=f.providers+"keycloak",
            networks=f.networks+listOf(frontNetwork, backendNetwork), webNetworks=f.webNetworks+frontNetwork,
            providerNetworks=f.providerNetworks+("caddy" to (f.providerNetworks.getValue("caddy")+frontNetwork)),
            providerProcesses=f.providerProcesses + ("keycloak" to listOf("keycloak")),
            inputs=f.inputs+listOf(FragmentInput(env,f.product,FragmentInputPurpose.RUNTIME,listOf(adapter)),
                FragmentInput(ca,"keycloak",FragmentInputPurpose.RUNTIME,listOf(adapter))),
            processes=f.processes.map { if(it.id!="qbittorrent") it else it.copy(networks=it.networks+backendNetwork) }+process,
            install=phase(f.install),restore=phase(f.restore)).validate()
    }
    fun inputs(base: Map<String,String>, separateOperator: Boolean = false): Map<String,String> {
        // The bridge still uses the original, unexported native operator account.
        // Its admitted issuer is independently bound only on the terminal-case profile.
        val subject = if (separateOperator) "{{p0:uuid:qbt-operator-sub}}" else GuestIdentitySiteInputs.OWNER_SUBJECT
        return base + (env to "P0_QBT_OPERATOR={{p0:policy:owner-login}}\n" +
            "P0_QBT_NATIVE={{p0:hex:qbt-native}}\nP0_QBT_CLIENT=$secret\nP0_QBT_SUBJECT=$subject\n")
    }

    fun caseActors(delivery: Map<String,String>): Map<String,String> = guestRosterTemplates(delivery, clientId,
        listOf(GuestRosterPrincipal("qbt-operator", "qbtoperator", "qbt-operator-issuer", "qbt-operator-mailbox", null),
            GuestRosterPrincipal("qbt-denied", "qbtdenied", "qbt-denied-issuer", "qbt-denied-mailbox", null)))
}
