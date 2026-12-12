package net.datamancy.platform

import kotlinx.serialization.json.*

internal object GuestGroupwareAuth {
    const val adapter = "sogo-session"
    const val dial = "$adapter:4182"
    const val clientId = "sogo-web"
    const val origin = "https://groupware.p0.home.arpa"
    const val start = "/p0/groupware/sign-in"
    const val callback = "/p0/groupware/callback"
    const val front = "sogo-session-web"
    private const val back = "sogo-session-native"
    private const val env = "sogo-session.env"
    private const val secret = "{{p0:hex:oidc-sogo-web}}"
    fun wired(f: GraphFragment?) = f?.product == "sogo" && f.processes.any { it.id == adapter }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId,origin,secret,callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()),"optionalClientScopes" to JsonArray(emptyList())))
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-sogo-mail-groupware" && f.revision == 2)
        if (mode == GuestAuthGraph.Mode.direct) return f
        val p = FragmentProcess(adapter,adapter,65532,entrypoint="/$adapter",environmentFile=env,
            files=listOf("sogo-ca.pem","identity-ca.pem").map { RuntimeFile(it,"/run/secrets/$it") },
            memoryMiB=64,networks=listOf(front,back),readinessHttpPort=4182,readinessHttpPath="/ready")
        fun phase(x: FragmentPhaseGraph) = x.copy(processes=x.processes+adapter,
            dependencies=x.dependencies+(adapter to listOf("groupware","caddy","keycloak")))
        return f.copy(artifacts=f.artifacts+adapter, providers=f.providers+"keycloak", networks=f.networks+listOf(front,back),
            webNetworks=f.webNetworks+front, providerProcesses=f.providerProcesses+("keycloak" to listOf("keycloak")),
            providerNetworks=f.providerNetworks+("caddy" to (f.providerNetworks.getValue("caddy")+front)),
            inputs=f.inputs.map { if(it.name=="sogo-ca.pem") it.copy(consumers=it.consumers+adapter) else it } + listOf(
                FragmentInput(env,"sogo",FragmentInputPurpose.RUNTIME,listOf(adapter)),
                FragmentInput("identity-ca.pem","keycloak",FragmentInputPurpose.RUNTIME,listOf(adapter))),
            processes=f.processes.map { if(it.id=="groupware") it.copy(networks=it.networks+back) else it }+p,
            install=phase(f.install),restore=phase(f.restore)).validate()
    }
    // Fixed commissioning profile; never accept a caller-provided subject or mailbox mapping.
    private val sharedBindings = mapOf("writer" to "sogo-owner", "guest" to "sogo-outsider",
        "sender" to "post-writer", "receiver" to "post-reader", "other" to "post-visitor")
    fun inputs(localDelivery: Boolean = false, shared: Boolean = false): Map<String,String> {
        require(!(shared && localDelivery))
        if (shared) return mapOf(env to buildString {
            append("P0_SOGO_CLIENT=$secret\nP0_SOGO_PROFILE=shared-site\n")
            for ((role, slot) in sharedBindings) {
                val prefix = "P0_SOGO_${role.uppercase()}"
                append("${prefix}_SUB={{p0:uuid:sogo-oidc-$role-sub}}\n${prefix}_PASS={{p0:hex:$slot}}\n")
            }
        })
        if (localDelivery) return mapOf(env to "P0_SOGO_CLIENT=$secret\nP0_SOGO_PROFILE=local-delivery\n" +
            "P0_SOGO_OWNER_SUB=${GuestIdentitySiteInputs.OWNER_SUBJECT}\nP0_SOGO_OWNER_PASS={{p0:hex:localmail-alice}}\n" +
            "P0_SOGO_READER_SUB={{p0:uuid:sogo-oidc-reader-sub}}\nP0_SOGO_READER_PASS={{p0:hex:localmail-bob}}\n" +
            "P0_SOGO_VISITOR_SUB={{p0:uuid:sogo-oidc-visitor-sub}}\nP0_SOGO_VISITOR_PASS={{p0:hex:localmail-outsider}}\n")
        return mapOf(env to "P0_SOGO_CLIENT=$secret\nP0_SOGO_OWNER_SUB=${GuestIdentitySiteInputs.OWNER_SUBJECT}\n" +
        "P0_SOGO_VISITOR_SUB={{p0:uuid:sogo-oidc-visitor-sub}}\nP0_SOGO_OWNER_PASS={{p0:hex:sogo-owner}}\nP0_SOGO_VISITOR_PASS={{p0:hex:sogo-outsider}}\n")
    }
    fun roster(delivery: Map<String,String>, contents: Map<String,String>, localDelivery: Boolean = false, shared: Boolean = false): Map<String,String> {
        val roles = if (shared) sharedBindings.keys.toList() + listOf("draftdenied", "postdenied")
            else if (localDelivery) listOf("reader","visitor","excluded") else listOf("visitor","excluded")
        val people = roles.map { r ->
            val key = "sogo-oidc-$r"
            GuestRosterPrincipal(key,"sogo$r","$key-issuer","$key-mailbox",null)
        }
        val issuer = withConsoleVerification(guestRosterTemplates(delivery,clientId,people))
        val draft = GuestSogoRoster.templates(contents, localDelivery, shared)
        val key = "mail-seed.json"
        val nativeAccounts = Json.parseToJsonElement(draft.getValue(key)).jsonArray.last()
        val mail = Json.parseToJsonElement(issuer.getValue(key)).jsonArray
        val users = Json.parseToJsonElement(issuer.getValue("mail-users.json")).jsonObject +
            Json.parseToJsonElement(draft.getValue("mail-users.json")).jsonObject
        return issuer + draft + mapOf(key to JsonArray(mail+nativeAccounts).toString(),"mail-users.json" to JsonObject(users).toString())
    }
}
