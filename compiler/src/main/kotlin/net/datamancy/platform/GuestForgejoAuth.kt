package net.datamancy.platform

import kotlinx.serialization.json.*

/** Pinned Forgejo r5 as an OIDC relying party; no reverse-proxy user header or native password fallback. */
internal object GuestForgejoAuth {
    const val clientId = "forgejo-web"
    const val origin = "https://forgejo.${GuestIdentitySiteInputs.ZONE}"
    const val callback = "/user/oauth2/p0/callback"
    const val secretFile = "forgejo-oidc.secret"
    const val secret = "{{p0:hex:oidc-forgejo-web}}"
    private const val ca = "identity-ca.pem"
    private const val setup = "forgejo-owner-init"
    fun wired(f: GraphFragment?) = f?.product == "forgejo" && f.inputs.any { it.name == secretFile }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, secret, callback, groups = true) +
        ("optionalClientScopes" to JsonArray(listOf("email", "groups").map(::JsonPrimitive))))

    fun project(raw: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(raw.product == "forgejo" && raw.id == "forgejo-postgres" && raw.revision == 5)
        if (mode == GuestAuthGraph.Mode.direct) return raw
        val init = raw.processes.single { it.id == setup && it.oneShot && it.entrypoint == "/bin/sh" }
        require(init.command.size == 2 && init.command.first() == "-ec" && init.environmentFile == "forgejo-migration.env")
        val register = """
            /usr/local/bin/forgejo --work-path /data --config /etc/forgejo/app.ini admin auth add-oauth \\
              --name p0 --provider openidConnect --key $clientId --secret "${'$'}(cat /run/secrets/$secretFile)" \\
              --auto-discover-url '${GuestIdentitySiteInputs.ISSUER}/.well-known/openid-configuration' \\
              --scopes email --scopes groups --required-claim-name groups --required-claim-value developers >/dev/null 2>&1
        """.trimIndent().replace("\\\\\n", "\\\n")
        val trust = RuntimeFile(ca, "/run/secrets/$ca")
        fun waitForEdge(p: FragmentPhaseGraph) = p.copy(dependencies = p.dependencies.mapValues { (id,deps) ->
            if (id in setOf(setup,"forgejo")) deps + "caddy" else deps })
        return raw.copy(providers = raw.providers + listOf("keycloak", "caddy"),
            providerNetworks = raw.providerNetworks + ("caddy" to listOf("forgejo-web")),
            inputs = raw.inputs + listOf(FragmentInput(secretFile,raw.product,FragmentInputPurpose.BOOTSTRAP,listOf(setup)),
                FragmentInput(ca,"keycloak",FragmentInputPurpose.RUNTIME,listOf(setup,"forgejo"))),
            processes = raw.processes.map { p -> when (p.id) {
                setup -> p.copy(command = listOf("-ec", p.command.last() + "\n" + register), networks = p.networks + "forgejo-web",
                    files = p.files + trust + RuntimeFile(secretFile,"/run/secrets/$secretFile"))
                "forgejo" -> p.copy(files = p.files + trust)
                else -> p } }, install = waitForEdge(raw.install), restore = waitForEdge(raw.restore)).validate()
    }

    fun settings(ini: String): String {
        val key = "DISABLE_REGISTRATION = true\n"
        require(ini.split(key).size == 2 && "[oauth2_client]" !in ini && "[openid]" !in ini)
        return ini.replace(key, "DISABLE_REGISTRATION = false\nALLOW_ONLY_EXTERNAL_REGISTRATION = true\nENABLE_INTERNAL_SIGNIN = false\nENABLE_BASIC_AUTHENTICATION = false\n") + """

            [oauth2_client]
            ENABLE_AUTO_REGISTRATION = true
            USERNAME = userid
            ACCOUNT_LINKING = disabled
            UPDATE_AVATAR = false
            [openid]
            ENABLE_OPENID_SIGNIN = false
            ENABLE_OPENID_SIGNUP = false
        """.trimIndent() + "\n"
    }
}
