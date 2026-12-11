package net.datamancy.platform

import kotlinx.serialization.json.*

/** DoneTick's generated SSO entry retains the group gate and independently creates a native app session. */
internal object GuestChoreAuth {
    const val origin = "https://donetick.${GuestIdentitySiteInputs.ZONE}"
    private const val ca = "identity-ca.pem"
    private const val slot = "{{p0:hex:oidc-donetick}}"
    fun wired(f: GraphFragment?) = f?.product == "donetick" && f.processes.single { it.id == "donetick" }.files.any { it.file == ca }
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-donetick" && f.revision == 3 && f.providers == listOf("caddy"))
        if (mode == GuestAuthGraph.Mode.direct) return f
        return f.copy(providers = f.providers + "keycloak", networks = f.networks + "identity-web",
            providerNetworks = f.providerNetworks + ("keycloak" to listOf("identity-web")),
            inputs = f.inputs + FragmentInput(ca,"keycloak",FragmentInputPurpose.RUNTIME,listOf("donetick")),
            processes = f.processes.map { p -> if (p.id != "donetick") p else p.copy(networks = p.networks + "identity-web",
                files = p.files + RuntimeFile(ca,"/run/secrets/$ca")) }).validate()
    }
    fun client() = JsonObject(IdentityRuntime.browserClient("donetick",origin,slot,"/auth/oauth2") + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    fun ssoInputs(original: Map<String,String>): Map<String,String> {
        val endpoint = GuestIdentitySiteInputs.ISSUER + "/protocol/openid-connect"
        val name = "donetick-owner-signup.json"; val signup = Json.parseToJsonElement(original.getValue(name)).jsonObject
        require("subject" !in signup)
        return original + mapOf(name to (JsonObject(signup + ("subject" to JsonPrimitive(GuestIdentitySiteInputs.OWNER_SUBJECT))).toString() + "\n"),
            "donetick-runtime.env" to original.getValue("donetick-runtime.env") + "SSL_CERT_FILE=/run/secrets/$ca\n",
            "donetick-selfhosted.yaml" to original.getValue("donetick-selfhosted.yaml") + """
                disable_password_auth: true
                oauth2:
                  name: Site account
                  client_id: donetick
                  client_secret: '$slot'
                  auth_url: $endpoint/auth
                  token_url: $endpoint/token
                  redirect_url: $origin/auth/oauth2
                  scopes: ['openid']
                  pkce: true
            """.trimIndent() + "\n")
    }
}
