package net.datamancy.platform

import kotlinx.serialization.json.*

/** DoneTick's generated SSO entry retains the group gate and independently creates a native app session. */
internal object GuestChoreAuth {
    val database = GuestDatabaseRequest("donetick", setOf("donetick-actors-init", "donetick"), bootstrapTemplates = setOf("donetick-actor-enroll.env")) { _ ->
        for (env in listOf("donetick-runtime.env", "donetick-actor-enroll.env")) append(env, "P0_DB_PASSWORD=$password\n")
    }

    const val origin = "https://donetick.${GuestIdentitySiteInputs.ZONE}"
    private const val ca = "identity-ca.pem"
    private const val slot = "{{p0:hex:oidc-donetick}}"
    fun wired(f: GraphFragment?) = f?.product == "donetick" && f.processes.single { it.id == "donetick" }.files.any { it.file == ca }
    const val leadSignup = "donetick-circle-lead-signup.json"
    private const val init = "donetick-actors-init"
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode, separateLead: Boolean = false): GraphFragment {
        require(!separateLead || mode == GuestAuthGraph.Mode.sso)
        require(f.id == "private-donetick" && f.revision == 3 && f.providers == listOf("caddy"))
        if (mode == GuestAuthGraph.Mode.direct) return f
        return f.copy(providers = f.providers + "keycloak", networks = f.networks + "identity-web",
            providerNetworks = f.providerNetworks + ("keycloak" to listOf("identity-web")),
            inputs = f.inputs + FragmentInput(ca,"keycloak",FragmentInputPurpose.RUNTIME,listOf("donetick")) +
                listOfNotNull(FragmentInput(leadSignup,"donetick",FragmentInputPurpose.BOOTSTRAP,listOf(init)).takeIf { separateLead }),
            processes = f.processes.map { p -> when {
                p.id == init && separateLead -> p.copy(files = p.files + RuntimeFile(leadSignup,"/run/secrets/$leadSignup"))
                p.id == "donetick" -> p.copy(networks = p.networks + "identity-web", files = p.files + RuntimeFile(ca,"/run/secrets/$ca"))
                else -> p
            } }).validate()
    }
    fun client() = JsonObject(IdentityRuntime.browserClient("donetick",origin,slot,"/auth/oauth2") + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    fun leadConsole(shared: Map<String,String>): Map<String,String> {
        val base = withConsoleVerification(shared)
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val users = realm.getValue("users").jsonArray
        val lead = users.single { it.jsonObject["username"] == JsonPrimitive("{{p0:policy:chore-lead}}") }.jsonObject
        require("clientRoles" !in lead)
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        return base + (key to JsonObject(realm + ("users" to JsonArray(users.map {
            if (it == lead) JsonObject(lead + ("clientRoles" to self)) else it
        }))).toString())
    }

    // The projection starts from unselected full-domain templates, never the
    // lab overlays. Keep PostgreSQL credentials and the original owner signup.
    fun operatorBootstrap(base: Map<String,String>): Map<String,String> {
        val env = "donetick-actor-enroll.env"
        val source = base.getValue(env)
        require(source.endsWith("\n") && "P0_CHORE_ROSTER=" !in source)
        val expected = ssoInputs(DonetickRuntime.guestSiteInputs(origin), separateLead = true)
        for (key in listOf("donetick-owner-signup.json", "donetick-outsider-signup.json",
                "donetick-app-nonmember-signup.json", leadSignup)) {
            require(Json.parseToJsonElement(base.getValue(key)) == Json.parseToJsonElement(expected.getValue(key)))
        }
        return mapOf(leadSignup to "[]\n", env to source + "P0_CHORE_ROSTER=owner-only-v1\n")
    }

    fun ssoInputs(original: Map<String,String>, separateLead: Boolean = false): Map<String,String> {
        val endpoint = GuestIdentitySiteInputs.ISSUER + "/protocol/openid-connect"
        val name = "donetick-owner-signup.json"; val signup = Json.parseToJsonElement(original.getValue(name)).jsonObject
        require("subject" !in signup)
        // Keep the site owner's private circle and immutable binding. The additional
        // signup is consumed only by the full-stack one-shot, never the serving app.
        val lead = if (!separateLead) emptyMap() else mapOf(leadSignup to buildJsonObject {
            put("username", "{{p0:policy:chore-lead}}"); put("displayName", "{{p0:policy:chore-lead}}")
            put("email", "{{p0:policy:chore-lead}}@p0.home.arpa"); put("password", "{{p0:hex:chore-lead-native}}")
            put("subject", "{{p0:uuid:chore-lead-sub}}")
        }.toString() + "\n")
        return original + lead + mapOf(name to (JsonObject(signup + ("subject" to JsonPrimitive(GuestIdentitySiteInputs.OWNER_SUBJECT))).toString() + "\n"),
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
