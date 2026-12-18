package net.datamancy.platform

import kotlinx.serialization.json.*

/** Grafana terminates the code flow itself. The proxy neither authenticates users nor supplies roles. */
internal object GuestGrafanaAuth {
    val database = GuestDatabaseRequest("grafana", setOf("grafana")) { f ->
        val env = if (GuestGrafanaAuth.wired(f)) GuestGrafanaAuth.env else "grafana-runtime.env"
        if (env != GuestGrafanaAuth.env) add(env, CanonicalLocalServiceInputs.grafanaEnvironment(
            "{{p0:hex:grafana-admin}}", "{{p0:hex:grafana-signing}}"))
        append(env, "GF_DATABASE_TYPE=postgres\nGF_DATABASE_HOST=postgres:5432\nGF_DATABASE_NAME=grafana\n" +
            "GF_DATABASE_USER=grafana\nGF_DATABASE_PASSWORD=$password\nGF_DATABASE_SSL_MODE=verify-full\n" +
            "GF_DATABASE_CA_CERT_PATH=$trust\nGF_DATABASE_MAX_OPEN_CONN=10\n")
    }

    const val clientId = "grafana-web"
    const val origin = "https://grafana.${GuestIdentitySiteInputs.ZONE}"
    const val callback = "/login/generic_oauth"
    const val env = "grafana-oidc.env"
    private const val secret = "{{p0:hex:oidc-grafana-web}}"
    private const val ca = "identity-ca.pem"
    const val editors = "grafana-editors"
    const val viewers = "grafana-viewers"
    fun wired(f: GraphFragment?) = f?.product == "grafana" && f.processes.single { it.id == "grafana" }.environmentFile == env
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, secret, callback, groups=true) +
        ("optionalClientScopes" to JsonArray(listOf("email", "groups").map(::JsonPrimitive))))

    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-grafana" && f.revision == 3 && f.product == "grafana")
        if (mode == GuestAuthGraph.Mode.direct) return f
        val p = f.processes.single(); val old = "grafana-runtime.env"
        require(p.id == "grafana" && p.environmentFile == old && "grafana-web" in p.networks && f.inputs.count { it.name == old } == 1)
        return f.copy(providers=f.providers + listOf("caddy", "keycloak"),
            providerNetworks=f.providerNetworks + ("caddy" to listOf("grafana-web")),
            inputs=f.inputs.map { if (it.name == old) it.copy(name=env) else it } + FragmentInput(ca,"keycloak",FragmentInputPurpose.RUNTIME,listOf(p.id)),
            processes=listOf(p.copy(environmentFile=env,files=p.files + RuntimeFile(ca,"/run/secrets/$ca")))).validate()
    }

    fun inputs(fs: List<GraphFragment>): Map<String,String> {
        if (fs.none(::wired)) return emptyMap()
        val oidc = GuestIdentitySiteInputs.ISSUER + "/protocol/openid-connect"
        // Go's default client fetches JWKS separately from the provider's OAuth client.
        // Both use the generation's CA and check the issuer hostname.
        return mapOf(env to """
            GF_SERVER_ROOT_URL=$origin/
            GF_SERVER_HTTP_ADDR=0.0.0.0
            GF_SECURITY_SECRET_KEY={{p0:hex:grafana-signing}}
            GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION=true
            GF_SECURITY_COOKIE_SECURE=true
            GF_AUTH_BASIC_ENABLED=false
            GF_AUTH_DISABLE_LOGIN_FORM=true
            GF_AUTH_ANONYMOUS_ENABLED=false
            GF_AUTH_OAUTH_ALLOW_INSECURE_EMAIL_LOOKUP=false
            GF_USERS_ALLOW_SIGN_UP=false
            GF_AUTH_GENERIC_OAUTH_ENABLED=true
            GF_AUTH_GENERIC_OAUTH_NAME=Site account
            GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true
            GF_AUTH_GENERIC_OAUTH_CLIENT_ID=$clientId
            GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=$secret
            GF_AUTH_GENERIC_OAUTH_AUTH_URL=$oidc/auth
            GF_AUTH_GENERIC_OAUTH_TOKEN_URL=$oidc/token
            GF_AUTH_GENERIC_OAUTH_API_URL=$oidc/userinfo
            GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true
            GF_AUTH_GENERIC_OAUTH_JWK_SET_URL=$oidc/certs
            SSL_CERT_FILE=/run/secrets/$ca
            GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA=/run/secrets/$ca
            GF_AUTH_GENERIC_OAUTH_SCOPES=openid email groups
            GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
            GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH=sub
            GF_AUTH_GENERIC_OAUTH_EMAIL_ATTRIBUTE_PATH=email
            GF_AUTH_GENERIC_OAUTH_GROUPS_ATTRIBUTE_PATH=groups
            GF_AUTH_GENERIC_OAUTH_ALLOWED_GROUPS=$editors $viewers
            GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=contains(groups[*], '$editors') && 'Editor' || contains(groups[*], '$viewers') && 'Viewer'
            GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true
            GF_AUTH_GENERIC_OAUTH_ALLOW_ASSIGN_GRAFANA_ADMIN=false
            GF_ANALYTICS_REPORTING_ENABLED=false
            GF_ANALYTICS_CHECK_FOR_UPDATES=false
            GF_PLUGINS_CHECK_FOR_UPDATES=false
            GF_PLUGINS_PREINSTALL_DISABLED=true
        """.trimIndent() + "\n")
    }
}
