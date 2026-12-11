package net.datamancy.platform

import kotlinx.serialization.json.*

internal object GuestFilesAuth {
    const val clientId = "seafile-web"
    const val origin = "https://files.p0.home.arpa"
    const val callback = "/oauth/callback/"
    const val config = "seafile-oidc.json"
    private const val hook = "seahub-p0-oidc.py"
    private const val ca = "identity-ca.pem"
    private const val backend = "seafile-backend"
    private const val secret = "{{p0:hex:oidc-seafile-web}}"
    fun wired(f: GraphFragment?) = f?.product == "seafile" && f.inputs.any { it.name == config }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId,origin,secret,callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-seafile" && f.revision == 2)
        if (mode == GuestAuthGraph.Mode.direct) return f
        return f.copy(providers = f.providers + "keycloak", inputs = f.inputs + listOf(
            FragmentInput(config,"seafile",FragmentInputPurpose.RUNTIME,listOf(backend)),
            FragmentInput(hook,"seafile",FragmentInputPurpose.RUNTIME,listOf(backend)),
            FragmentInput(ca,"keycloak",FragmentInputPurpose.RUNTIME,listOf(backend))),
            processes = f.processes.map { p -> if (p.id != backend) p else p.copy(
                networks = (p.networks + "seafile-web").distinct(),
                files = p.files + listOf(RuntimeFile(config,"/run/secrets/$config"),
                    RuntimeFile(hook,"/run/secrets/seahub_custom_functions.py"),RuntimeFile(ca,"/run/secrets/$ca"))) }).validate()
    }
    private fun bindings(fixture: Boolean) = buildJsonObject {
        put("secret",secret)
        putJsonObject("subjects") {
            put(GuestIdentitySiteInputs.OWNER_SUBJECT,"{{p0:policy:owner-email}}")
            if (fixture) for (r in listOf("reader","outsider")) put("{{p0:uuid:seafile-$r-sub}}","{{p0:policy:seafile-$r}}@p0.home.arpa")
        }
    }.toString()+"\n"
    fun inputs(files: Map<String,String>): Map<String,String> {
        require(files.getValue("seafile-app.env").lineSequence().any { it.startsWith("PYTHONPATH=") && it.endsWith(":/run/secrets") }) { "Seahub custom OAuth module is not on the pinned path" }
        val settings = "seafile-seahub-settings.py"
        return files + mapOf(settings to files.getValue(settings) + "\nENABLE_CUSTOM_OAUTH=True\nOAUTH_CREATE_UNKNOWN_USER=False\nCLIENT_SSO_VIA_LOCAL_BROWSER=True\nLOGIN_URL='/oauth/login/'\n" +
            "AUTHENTICATION_BACKENDS=['seahub.oauth.backends.OauthRemoteUserBackend']\nMIDDLEWARE=['seahub_custom_functions.private_client_sso_logs']+list(MIDDLEWARE)\n",
            config to bindings(false), hook to requireNotNull(javaClass.getResource("/runtime/$hook")).readText())
    }
    fun roster(delivery: Map<String,String>, files: Map<String,String>): Map<String,String> {
        val people = listOf("reader","outsider").map { r ->
            val key = "seafile-$r"
            GuestRosterPrincipal(key,"file$r","$key-issuer","$key-mailbox",null)
        }
        return withConsoleVerification(guestRosterTemplates(delivery,clientId,people)) +
            GuestSeafileRoster.native(files) + (config to bindings(true))
    }
}
