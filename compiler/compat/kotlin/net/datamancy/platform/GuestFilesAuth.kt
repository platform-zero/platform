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
    // Only the full SSO test graph commissions three independent Files clients. All are
    // ordinary nonstaff accounts; shares are created by the real users, not here.
    private val caseActors = mapOf("seafile-writer" to "fileswriter", "office-writer" to "officewriter",
        "office-reader" to "officereader", "office-outsider" to "officeoutsider",
        "files-phone-writer" to "phonefileswriter", "files-phone-reader" to "phonefilesreader",
        "files-phone-outsider" to "phonefilesoutsider")
    private fun bindings(fixture: Boolean, full: Boolean = false) = buildJsonObject {
        put("secret",secret)
        putJsonObject("subjects") {
            put(GuestIdentitySiteInputs.OWNER_SUBJECT,"{{p0:policy:owner-email}}")
            if (fixture) for (r in listOf("reader","outsider")) put("{{p0:uuid:seafile-$r-sub}}","{{p0:policy:seafile-$r}}@p0.home.arpa")
            if (full) for (key in caseActors.keys) put("{{p0:uuid:$key-sub}}", "{{p0:policy:$key}}@p0.home.arpa")
        }
    }.toString()+"\n"
    fun inputs(files: Map<String,String>, full: Boolean = false): Map<String,String> {
        require(files.getValue("seafile-app.env").lineSequence().any { it.startsWith("PYTHONPATH=") && it.endsWith(":/run/secrets") }) { "Seahub custom OAuth module is not on the pinned path" }
        val settings = "seafile-seahub-settings.py"
        val programs = mapOf("seafile-users.py" to files.getValue("seafile-users.py"),
            hook to requireNotNull(javaClass.getResource("/runtime/$hook")).readText()).mapValues { (_, script) ->
            val marker = "\nDISJOINT_FILES = False\n"; require(script.split(marker).size == 2)
            if (full) script.replace(marker,"\nDISJOINT_FILES = True\n") else script
        }
        return files + programs + mapOf(settings to files.getValue(settings) + "\nENABLE_CUSTOM_OAUTH=True\nOAUTH_CREATE_UNKNOWN_USER=False\nCLIENT_SSO_VIA_LOCAL_BROWSER=True\nLOGIN_URL='/oauth/login/'\n" +
            "AUTHENTICATION_BACKENDS=['seahub.oauth.backends.OauthRemoteUserBackend']\nMIDDLEWARE=['seahub_custom_functions.private_client_sso_logs']+list(MIDDLEWARE)\n",
            config to bindings(false))
    }
    fun operatorTemplates(files: Map<String,String>): Map<String,String> {
        val users = "seafile-users.json"
        val owner = Json.parseToJsonElement(files.getValue(users)).jsonObject
        require(owner.keys==setOf("email","password") && owner.getValue("email").jsonPrimitive.content=="{{p0:policy:owner-email}}" &&
            owner.getValue("password").jsonPrimitive.content=="{{p0:hex:seafile-owner-password}}")
        val oidc = Json.parseToJsonElement(files.getValue(config)).jsonObject
        require(oidc==Json.parseToJsonElement(bindings(false)).jsonObject)
        return mapOf(users to buildJsonObject {
            put("schema","p0-seafile-operator-only-v1"); put("owner",owner)
        }.toString(), config to JsonObject(oidc + ("profile" to JsonPrimitive("operator-only-v1"))).toString())
    }

    fun roster(delivery: Map<String,String>, files: Map<String,String>, full: Boolean = false): Map<String,String> {
        val people = listOf("reader","outsider").map { r ->
            val key = "seafile-$r"
            GuestRosterPrincipal(key,"file$r","$key-issuer","$key-mailbox",null)
        }
        val additional = if (!full) emptyList() else caseActors.keys.map { key ->
            GuestRosterPrincipal(key,key.replace("-", ""),"$key-issuer","$key-mailbox",null)
        }
        val original = GuestSeafileRoster.native(files)
        val native = if (!full) original else {
            val name="seafile-users.json"; val base=Json.parseToJsonElement(original.getValue(name)).jsonObject
            mapOf(name to buildJsonObject {
                for ((k,v) in base) if (k!="schema") put(k,v)
                put("schema","p0-seafile-case-actors-v1")
                for (key in caseActors.keys) putJsonObject(key) {
                    put("email","{{p0:policy:$key}}@p0.home.arpa"); put("password","{{p0:hex:$key-native}}")
                }
            }.toString()+"\n")
        }
        return withConsoleVerification(guestRosterTemplates(delivery,clientId,people + additional)) + native +
            (config to bindings(true,full))
    }
}
