package net.datamancy.platform

import kotlinx.serialization.json.*

/** Only the generated SSO mode prebinds native Mastodon rows to the fixed issuer. */
internal object GuestSocialAuth {
    const val clientId = "mastodon-web"
    const val origin = "https://social.p0.home.arpa"
    const val callback = "/auth/auth/openid_connect/callback"
    private const val app = "mastodon"
    private const val init = "mastodon-fresh-users"
    private val rails = listOf(app, "sidekiq")
    const val subjects = "mastodon-oidc-subjects.json"
    private const val strategy = "mastodon-p0-omniauth.rb"
    private const val controller = "mastodon-bound-callback.rb"
    private const val ca = "identity-ca.pem"
    private const val slot = "{{p0:hex:oidc-mastodon-web}}"
    private val roles = mapOf("reader" to "labreader", "visitor" to "labvisitor", "excluded" to "socialexcluded")
    private val extraRoles = mapOf("writer" to "socialwriter", "phone-poster" to "socialphoneposter",
        "phone-receiver" to "socialphonereceiver", "phone-visitor" to "socialphonevisitor", "phone-excluded" to "socialphonedenied")
    private fun cast(full: Boolean) = if (full) roles + extraRoles else roles
    fun wired(f: GraphFragment?) = f?.product == app && f.inputs.any { it.name == subjects }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, slot, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))

    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-mastodon-shared-redis-bridge" && f.revision == 5)
        if (mode == GuestAuthGraph.Mode.direct) return f
        return f.copy(providers = f.providers + "keycloak", inputs = f.inputs + listOf(
            FragmentInput(subjects, app, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
            FragmentInput(strategy, app, FragmentInputPurpose.RUNTIME, rails),
            FragmentInput(controller, app, FragmentInputPurpose.RUNTIME, rails),
            FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, rails)),
            processes = f.processes.map { p -> when (p.id) {
                init -> p.copy(files = p.files + RuntimeFile(subjects, "/run/secrets/$subjects"))
                app, "sidekiq" -> p.copy(files = p.files + listOf(
                    RuntimeFile(strategy, "/opt/mastodon/config/initializers/3_omniauth.rb"),
                    RuntimeFile(controller, "/opt/mastodon/app/controllers/auth/omniauth_callbacks_controller.rb"),
                    RuntimeFile(ca, "/run/secrets/$ca")))
                else -> p
            } }).validate()
    }

    private fun subjects(fixture: Boolean, full: Boolean = false) = buildJsonObject {
        put("{{p0:policy:owner-login}}", GuestIdentitySiteInputs.OWNER_SUBJECT)
        if (fixture) for ((field, handle) in cast(full).filterKeys { !it.endsWith("excluded") }) put(handle, "{{p0:uuid:social-$field-sub}}")
    }.toString() + "\n"

    fun inputs(files: Map<String,String>, full: Boolean = false): Map<String,String> {
        fun resource(name: String) = requireNotNull(javaClass.getResource("/runtime/$name")).readText()
        val env = "mastodon.env"
        return files + mapOf(env to files.getValue(env) + "OIDC_ENABLED=true\nOMNIAUTH_ONLY=true\nOIDC_CLIENT_SECRET=$slot\nSSL_CERT_FILE=/run/secrets/$ca\n",
            strategy to resource(strategy), controller to resource(controller), subjects to subjects(false),
            "mastodon-fresh-users.rb" to resource("mastodon-commission-oidc.rb").let { script ->
                val marker = "\nDISJOINT_SOCIAL = false\n"
                require(script.split(marker).size == 2)
                if (full) script.replace(marker, "\nDISJOINT_SOCIAL = true\n") else script
            })
    }

    fun roster(delivery: Map<String,String>, full: Boolean = false): Map<String,String> {
        val people = cast(full).keys.map { role -> val field = "social-$role"
            GuestRosterPrincipal(field, "social" + role.replace("-", ""), "$field-issuer", "$field-mailbox", null) }
        val base = withConsoleVerification(guestRosterTemplates(delivery, clientId, people))
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val console = listOfNotNull("excluded", "writer".takeIf { full }).map { JsonPrimitive("{{p0:policy:social-$it}}") }
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val users = realm.getValue("users").jsonArray.map { u ->
            if (u.jsonObject["username"] !in console) u else JsonObject(u.jsonObject + ("clientRoles" to self))
        }
        return base + mapOf(key to JsonObject(realm + ("users" to JsonArray(users))).toString(), subjects to subjects(true, full))
    }
}
