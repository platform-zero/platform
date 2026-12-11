package net.datamancy.platform

import kotlinx.serialization.json.*

/** The SSO image carries the pinned auth_oidc provider. Core owns the accounts and the
 * Companion/Web sessions. The issuer authenticates; only explicitly commissioned subjects join. */
internal object GuestHomeAuth {
    const val clientId = "homeassistant-web"
    const val origin = "https://home.${GuestIdentitySiteInputs.ZONE}"
    const val callback = "/auth/oidc/callback"
    const val subjects = "homeassistant-oidc-subjects.json"
    const val script = "homeassistant-oidc-init.py"
    private const val ca = "identity-ca.pem"
    private const val secret = "{{p0:hex:oidc-homeassistant-web}}"
    private const val setup = "homeassistant-config-init"

    fun wired(f: GraphFragment?) = f?.product == "homeassistant" && f.inputs.any { it.name == subjects }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, secret, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(listOf(JsonPrimitive("profile")))))

    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-homeassistant" && f.revision == 1 && f.providers == listOf("caddy"))
        if (mode == GuestAuthGraph.Mode.direct) return f
        val init = f.processes.single { it.id == setup }; val app = f.processes.single { it.id == "homeassistant" }
        require(init.oneShot && init.entrypoint == "/usr/local/bin/python3" && init.command.first() == "-c" &&
            init.networks == listOf("home-data") && init.files == listOf(RuntimeFile("homeassistant-configuration.yaml", "/run/secrets/configuration.yaml")) &&
            !app.oneShot && app.command == listOf("-m", "homeassistant", "--config", "/config"))
        return f.copy(providers = f.providers + "keycloak", inputs = f.inputs + listOf(
            FragmentInput(subjects, f.product, FragmentInputPurpose.BOOTSTRAP, listOf(setup)),
            FragmentInput(script, f.product, FragmentInputPurpose.BOOTSTRAP, listOf(setup)),
            FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, listOf(app.id))),
            templates = f.templates + FragmentTemplateSpec(script, "oidc-init.py", FragmentTemplateFormat.LITERAL, emptyMap()),
            processes = f.processes.map { p -> when (p) {
                init -> p.copy(files = p.files + RuntimeFile(subjects, "/run/secrets/subjects.json") + RuntimeFile(script, "/run/secrets/$script"),
                    command = listOf("-IB", "/run/secrets/$script"))
                app -> p.copy(files = p.files + RuntimeFile(ca, "/run/secrets/$ca"))
                else -> error("Unexpected Home Assistant process")
            } }).validate()
    }

    fun subjectFile(resident: Boolean) = buildJsonObject {
        put("owner", GuestIdentitySiteInputs.OWNER_SUBJECT)
        if (resident) put("resident", "{{p0:uuid:home-resident-sub}}")
    }.toString() + "\n"

    fun inputs(original: Map<String, String>): Map<String, String> {
        val name = "homeassistant-configuration.yaml"; val yaml = original.getValue(name)
        require(yaml.startsWith("homeassistant:\n") && "auth_providers:" !in yaml && "auth_oidc:" !in yaml)
        return original + mapOf(subjects to subjectFile(false), name to yaml.replaceFirst("homeassistant:\n", "homeassistant:\n  auth_providers: []\n  external_url: '$origin'\n") + """
            auth_oidc:
              client_id: $clientId
              client_secret: '$secret'
              discovery_url: '${GuestIdentitySiteInputs.ISSUER}/.well-known/openid-configuration'
              id_token_signing_alg: RS256
              display_name: Site account
              features:
                automatic_user_linking: false
                require_existing_user: true
                automatic_person_creation: false
                force_https: true
                include_groups_scope: false
                disable_rfc7636: false
              network:
                tls_verify: true
                tls_ca_path: '/run/secrets/$ca'
        """.trimIndent() + "\n")
    }

    fun roster(delivery: Map<String,String>): Map<String,String> {
        val people = listOf("resident", "excluded").map { role -> val field = "home-$role"
            GuestRosterPrincipal(field, "home$role", "$field-issuer", "$field-mailbox", null) }
        val base = withConsoleVerification(guestRosterTemplates(delivery, clientId, people)); val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject; val users = realm.getValue("users").jsonArray
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val names = people.map { JsonPrimitive("{{p0:policy:${it.field}}}") }.toSet()
        require(users.count { it.jsonObject["username"] in names } == names.size)
        return base + mapOf(key to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] !in names) u else {
                require("clientRoles" !in u.jsonObject); JsonObject(u.jsonObject + ("clientRoles" to self))
            }
        }))).toString(), subjects to subjectFile(true))
    }
}
