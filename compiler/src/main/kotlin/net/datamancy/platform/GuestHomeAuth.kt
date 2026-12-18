package net.datamancy.platform

import kotlinx.serialization.json.*

/** The SSO image carries the pinned auth_oidc provider. Core owns the accounts and the
 * Companion/Web sessions. The issuer authenticates; only explicitly commissioned subjects join. */
internal object GuestHomeAuth {
    val database = GuestDatabaseRequest("recorder", setOf("homeassistant"),
        environment = "recorder-db.env", replaces = "homeassistant-homeassistant.env",
        bootstrapTemplates = setOf("homeassistant-configuration.yaml"),
        // The first boot units also run on reboot, not just on a fresh installation.
        guard = GuardedCommand("/usr/local/bin/python3", listOf("-m", "homeassistant", "--config", "/config"),
            listOf("-IB", "/run/secrets/recovery-guard.py"))) { f ->
        val subject = if (GuestHomeAuth.wired(f)) GuestIdentitySiteInputs.OWNER_SUBJECT else "native"
        add("recorder-db.env", read("homeassistant-homeassistant.env").trimEnd('\n') +
            "\nP0_RECORDER_URL=$url\nP0_HOME_OWNER=$subject\n")
        replace("homeassistant-configuration.yaml", "\nrecorder:\n", "\nrecorder:\n  db_url: !env_var P0_RECORDER_URL\n")
    }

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

    private val cases = listOf("web", "phone")
    private val members = cases.flatMap { case -> listOf("$case-resident", "$case-observer") }
    fun subjectFile(resident: Boolean, separate: Boolean = false) = buildJsonObject {
        put("owner", GuestIdentitySiteInputs.OWNER_SUBJECT)
        if (resident) for (role in if (separate) members else listOf("resident")) put(role, "{{p0:uuid:home-$role-sub}}")
    }.toString() + "\n"

    fun inputs(original: Map<String, String>, separate: Boolean = false): Map<String, String> {
        val name = "homeassistant-configuration.yaml"; val raw = original.getValue(name)
        require(raw.startsWith("homeassistant:\n") && "auth_providers:" !in raw && "auth_oidc:" !in raw)
        val yaml = if (!separate) raw else {
            require(raw.split("\ninput_boolean:\n").size == 2 && "\nlovelace:" !in raw)
            raw.replace("\ninput_boolean:\n", "\n") + requireNotNull(javaClass.getResourceAsStream(
                "/fragments/v3/homeassistant/r1/full-cases.yaml")).bufferedReader().use { it.readText() }
        }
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

    fun roster(delivery: Map<String,String>, separate: Boolean = false): Map<String,String> {
        val roles = if (separate) members + cases.map { "$it-excluded" } else listOf("resident", "excluded")
        val people = roles.map { role -> val field = "home-$role"
            GuestRosterPrincipal(field, field.replace("-", ""), "$field-issuer", "$field-mailbox", null) }
        val base = withConsoleVerification(guestRosterTemplates(delivery, clientId, people)); val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject; val users = realm.getValue("users").jsonArray
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val consoleFields = if (separate) setOf("home-web-resident", "home-web-excluded") else people.map { it.field }.toSet()
        val names = consoleFields.map { JsonPrimitive("{{p0:policy:$it}}") }.toSet()
        require(users.count { it.jsonObject["username"] in names } == names.size)
        return base + mapOf(key to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] !in names) u else {
                require("clientRoles" !in u.jsonObject); JsonObject(u.jsonObject + ("clientRoles" to self))
            }
        }))).toString(), subjects to subjectFile(true, separate))
    }

    private fun admit(fragment: GraphFragment, ha: AcquiredImage) {
        val oidc = wired(fragment)
        val admitted = if (oidc) {
            ha.matchesGuestPin("180d77ee010a796a29e9b412b2e23b31efe5bc421f08b207dbc439856f4f15e5", "6e899d14e9f47e02c143d3fbc40c2bd3e5e0d56a377eb0d4bb28087f2530291e") ||
                ha.matchesGuestPin("ed7927c1a2eb387662c33f99233c8361d95c6d277526da5c1cbf1cf3ba0d9b69", "c8f357176deda4d1f933285a08faffe3c1cce394cad6fe91d52800e4622049e8")
        } else {
            ha.matchesGuestPin("8e7d93e48bed8980ec6924f8620928efa3bf981e3d33aa3be047944f37c6cd3a", "21935614df6d9f24f680a1ef749f0570d2d6b7936c606c0a44253ae875865c04") ||
                ha.matchesGuestPin("ea981d825de73513d5494fdd4e898ccfdea90532c4d0dff6963b3d095c9d76d4", "43ce996bc9aa97a742da4b48b864875d2c8254cf2ff5836abbcb091ed9e629ac")
        }
        require(admitted) { "Wrong Home Assistant image for the selected authentication mode" }
    }

    val contribution = GuestApplicationInputs("private-homeassistant",
        site = { fragment, full -> HomeAssistantRuntime.guestSiteInputs().let { if (wired(fragment)) inputs(it, full) else it } },
        roster = GuestRoster("home", GuestSelection::disposableHomeRoster, ::roster),
        admit = ::admit,
        initializer = GuestInitializer(setup) { fragment, process ->
            if (wired(fragment)) process else HomeAssistantRuntime.guestInitializer(process)
        })
}
