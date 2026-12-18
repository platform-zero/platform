package net.datamancy.platform

import kotlinx.serialization.json.*

/** Selection-owned TLS path and four alternate first-use templates. Only the opt-in
 * immutable commissioning record selects them on the guest; V1 creates no accounts. */
internal object GuestOwnerMail {
    fun available(fs: List<GraphFragment>) = fs.any { it.id == "identity-keycloak" && it.revision == 3 } &&
        fs.any { it.id == "private-native-mailserver" && it.revision == 1 }

    fun prometheusRoster(fs: List<GraphFragment>) = available(fs) &&
        fs.any { it.id == "private-prometheus" && it.revision in 2..3 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun wire(fs: List<GraphFragment>): List<GraphFragment> = if (!available(fs)) fs else fs.map { f ->
        if (f.product != "keycloak") f else {
            val net = "identity-mail"
            f.copy(providers = f.providers + "mailserver", providerProcesses = f.providerProcesses + ("mailserver" to listOf("mail")),
                networks = f.networks + net, providerNetworks = f.providerNetworks + ("mailserver" to listOf(net)),
                inputs = f.inputs + FragmentInput("mail-ca.pem", "mailserver", FragmentInputPurpose.RUNTIME, listOf("keycloak")),
                processes = f.processes.map { p -> if (p.id != "keycloak") p else p.copy(networks = p.networks + net,
                    files = p.files + RuntimeFile("mail-ca.pem", "/run/secrets/mail-ca.pem")) }).validate()
        }
    }

    fun templates(files: Map<String, String>): Map<String, String> {
        val realm = Json.parseToJsonElement(files.getValue("identity-realm.json")).jsonObject
        val owner = realm.getValue("users").jsonArray.single().jsonObject
        require(owner["email"] == JsonPrimitive("{{p0:policy:owner-email}}") && owner["emailVerified"] == JsonPrimitive(false) &&
            "smtpServer" !in realm && "verifyEmail" !in realm && files["mail-users.json"] == "{}")
        val actions = realm.getValue("requiredActions").jsonArray
        require(actions.map { it.jsonObject["alias"] } == listOf("UPDATE_PASSWORD", "CONFIGURE_TOTP").map(::JsonPrimitive))
        val verified = buildJsonObject {
            realm.forEach { (key, value) -> put(key, value) }
            put("verifyEmail", true)
            put("requiredActions", JsonArray(actions.mapIndexed { i, a -> JsonObject(a.jsonObject + ("priority" to JsonPrimitive(i * 10))) } + buildJsonObject {
                put("alias", "VERIFY_EMAIL"); put("providerId", "VERIFY_EMAIL"); put("enabled", true); put("defaultAction", false); put("priority", 30)
            }))
            putJsonObject("smtpServer") {
                put("host", "mail"); put("port", "2465"); put("ssl", "true"); put("starttls", "false"); put("auth", "true")
                put("from", "p0verify@p0.home.arpa"); put("user", "p0verify@p0.home.arpa"); put("password", "{{p0:hex:keycloak-mail-submit}}")
            }
        }
        val env = files.getValue("identity-runtime.env")
        require(env.endsWith('\n') && "KC_TRUSTSTORE_PATHS=" !in env)
        return mapOf("identity-realm.json" to verified.toString(), "identity-runtime.env" to env + "KC_TRUSTSTORE_PATHS=/run/secrets/mail-ca.pem\n",
            "mail-seed.json" to MailRuntime.ownerDeliverySeed(files.getValue("mail-seed.json")),
            "mail-users.json" to """{"mailbox":"{{p0:hex:owner-mail-reader}}","sender":"{{p0:hex:keycloak-mail-submit}}"}""")
    }
}
