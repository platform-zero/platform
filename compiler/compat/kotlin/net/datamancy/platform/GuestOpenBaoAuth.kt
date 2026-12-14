package net.datamancy.platform

import kotlinx.serialization.json.*

/** Fresh disposable issuer projection only. No ingress, Bao setup job, grant or unseal. */
internal object GuestOpenBaoAuth {
    const val ref = "v3/openbao/r1"
    const val human = "keykeeper-bao-human"
    const val workload = "keykeeper-bao-automation-example"
    const val control = "keykeeper-bao-negative-control"
    const val callback = "https://bao:8200/ui/vault/auth/keykeeper-oidc/oidc/callback"
    const val loopback = "http://127.0.0.1:8250/oidc/callback"

    fun project(raw: GraphFragment): GraphFragment {
        require(raw.product == "openbao" && raw.id == "private-openbao" && raw.revision == 1)
        val daemon = raw.processes.single()
        require(daemon.id == "bao" && !daemon.oneShot && daemon.networks == listOf("bao-private", "bao-web"))
        // Existing private issuer alias and trust. Neither Caddy nor the gateway joins bao-web.
        val network = "identity-web"
        val ca = "identity-ca.pem"
        return raw.copy(providers = listOf("keycloak", "caddy"),
            providerNetworks = mapOf("keycloak" to listOf(network), "caddy" to listOf(network)),
            networks = raw.networks + network,
            inputs = raw.inputs + FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, listOf("bao")),
            processes = listOf(daemon.copy(networks = daemon.networks + network,
                files = daemon.files + RuntimeFile(ca, "/run/secrets/$ca")))).validate()
    }

    private fun client(id: String) = buildJsonObject {
        val machine = id != human
        put("clientId", id); put("enabled", true); put("protocol", "openid-connect")
        put("publicClient", false); put("clientAuthenticatorType", "client-secret")
        put("secret", "{{p0:hex:oidc-$id}}")
        put("standardFlowEnabled", !machine); put("serviceAccountsEnabled", machine)
        put("implicitFlowEnabled", false); put("directAccessGrantsEnabled", false); put("fullScopeAllowed", false)
        putJsonArray("redirectUris") { if (!machine) { add(callback); add(loopback) } }
        putJsonArray("webOrigins") {}; putJsonArray("defaultClientScopes") {}; putJsonArray("optionalClientScopes") {}
        putJsonObject("attributes") {
            put("oauth2.device.authorization.grant.enabled", "false")
            put("access.token.signed.response.alg", "RS256")
            if (machine) put("access.token.lifespan", "120") else {
                put("pkce.code.challenge.method", "S256"); put("id.token.signed.response.alg", "RS256")
            }
        }
        putJsonArray("protocolMappers") {
            // No implicit `basic` scope: Keycloak 26 needs an explicit access-token sub.
            add(buildJsonObject {
                put("protocol", "openid-connect"); put("name", "native-bao-subject")
                put("protocolMapper", "oidc-sub-mapper")
                putJsonObject("config") { put("access.token.claim", "true") }
            })
            if (machine) add(buildJsonObject {
                put("protocol", "openid-connect"); put("name", "native-bao-audience")
                put("protocolMapper", "oidc-audience-mapper")
                putJsonObject("config") {
                    put("included.custom.audience", id); put("access.token.claim", "true")
                    put("id.token.claim", "false"); put("userinfo.token.claim", "false")
                }
            })
        }
    }

    fun clients(delivery: Map<String,String>, profile: String): Map<String,String> {
        require(profile in setOf("human", "parity"))
        val realm = Json.parseToJsonElement(delivery.getValue("identity-realm.json")).jsonObject
        val current = realm.getValue("clients").jsonArray
        require(current.none { it.jsonObject.getValue("clientId").jsonPrimitive.content.startsWith("keykeeper-") })
        val ids = if (profile == "human") listOf(human) else listOf(human, workload, control)
        return delivery + ("identity-realm.json" to JsonObject(realm +
            ("clients" to JsonArray(current + ids.map(::client)))).toString())
    }

    fun roster(delivery: Map<String,String>): Map<String,String> {
        val names = listOf("baoalice", "baobob")
        // Same verification mail, temporary password rotation and TOTP enrollment as the
        // other disposable actors. No product, operator or account-management membership.
        val people = guestRosterTemplates(delivery, human, names.map {
            GuestRosterPrincipal(it, it, "$it-password", "$it-reader", null)
        }).mapValues { (_, text) -> names.fold(text) { s, name -> s.replace("{{p0:policy:$name}}", name) } }
        val realm = Json.parseToJsonElement(people.getValue("identity-realm.json")).jsonObject
        if (realm.getValue("clients").jsonArray.none { it.jsonObject["clientId"] == JsonPrimitive(workload) }) return people
        // Realm import, not a first-login account creation or an inferred subject.
        val machines = listOf(workload, control).map { id -> buildJsonObject {
            put("id", "{{p0:uuid:$id-sub}}")
            put("username", "service-account-$id"); put("email", "$id@p0.invalid")
            put("serviceAccountClientId", id); put("enabled", true); putJsonArray("groups") {}
        } }
        return people + ("identity-realm.json" to JsonObject(realm +
            ("users" to JsonArray(realm.getValue("users").jsonArray + machines))).toString())
    }
}
