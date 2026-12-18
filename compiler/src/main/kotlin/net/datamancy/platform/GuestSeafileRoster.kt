package net.datamancy.platform

import kotlinx.serialization.json.*

/** Six alternate input templates, selected together only by a fresh V4 policy. */
internal object GuestSeafileRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "private-seafile" && it.revision == 2 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun native(files: Map<String,String>): Map<String,String> {
        val original = Json.parseToJsonElement(files.getValue("seafile-users.json")).jsonObject
        require(original == buildJsonObject {
            put("email", "{{p0:policy:owner-email}}"); put("password", "{{p0:hex:seafile-owner-password}}")
        })
        val accounts = buildJsonObject {
            put("schema", "p0-seafile-roster-v1"); put("owner", original)
            for (r in listOf("reader","outsider")) putJsonObject(r) {
                put("email", "{{p0:policy:seafile-$r}}@p0.home.arpa"); put("password", "{{p0:hex:seafile-$r-native}}")
            }
        }
        return mapOf("seafile-users.json" to "$accounts\n")
    }

    fun templates(delivery: Map<String,String>, files: Map<String,String>): Map<String,String> {
        val people = listOf("reader", "outsider").map { role -> val field = "seafile-$role"
            GuestRosterPrincipal(field, "file$role", "$field-issuer", "$field-mailbox", "/files-web") }
        val roster = guestRosterTemplates(delivery, "p0v3-edge", people, "files-web")
        // The Files issuer witness reads the real verified flag through UserInfo.
        // Do not mark any account verified or put this claim in a bearer or ID token.
        val realm = Json.parseToJsonElement(roster.getValue("identity-realm.json")).jsonObject
        val clients = realm.getValue("clients").jsonArray
        val console = clients.single { it.jsonObject["clientId"] == JsonPrimitive("account-console") }.jsonObject
        val mappers = console.getValue("protocolMappers").jsonArray
        require(mappers.none { it.jsonObject["config"]?.jsonObject?.get("claim.name") == JsonPrimitive("email_verified") })
        val verified = buildJsonObject {
            put("name", "files-account-userinfo-email-verified"); put("protocol", "openid-connect")
            put("protocolMapper", "oidc-usermodel-property-mapper")
            putJsonObject("config") {
                put("user.attribute", "emailVerified"); put("claim.name", "email_verified"); put("jsonType.label", "boolean")
                put("userinfo.token.claim", "true")
                for (token in listOf("id.token", "access.token", "introspection.token", "access.tokenResponse")) put("$token.claim", "false")
            }
        }
        val next = JsonObject(console + ("protocolMappers" to JsonArray(mappers + verified)))
        return roster + mapOf(
            "identity-realm.json" to JsonObject(realm + ("clients" to JsonArray(clients.map { if (it == console) next else it }))).toString(),
            "caddy.json" to GuestIngressInputs.filesRoster(files.getValue("caddy.json"))) + native(files)
    }
}
