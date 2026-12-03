package net.datamancy.platform

import kotlinx.serialization.json.*

/** For opt-in rosters whose first-use witness reads the stored flag from account-console UserInfo. */
internal fun withConsoleVerification(roster: Map<String, String>): Map<String, String> {
    val key = "identity-realm.json"
    val realm = Json.parseToJsonElement(roster.getValue(key)).jsonObject
    val clients = realm.getValue("clients").jsonArray
    val console = clients.single { it.jsonObject["clientId"] == JsonPrimitive("account-console") }.jsonObject
    val mappers = console.getValue("protocolMappers").jsonArray
    require(mappers.none { it.jsonObject.getValue("config").jsonObject["claim.name"] == JsonPrimitive("email_verified") })
    val verified = buildJsonObject {
        put("name", "account-userinfo-email-verified"); put("protocol", "openid-connect")
        put("protocolMapper", "oidc-usermodel-property-mapper")
        putJsonObject("config") {
            put("user.attribute", "emailVerified"); put("claim.name", "email_verified"); put("jsonType.label", "boolean")
            put("userinfo.token.claim", "true")
            for (token in listOf("id.token", "access.token", "introspection.token", "access.tokenResponse")) put("$token.claim", "false")
        }
    }
    val next = JsonObject(console + ("protocolMappers" to JsonArray(mappers + verified)))
    return roster + (key to JsonObject(realm + ("clients" to JsonArray(clients.map { if (it == console) next else it }))).toString())
}
