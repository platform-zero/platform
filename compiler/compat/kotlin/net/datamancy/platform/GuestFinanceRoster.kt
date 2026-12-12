package net.datamancy.platform

import kotlinx.serialization.json.*

/** Only for the opt-in generated finance SSO suite, not legacy FINANCE1. */
internal object GuestFinanceRoster {
    fun templates(delivery: Map<String,String>, separateImporter: Boolean = false): Map<String,String> {
        val casts = if (separateImporter) listOf("finance", "importer") else listOf("finance")
        val people = casts.flatMap { cast -> listOf("member", "peer", "excluded").map { role ->
            val field = "$cast-$role"
            GuestRosterPrincipal(field, "$cast$role", "$field-issuer", "$field-mailbox", "/users".takeUnless { role == "excluded" })
        } }
        val base = withConsoleVerification(guestRosterTemplates(delivery, "firefly-sso", people))
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        // The imported CSV proof does not open an account-console session.
        val names = listOf("member", "excluded").map { JsonPrimitive("{{p0:policy:finance-$it}}") }
        val users = realm.getValue("users").jsonArray
        require(users.count { it.jsonObject["username"] in names } == names.size)
        return base + (key to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] !in names) u else {
                require("clientRoles" !in u.jsonObject)
                JsonObject(u.jsonObject + ("clientRoles" to self))
            }
        }))).toString())
    }
}
