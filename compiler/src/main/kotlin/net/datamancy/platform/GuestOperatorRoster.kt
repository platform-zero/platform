package net.datamancy.platform

import kotlinx.serialization.json.*

/** Shared-site case actors; the scoped metrics fixture retains its original owner/visitor. */
internal object GuestOperatorRoster {
    fun templates(delivery: Map<String,String>, separate: Boolean): Map<String,String> {
        val visitor = GuestRosterPrincipal("prometheus-excluded", "metricsvisitor",
            "prometheus-excluded-issuer", "prometheus-excluded-mailbox", null)
        val casts = listOf("metrics", "exporter", "identity", "backup", "guard")
        val members = if (!separate) emptyList() else casts.flatMap { cast ->
            listOf("operator", "denied").map { role ->
                val field = "op-$cast-$role"
                GuestRosterPrincipal(field, "$cast$role", "$field-issuer", "$field-mailbox",
                    "/operators".takeIf { role == "operator" })
            }
        }
        val base = withConsoleVerification(guestRosterTemplates(delivery, "p0v3-edge", listOf(visitor) + members))
        if (!separate) return base
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val names = listOf("identity", "backup", "guard").map { JsonPrimitive("{{p0:policy:op-$it-operator}}") }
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
