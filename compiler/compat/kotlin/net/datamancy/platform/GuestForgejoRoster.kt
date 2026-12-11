package net.datamancy.platform

import kotlinx.serialization.json.*

/** Disposable issuer people only. Forgejo creates its own non-admin accounts on authorized first sign-in. */
internal object GuestForgejoRoster {
    fun templates(delivery: Map<String,String>): Map<String,String> {
        val people = listOf("fjowner", "fjcollab", "fjvisitor", "fjexcluded").map { login ->
            val field = "forgejo-$login"
            GuestRosterPrincipal(field, login, "$field-issuer", "$field-mailbox", "/developers".takeUnless { login == "fjexcluded" })
        }
        val base = withConsoleVerification(guestRosterTemplates(delivery, GuestForgejoAuth.clientId, people))
        val key = "identity-realm.json"; val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val console = setOf("fjcollab", "fjexcluded").map { JsonPrimitive("{{p0:policy:forgejo-$it}}") }
        val users = realm.getValue("users").jsonArray
        require(users.count { it.jsonObject["username"] in console } == console.size)
        return base + (key to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] !in console) u else {
                require("clientRoles" !in u.jsonObject); JsonObject(u.jsonObject + ("clientRoles" to self))
            }
        }))).toString())
    }
}
