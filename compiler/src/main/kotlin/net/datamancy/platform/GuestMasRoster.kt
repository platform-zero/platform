package net.datamancy.platform

import kotlinx.serialization.json.*

/** Alternate inputs only; the immutable fresh-site policy selects all five together. */
internal object GuestMasRoster {
    fun capable(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "private-matrix-authentication-service" && it.revision == 3 &&
            it.providerNetworks["synapse"] == listOf(GuestMasPeer.net) } &&
        fs.any { it.id == "private-element" && it.revision == 2 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    // First real upstream login links the original issuer subject. Never trust a
    // recycled username or email, even if it matches an allowed localpart.
    private fun registration(baseMas: String, allowed: Map<String,String>): String {
        val empty = "registration:\n      allowed_usernames:\n        literals: []"
        val prefer = "template: '{{ user.preferred_username }}'"
        require(baseMas.split(empty).size == 2 && baseMas.split(prefer).size == 2 && "on_conflict: fail" in baseMas)
        val names = allowed.keys.joinToString(", ") { "'{{p0:policy:$it}}'" }
        val bySub = allowed.entries.joinToString("") { (field, subject) ->
            "\"{{p0:policy:$field}}\" if user.sub == \"$subject\" else "
        }
        val linked = "template: '{{ $bySub\"mas_not_enrolled\" }}'"
        return baseMas.replace(prefer, linked).replace(empty, empty.removeSuffix("[]") + "[$names]")
    }

    fun operatorTemplate(baseMas: String) = registration(baseMas, mapOf("owner-login" to GuestIdentitySiteInputs.OWNER_SUBJECT))

    fun templates(delivery: Map<String,String>, baseMas: String, elementChat: Boolean = false, consoleReturn: Boolean = false, disjointCases: Boolean = false): Map<String,String> {
        val roles = listOf("member-a", "member-b", "nonmember")
        val name = if (elementChat) "element" else "mas"
        require(!disjointCases || (elementChat && consoleReturn))
        val prefixes = if (disjointCases) listOf(name,"chat-phone","call-web","call-phone") else listOf(name)
        val keys = prefixes.flatMap { prefix -> roles.map { role -> "$prefix-$role" } }
        val principals = keys.map { key ->
            GuestRosterPrincipal(key, key.replace("-", ""), "$key-issuer", "$key-mailbox", null) }
        require(!consoleReturn || elementChat)
        val base = guestRosterTemplates(delivery, "matrix-mas", principals)
        val alternate = if (consoleReturn) withConsoleVerification(base) else base
        val realm = Json.parseToJsonElement(alternate.getValue("identity-realm.json")).jsonObject
        val clients = realm.getValue("clients").jsonArray
        val client = clients.single { it.jsonObject["clientId"] == JsonPrimitive("matrix-mas") }.jsonObject
        require(client["serviceAccountsEnabled"] == JsonPrimitive(false) && client["directAccessGrantsEnabled"] == JsonPrimitive(false) &&
            listOf("profile", "email").all { name -> realm.getValue("clientScopes").jsonArray.any { it.jsonObject["name"] == JsonPrimitive(name) } } &&
            "optionalClientScopes" !in client)
        val revised = JsonObject(client + mapOf("fullScopeAllowed" to JsonPrimitive(false),
            "optionalClientScopes" to JsonArray(listOf("profile", "email").map(::JsonPrimitive))))
        // Element's nonmember is denied by the room, not by registration.
        val allowed = if (elementChat) keys else keys.take(2)
        val scopedRealm = if (!consoleReturn) realm else {
            // Keycloak import assigns no default account role. The returning member
            // may read their own account as a separate client, not manage the realm.
            val users = realm.getValue("users").jsonArray
            val a = users.single { it.jsonObject["username"] == JsonPrimitive("{{p0:policy:element-member-a}}") }.jsonObject
            require("clientRoles" !in a)
            val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
            JsonObject(realm + ("users" to JsonArray(users.map { if (it == a) JsonObject(a + ("clientRoles" to self)) else it })))
        }
        return alternate + mapOf("identity-realm.json" to JsonObject(scopedRealm + ("clients" to
            JsonArray(clients.map { if (it == client) revised else it }))).toString(),
            "mas.yaml" to registration(baseMas, allowed.associateWith { "{{p0:uuid:$it-sub}}" }))
    }
}
