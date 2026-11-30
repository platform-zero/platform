package net.datamancy.platform

import kotlinx.serialization.json.*

/** Optional fresh-site roster. Logins are validated public commissioning choices. No
 * caller-supplied realm JSON, predefined subjects, claims, or administrative grants. */
internal object GuestWikiMembers {
    val roles = listOf("member-a", "member-b", "nonmember")
    fun templates(ownerDelivery: Map<String,String>): Map<String,String> {
        fun obj(name: String) = Json.parseToJsonElement(ownerDelivery.getValue(name)).jsonObject
        val realm = obj("identity-realm.json")
        require(realm["verifyEmail"] == JsonPrimitive(true) && realm.getValue("users").jsonArray.size == 1 &&
            realm.getValue("clients").jsonArray.count { it.jsonObject["clientId"] == JsonPrimitive("wikijs") } == 1)
        val people = roles.map { role -> buildJsonObject {
            val login = "{{p0:policy:wiki-$role}}"
            put("id", "{{p0:uuid:wiki-$role-sub}}")
            put("username", login); put("email", "$login@p0.home.arpa"); put("enabled", true); put("emailVerified", false)
            putJsonArray("groups") { if (role != "nonmember") add("/users") }
            putJsonArray("requiredActions") { add("UPDATE_PASSWORD"); add("CONFIGURE_TOTP") }
            putJsonArray("credentials") { add(buildJsonObject {
                put("type", "password"); put("temporary", true); put("value", "{{p0:hex:wiki-$role-password}}")
            }) }
        } }
        val users = obj("mail-users.json")
        require(users.keys == setOf("sender", "mailbox"))
        val seed = Json.parseToJsonElement(ownerDelivery.getValue("mail-seed.json")).jsonArray
        val accounts = seed.single { it.jsonObject["method"] == JsonPrimitive("x:Account/set") }.jsonObject
        val create = accounts.getValue("arguments").jsonObject.getValue("create").jsonObject
        val reader = create.getValue("mailbox").jsonObject
        val extra = roles.associate { role -> val id = role.replace("-", "")
            id to JsonObject(reader + ("name" to JsonPrimitive("{{p0:policy:wiki-$role}}")) +
                ("credentials" to buildJsonObject { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:$id") } })) }
        val expanded = JsonObject(accounts + ("arguments" to buildJsonObject { put("create", JsonObject(create + extra)) }))
        return ownerDelivery + mapOf(
            "identity-realm.json" to JsonObject(realm + ("users" to JsonArray(realm.getValue("users").jsonArray + people))).toString(),
            "mail-users.json" to JsonObject(users + roles.associate { it.replace("-", "") to JsonPrimitive("{{p0:hex:wiki-$it-reader}}") }).toString(),
            "mail-seed.json" to JsonArray(seed.map { if (it == accounts) expanded else it }).toString())
    }
}
