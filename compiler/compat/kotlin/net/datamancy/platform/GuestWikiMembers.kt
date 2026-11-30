package net.datamancy.platform

import kotlinx.serialization.json.*

/** Explicit product rosters only. Marker values are from validated public policy or
 * independently generated site slots, not caller-supplied claim or directory data. */
internal object GuestWikiMembers {
    val roles = listOf("member-a", "member-b", "nonmember")
    fun templates(ownerDelivery: Map<String,String>): Map<String,String> {
        val people = roles.map { role -> val key = "wiki-$role"
            GuestRosterPrincipal(key, role.replace("-", ""), "$key-password", "$key-reader", "/users".takeUnless { role == "nonmember" }) }
        return guestRosterTemplates(ownerDelivery, "wikijs", people)
    }
}

internal data class GuestRosterPrincipal(val field: String, val mailboxId: String, val issuerSlot: String,
    val mailboxSlot: String, val group: String?)

internal fun guestRosterTemplates(ownerDelivery: Map<String,String>, client: String,
    roles: List<GuestRosterPrincipal>, newGroup: String? = null): Map<String,String> {
    fun obj(name: String) = Json.parseToJsonElement(ownerDelivery.getValue(name)).jsonObject
    val realm = obj("identity-realm.json")
    require(realm["verifyEmail"] == JsonPrimitive(true) && realm.getValue("users").jsonArray.size == 1 &&
        realm.getValue("clients").jsonArray.count { it.jsonObject["clientId"] == JsonPrimitive(client) } == 1)
    val people = roles.map { role -> buildJsonObject {
        val login = "{{p0:policy:${role.field}}}"
        put("id", "{{p0:uuid:${role.field}-sub}}")
        put("username", login); put("email", "$login@p0.home.arpa"); put("enabled", true); put("emailVerified", false)
        putJsonArray("groups") { role.group?.let { add(it) } }
        putJsonArray("requiredActions") { add("UPDATE_PASSWORD"); add("CONFIGURE_TOTP") }
        putJsonArray("credentials") { add(buildJsonObject {
            put("type", "password"); put("temporary", true); put("value", "{{p0:hex:${role.issuerSlot}}}")
        }) }
    } }
    val groups = if (newGroup == null) emptyMap() else {
        val original = realm.getValue("groups").jsonArray
        require(original.none { it.jsonObject["name"] == JsonPrimitive(newGroup) } && roles.all { it.group == "/$newGroup" })
        mapOf("groups" to JsonArray(original + buildJsonObject { put("name", newGroup) }))
    }
    val users = obj("mail-users.json"); require(users.keys == setOf("sender", "mailbox"))
    val seed = Json.parseToJsonElement(ownerDelivery.getValue("mail-seed.json")).jsonArray
    val accounts = seed.single { it.jsonObject["method"] == JsonPrimitive("x:Account/set") }.jsonObject
    val create = accounts.getValue("arguments").jsonObject.getValue("create").jsonObject
    val reader = create.getValue("mailbox").jsonObject
    val extra = roles.associate { role -> role.mailboxId to JsonObject(reader + ("name" to JsonPrimitive("{{p0:policy:${role.field}}}")) +
        ("credentials" to buildJsonObject { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:${role.mailboxId}") } })) }
    require(extra.size == roles.size && extra.keys.none(create::containsKey))
    val expanded = JsonObject(accounts + ("arguments" to buildJsonObject { put("create", JsonObject(create + extra)) }))
    return ownerDelivery + mapOf(
        "identity-realm.json" to JsonObject(realm + groups + ("users" to JsonArray(realm.getValue("users").jsonArray + people))).toString(),
        "mail-users.json" to JsonObject(users + roles.associate { it.mailboxId to JsonPrimitive("{{p0:hex:${it.mailboxSlot}}}") }).toString(),
        "mail-seed.json" to JsonArray(seed.map { if (it == accounts) expanded else it }).toString())
}
