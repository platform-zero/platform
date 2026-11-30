package net.datamancy.platform

import kotlinx.serialization.json.*

/** Lightweight control for the production alternate-template function. Public markers, no hashing or provisioning. */
fun main() {
    val base = mapOf("sogo-setup.sql" to "GRANT SELECT ON users TO sogo;\n", "mail-users.json" to "{}",
        "mail-seed.json" to "[]", "sogo.conf" to "{ SOGoSuperUsernames = (); }")
    val out = GuestSogoRoster.templates(base)
    check(out.keys == base.keys)
    val native = Json.parseToJsonElement(out.getValue("mail-seed.json")).jsonArray.single().jsonObject
    check(native["method"] == JsonPrimitive("x:Account/set"))
    val people = native.getValue("arguments").jsonObject.getValue("create").jsonObject
    check(people.keys == setOf("groupwriter", "groupvisitor"))
    val slots = Json.parseToJsonElement(out.getValue("mail-users.json")).jsonObject
    for ((name, slot) in mapOf("groupwriter" to "sogo-owner", "groupvisitor" to "sogo-outsider")) {
        val a = people.getValue(name).jsonObject
        check(a["name"] == JsonPrimitive(name) && a["domainId"] == JsonPrimitive("#domain"))
        check(a["roles"] == buildJsonObject { put("@type", "User") })
        check(a.getValue("credentials").jsonObject.getValue("0").jsonObject["secret"] == JsonPrimitive("@password:$name"))
        check(slots[name] == JsonPrimitive("{{p0:hex:$slot}}"))
        check("'$name','$name','{{p0:bcrypt:$slot}}','$name','$name@p0.home.arpa'" in out.getValue("sogo-setup.sql"))
        val p = a.getValue("permissions").jsonObject
        check(p["@type"] == JsonPrimitive("Replace"))
        val rights = p.getValue("enabledPermissions").jsonObject.keys
        check(rights.containsAll(setOf("imapSelect", "imapFetch", "imapCreate", "imapAppend", "imapStore")))
        check(rights.all { it == "authenticate" || it.startsWith("imap") && !it.contains("Acl") })
    }
    check("SOGoMailAutoMarkAsReadDelay = -1;" in out.getValue("sogo.conf"))
    check("SOGoMailComposeMessageType = text;" in out.getValue("sogo.conf"))
    check(runCatching { GuestSogoRoster.templates(base + ("mail-users.json" to "{\"mailbox\":1}")) }.isFailure)
    println("Offline alternate renderer: two SQL/native mail bindings; no delivery or GROUP authority.")
}
