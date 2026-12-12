package net.datamancy.platform

import kotlinx.serialization.json.*

/** Opt-in BOOTSTRAP inputs plus a plain-text, no-auto-mark profile. Default site stays empty. */
internal object GuestSogoRoster {
    fun templates(base: Map<String,String>, localDelivery: Boolean = false, shared: Boolean = false): Map<String,String> {
        require(!(shared && localDelivery)) { "Choose one fixed SOGo fixture profile" }
        val sql = base.getValue("sogo-setup.sql")
        val seed = Json.parseToJsonElement(base.getValue("mail-seed.json")).jsonArray
        require(sql.endsWith("GRANT SELECT ON users TO sogo;\n") && "INSERT INTO" !in sql &&
            base.getValue("mail-users.json") == "{}" && seed.none { it.jsonObject["method"] == JsonPrimitive("x:Account/set") })
        val drafts = mapOf("groupwriter" to "sogo-owner", "groupvisitor" to "sogo-outsider")
        val delivery = if (shared) mapOf("postwriter" to "post-writer", "postreader" to "post-reader", "postvisitor" to "post-visitor")
            else mapOf("alice" to "localmail-alice", "bob" to "localmail-bob", "outsider" to "localmail-outsider")
        val people = when { shared -> drafts + delivery; localDelivery -> delivery; else -> drafts }
        val rights = listOf("authenticate", "imapAuthenticate", "imapCapability", "imapId", "imapList", "imapLsub",
            "imapNamespace", "imapSelect", "imapExamine", "imapStatus", "imapSearch", "imapSort", "imapFetch",
            "imapCreate", "imapAppend", "imapStore", "imapSubscribe", "imapThread", "imapEnable", "imapMyRights")
        val anchor = "SOGoSuperUsernames = ();"
        val conf = base.getValue("sogo.conf")
        require(conf.split(anchor).size == 2 && "SOGoMailAutoMarkAsReadDelay" !in conf && "SOGoMailComposeMessageType" !in conf)
        val profile = conf.replace(anchor, "$anchor\n  SOGoMailAutoMarkAsReadDelay = -1;\n  SOGoMailComposeMessageType = text;")
        val accounts = buildJsonObject {
            put("method", "x:Account/set"); putJsonObject("arguments") { putJsonObject("create") {
                for (user in people.keys) putJsonObject(user) {
                    put("@type", "User"); put("name", user); put("domainId", "#domain")
                    putJsonObject("credentials") { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:$user") } }
                    putJsonObject("roles") { put("@type", "User") }
                    putJsonObject("permissions") { put("@type", "Replace"); putJsonObject("enabledPermissions") { rights.forEach { put(it,true) }
                        if ((localDelivery && user == "alice") || (shared && user == "postwriter")) { put("emailSend",true); put("imapExpunge",true) }
                        if ((localDelivery && user == "bob") || (shared && user == "postreader")) put("emailReceive",true) } }
                    putJsonObject("quotas") { put("maxDiskQuota",4194304); put("maxEmails",16) }
                }
            } }
        }
        // Same per-person secret, independently encoded for the two native verifiers. No pgcrypto or SQL grant.
        return mapOf("sogo.conf" to profile, "mail-users.json" to JsonObject(people.mapValues { (_,slot) -> JsonPrimitive("{{p0:hex:$slot}}") }).toString(),
            "mail-seed.json" to JsonArray(seed + accounts).toString(),
            "sogo-setup.sql" to sql + people.entries.joinToString("") { (user,slot) ->
                "INSERT INTO users (c_uid,c_name,c_password,c_cn,mail) VALUES ('$user','$user','{{p0:bcrypt:$slot}}','$user','$user@p0.home.arpa');\n"
            })
    }
}
