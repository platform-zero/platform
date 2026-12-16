package net.datamancy.platform

import kotlinx.serialization.json.*

/** Opt-in BOOTSTRAP inputs plus a plain-text, no-auto-mark profile. Default site stays empty. */
internal object GuestSogoRoster {
    private val draftRights = listOf("authenticate", "imapAuthenticate", "imapCapability", "imapId", "imapList", "imapLsub",
        "imapNamespace", "imapSelect", "imapExamine", "imapStatus", "imapSearch", "imapSort", "imapFetch",
        "imapCreate", "imapAppend", "imapStore", "imapSubscribe", "imapThread", "imapEnable", "imapMyRights")

    private fun draftProfile(conf: String): String {
        val anchor = "SOGoSuperUsernames = ();"
        require(conf.split(anchor).size == 2 && "SOGoMailAutoMarkAsReadDelay" !in conf && "SOGoMailComposeMessageType" !in conf)
        return conf.replace(anchor, "$anchor\n  SOGoMailAutoMarkAsReadDelay = -1;\n  SOGoMailComposeMessageType = text;")
    }

    // Browser groupware never uses the verifier's mailbox credentials. The
    // isolated local draft account has no SMTP send/receive or admin grants.
    fun operatorTemplates(base: Map<String,String>, privateMail: Map<String,String>): Map<String,String> {
        val user = "groupoperator"
        val slot = "sogo-site-operator"
        val sql = base.getValue("sogo-setup.sql")
        val seed = Json.parseToJsonElement(privateMail.getValue("mail-seed.json")).jsonArray
        val accounts = seed.single { it.jsonObject["method"] == JsonPrimitive("x:Account/set") }.jsonObject
        val arguments = accounts.getValue("arguments").jsonObject
        val people = arguments.getValue("create").jsonObject
        val users = Json.parseToJsonElement(privateMail.getValue("mail-users.json")).jsonObject
        require(people.keys == setOf("mailbox","sender") && people.keys == users.keys)
        require(sql.endsWith("GRANT SELECT ON users TO sogo;\n") && "INSERT INTO" !in sql)
        val operator = buildJsonObject {
            put("@type", "User"); put("name", user); put("domainId", "#domain")
            putJsonObject("credentials") { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:$user") } }
            putJsonObject("roles") { put("@type", "User") }
            putJsonObject("permissions") { put("@type", "Replace"); putJsonObject("enabledPermissions") { draftRights.forEach { put(it,true) } } }
            putJsonObject("quotas") { put("maxDiskQuota",64*1024*1024); put("maxEmails",1000) }
        }
        val next = JsonObject(accounts + ("arguments" to JsonObject(arguments + ("create" to JsonObject(people + (user to operator))))))
        return mapOf("sogo.conf" to draftProfile(base.getValue("sogo.conf")),
            "mail-users.json" to JsonObject(users + (user to JsonPrimitive("{{p0:hex:$slot}}"))).toString(),
            "mail-seed.json" to JsonArray(seed.map { if (it == accounts) next else it }).toString(),
            "sogo-setup.sql" to sql + "INSERT INTO users (c_uid,c_name,c_password,c_cn,mail) VALUES " +
                "('$user','$user','{{p0:bcrypt:$slot}}','Site operator','$user@p0.home.arpa');\n",
            "sogo-session.env" to "P0_SOGO_CLIENT={{p0:hex:oidc-sogo-web}}\nP0_SOGO_PROFILE=operator-private-drafts-v1\n" +
                "P0_SOGO_OWNER_SUB=${GuestIdentitySiteInputs.OWNER_SUBJECT}\nP0_SOGO_OWNER_PASS={{p0:hex:$slot}}\n")
    }

    fun templates(base: Map<String,String>, localDelivery: Boolean = false, shared: Boolean = false, workplace: Boolean = false): Map<String,String> {
        require(!workplace || localDelivery)
        // Hub already owns alice, bob and outsider. Keep the stable credential slots,
        // but use disjoint public names in both Stalwart and SOGo.
        fun login(key: String) = if (workplace) mapOf("alice" to "postwriter", "bob" to "postreader", "outsider" to "postvisitor").getValue(key) else key
        require(!(shared && localDelivery)) { "Choose one fixed SOGo fixture profile" }
        val sql = base.getValue("sogo-setup.sql")
        val seed = Json.parseToJsonElement(base.getValue("mail-seed.json")).jsonArray
        require(sql.endsWith("GRANT SELECT ON users TO sogo;\n") && "INSERT INTO" !in sql &&
            base.getValue("mail-users.json") == "{}" && seed.none { it.jsonObject["method"] == JsonPrimitive("x:Account/set") })
        val drafts = mapOf("groupwriter" to "sogo-owner", "groupvisitor" to "sogo-outsider")
        val delivery = if (shared) mapOf("postwriter" to "post-writer", "postreader" to "post-reader", "postvisitor" to "post-visitor")
            else mapOf("alice" to "localmail-alice", "bob" to "localmail-bob", "outsider" to "localmail-outsider")
        val people = when { shared -> drafts + delivery; localDelivery -> delivery; else -> drafts }
        val profile = draftProfile(base.getValue("sogo.conf"))
        val accounts = buildJsonObject {
            put("method", "x:Account/set"); putJsonObject("arguments") { putJsonObject("create") {
                for (user in people.keys) putJsonObject(user) {
                    put("@type", "User"); put("name", login(user)); put("domainId", "#domain")
                    putJsonObject("credentials") { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:$user") } }
                    putJsonObject("roles") { put("@type", "User") }
                    putJsonObject("permissions") { put("@type", "Replace"); putJsonObject("enabledPermissions") { draftRights.forEach { put(it,true) }
                        if ((localDelivery && user == "alice") || (shared && user == "postwriter")) { put("emailSend",true); put("imapExpunge",true) }
                        if ((localDelivery && user == "bob") || (shared && user == "postreader")) put("emailReceive",true) } }
                    putJsonObject("quotas") { put("maxDiskQuota",4194304); put("maxEmails",16) }
                }
            } }
        }
        // Same per-person secret, independently encoded for the two native verifiers. No pgcrypto or SQL grant.
        return mapOf("sogo.conf" to profile, "mail-users.json" to JsonObject(people.mapValues { (_,slot) -> JsonPrimitive("{{p0:hex:$slot}}") }).toString(),
            "mail-seed.json" to JsonArray(seed + accounts).toString(),
            "sogo-setup.sql" to sql + people.entries.joinToString("") { (key,slot) ->
                val user = login(key)
                "INSERT INTO users (c_uid,c_name,c_password,c_cn,mail) VALUES ('$user','$user','{{p0:bcrypt:$slot}}','$user','$user@p0.home.arpa');\n"
            })
    }
}
