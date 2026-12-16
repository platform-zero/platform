package net.datamancy.platform

import kotlinx.serialization.json.*

/** Deliberately separate from the lab override chain. A caller must review
 *  and pin a complete emitted map before it can be selected at first use. */
internal object GuestOperatorSiteInputs {
    // Only the fresh OWNER1 projection gets these memberships. Never mutate the
    // common owner, the disposable roster, or an already commissioned realm.
    internal fun applicationGrants(owner: JsonObject, groups: JsonArray): JsonObject {
        val original = listOf("/operators", "/users")
        require(owner["groups"] == JsonArray(original.map(::JsonPrimitive)))
        val approved = original + listOf("/developers", "/${GuestGrafanaAuth.editors}")
        for (path in approved) {
            require(groups.count { it.jsonObject["name"] == JsonPrimitive(path.drop(1)) } == 1)
        }
        return JsonObject(owner + ("groups" to JsonArray(approved.map(::JsonPrimitive))))
    }

    private fun operatorSearch(settings: String): String {
        val marker = "  instance_name: Platform Zero private search fixture\n"
        require(settings.split(marker).size == 2 && "    engine: p0_corpus\n" in settings)
        return settings.replace(marker, "  instance_name: Platform Zero private search\n")
    }

    fun project(base: Map<String,String>, ownerDelivery: Map<String,String>, fullRealm: String): Map<String,String> {
        val subject = GuestIdentitySiteInputs.OWNER_SUBJECT
        val identity = Json.parseToJsonElement(ownerDelivery.getValue("identity-realm.json")).jsonObject
        val owner = identity.getValue("users").jsonArray.single().jsonObject
        require(owner.getValue("id").jsonPrimitive.content == subject &&
            owner.getValue("username").jsonPrimitive.content == "{{p0:policy:owner-login}}" &&
            owner.getValue("emailVerified").jsonPrimitive.boolean == false)
        val full = Json.parseToJsonElement(fullRealm).jsonObject
        require(full.getValue("clients").jsonArray.size==19 &&
            full.getValue("users").jsonArray.filter { it.jsonObject["id"]==owner["id"] }==listOf(owner) &&
            full["smtpServer"] == identity["smtpServer"])
        val operator = applicationGrants(owner, full.getValue("groups").jsonArray)
        val ha = "homeassistant-configuration.yaml"
        val fullCases = requireNotNull(javaClass.getResource("/fragments/v3/homeassistant/r1/full-cases.yaml")).readText()
        val config = base.getValue(ha)
        require(config.split(fullCases).size == 2)
        val mail = "mail-bootstrap.env"
        val mailEnvironment=base.getValue(mail)
        require(mailEnvironment.endsWith("\n") && "P0_MAIL_PROFILE=" !in mailEnvironment)
        require(Json.parseToJsonElement(base.getValue("homeassistant-oidc-subjects.json")).jsonObject ==
            buildJsonObject { put("owner", subject) })
        val overrides = GuestBusinessSiteInputs.erpOperator(base) + GuestHubRoster.operatorTemplates(base) +
            GuestSogoRoster.operatorTemplates(base,ownerDelivery) + GuestBoardAuth.operatorTemplates(base) +
            GuestFilesAuth.operatorTemplates(base) + GuestChoreAuth.operatorBootstrap(base) +
            GuestMediaAuth.operatorBootstrap(base) + GuestWiki.operatorBootstrap(base) + mapOf(
                "identity-realm.json" to JsonObject(full + ("users" to JsonArray(listOf(operator)))).toString(),
                "identity-runtime.env" to ownerDelivery.getValue("identity-runtime.env"),
                "mas.yaml" to GuestMasRoster.operatorTemplate(base.getValue("mas.yaml")),
                mail to (mailEnvironment + "P0_MAIL_PROFILE=operator-private-drafts-v1\n"),
                "mastodon-oidc-subjects.json" to buildJsonObject { put("profile","operator-only-v1"); put("owner",subject) }.toString(),
                ha to config.replace(fullCases,"input_boolean:\n"),
                "corpus-db-setup.sql" to GuestPostgres.operatorCorpus(base.getValue("corpus-db-setup.sql")),
                "searxng-settings.yml" to operatorSearch(base.getValue("searxng-settings.yml")))
        require(overrides.keys.all { it in base })
        return base + overrides
    }
}
