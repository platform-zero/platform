package net.datamancy.platform

import kotlinx.serialization.json.*

/** Generated only for a selected disposable roster capability. The guest still requires explicit GRAFANA1. */
internal object GuestGrafanaRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.prometheusRoster(fs) &&
        fs.any { it.id == "private-grafana" && it.revision in 2..3 }

    fun oidc(delivery: Map<String,String>, disjointCases: Boolean = false): Map<String,String> {
        val groups = mapOf("maintainer" to GuestGrafanaAuth.editors, "viewer" to GuestGrafanaAuth.viewers)
        val people = groups.map { (role, group) -> val key = "grafana-$role"
            GuestRosterPrincipal(key, "grafana$role", "$key-issuer", "$key-mailbox", "/$group") } + listOfNotNull(GuestRosterPrincipal("grafana-excluded", "grafanaexcluded",
                "grafana-excluded-issuer", "grafana-excluded-mailbox", null).takeIf { disjointCases })
        val roster = withConsoleVerification(guestRosterTemplates(delivery, GuestGrafanaAuth.clientId, people))
        val key = "identity-realm.json"; val realm = Json.parseToJsonElement(roster.getValue(key)).jsonObject
        val existing = realm.getValue("groups").jsonArray
        require(existing.none { it.jsonObject.getValue("name").jsonPrimitive.content in groups.values })
        val all = JsonArray(existing + groups.values.map { buildJsonObject { put("name", it) } })
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val users = realm.getValue("users").jsonArray
        val viewer = users.single { it.jsonObject["username"] == JsonPrimitive("{{p0:policy:grafana-viewer}}") }.jsonObject
        return roster + (key to JsonObject(realm + mapOf("groups" to all, "users" to JsonArray(users.map {
            if (it == viewer || (disjointCases && it.jsonObject["username"] == JsonPrimitive("{{p0:policy:grafana-excluded}}")))
                JsonObject(it.jsonObject + ("clientRoles" to self)) else it
        }))).toString())
    }

    fun templates(fs: List<GraphFragment>, delivery: Map<String, String>, files: Map<String, String>): Map<String, String> {
        require(available(fs))
        val people = listOf("maintainer", "viewer").map { role ->
            val key = "grafana-$role"
            GuestRosterPrincipal(key, "grafana$role", "$key-issuer", "$key-mailbox", "/grafana-web")
        }
        return guestRosterTemplates(delivery, "p0v3-edge", people, "grafana-web") +
            ("caddy.json" to GuestIngressInputs.grafanaRoster(files.getValue("caddy.json")))
    }
}
