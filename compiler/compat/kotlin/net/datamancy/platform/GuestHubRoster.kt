package net.datamancy.platform

import kotlinx.serialization.json.*

/** Only the immutable fresh-site HUB policy selects these alternate templates. */
internal object GuestHubRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "private-jupyterhub" && it.revision == 1 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun templates(delivery: Map<String,String>, files: Map<String,String>): Map<String,String> {
        val roles = listOf("alice", "bob", "outsider")
        val roster = roles.map { GuestRosterPrincipal("hub-$it", "hub$it", "hub-$it-issuer", "hub-$it-mailbox", "/notebooks-web") }
        val base = Json.parseToJsonElement(files.getValue("jupyterhub-hub-settings.json")).jsonObject
        require(base.keys == setOf("proxyToken", "passwords", "servers") && base.getValue("passwords").jsonObject.isEmpty() &&
            base.getValue("servers").jsonObject.keys == setOf("alice", "bob"))
        val people = buildJsonObject { for (r in roles) putJsonObject(r) {
            put("sub", "{{p0:uuid:hub-$r-sub}}"); put("password", "{{p0:hex:hub-$r-native}}")
        } }
        return guestRosterTemplates(delivery, "p0v3-edge", roster, "notebooks-web") + mapOf(
            "jupyterhub-hub-settings.json" to JsonObject(base + mapOf("hubPeople" to people, "edgeProof" to JsonPrimitive("{{p0:hex:hub-roster-edge-proof}}"))).toString(),
            "caddy.json" to GuestIngressInputs.hubRoster(files.getValue("caddy.json")))
    }
}
