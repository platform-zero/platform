package net.datamancy.platform

import kotlinx.serialization.json.*

/** Six alternate input templates, selected together only by a fresh V4 policy. */
internal object GuestSeafileRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "private-seafile" && it.revision == 2 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun templates(delivery: Map<String,String>, files: Map<String,String>): Map<String,String> {
        val roles = listOf("reader", "outsider")
        val people = roles.map { role -> val field = "seafile-$role"
            GuestRosterPrincipal(field, "file$role", "$field-issuer", "$field-mailbox", "/files-web") }
        val original = Json.parseToJsonElement(files.getValue("seafile-users.json")).jsonObject
        require(original == buildJsonObject {
            put("email", "{{p0:policy:owner-email}}"); put("password", "{{p0:hex:seafile-owner-password}}")
        })
        val accounts = buildJsonObject {
            put("schema", "p0-seafile-roster-v1"); put("owner", original)
            for (r in roles) putJsonObject(r) {
                put("email", "{{p0:policy:seafile-$r}}@p0.home.arpa"); put("password", "{{p0:hex:seafile-$r-native}}")
            }
        }
        return guestRosterTemplates(delivery, "p0v3-edge", people, "files-web") + mapOf(
            "seafile-users.json" to "$accounts\n", "caddy.json" to GuestIngressInputs.filesRoster(files.getValue("caddy.json")))
    }
}
