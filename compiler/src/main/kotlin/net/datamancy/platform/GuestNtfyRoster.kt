package net.datamancy.platform

/** Six alternate templates, selected together only by the original NTFY1 policy. */
internal object GuestNtfyRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "shared-ntfy" && it.revision == 3 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun templates(delivery: Map<String, String>, files: Map<String, String>): Map<String, String> {
        val people = listOf("subscriber", "visitor").map { role ->
            val field = "ntfy-$role"
            GuestRosterPrincipal(field, "notify$role", "$field-issuer", "$field-mailbox", "/ntfyweb")
        }
        val config = CanonicalFreshNtfySource.guestInputs("p0.home.arpa").getValue("ntfy-config.yml")
        require(files.getValue("ntfy-config.yml") == config)
        return withConsoleVerification(guestRosterTemplates(delivery, "p0v3-edge", people, "ntfyweb")) + mapOf(
            "ntfy-config.yml" to config + "cache-duration: 168h\n",
            "caddy.json" to GuestIngressInputs.ntfyRoster(files.getValue("caddy.json")))
    }
}
