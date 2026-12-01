package net.datamancy.platform

/** Generated only for a selected disposable roster capability. The guest still requires explicit GRAFANA1. */
internal object GuestGrafanaRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        listOf("private-grafana" to 2, "private-prometheus" to 2, "private-caddy" to 3,
            "private-keycloak-auth-gateway" to 1).all { (id, rev) -> fs.any { it.id == id && it.revision == rev } }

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
