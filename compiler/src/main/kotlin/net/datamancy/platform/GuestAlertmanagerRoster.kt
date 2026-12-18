package net.datamancy.platform

/** No change to the operator or Caddy's GROUP matcher. The extra user has no groups. */
internal object GuestAlertmanagerRoster {
    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "private-alertmanager" && it.revision == 2 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun templates(delivery: Map<String,String>) = withConsoleVerification(guestRosterTemplates(delivery, "p0v3-edge", listOf(
        GuestRosterPrincipal("alertmanager-excluded", "alertsvisitor", "alertmanager-excluded-issuer",
            "alertmanager-excluded-mailbox", null))))
}
