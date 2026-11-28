package net.datamancy.platform

/** Off-guest renderers for audited full-image fragments. These strings are templates, not
 * usable credentials: the guest owns persistent 32-byte slot generation and substitution.
 * A partial result is intentional; it does not authorize starting an incomplete install. */
internal object GuestLocalSiteInputs {
    private const val privateDomain = "p0.home.arpa"
    private fun origin(role: String) = "https://$role.$privateDomain"

    fun forSelection(fragments: List<GraphFragment>): Map<String, String> {
        require(fragments.distinctBy { it.product }.size == fragments.size) { "Select one revision per product" }
        return buildMap {
            for (fragment in fragments) {
                val outputs = when (Triple(fragment.product, fragment.id, fragment.revision)) {
                    Triple("homeassistant", "private-homeassistant", 1) -> HomeAssistantRuntime.guestSiteInputs()
                    Triple("jellyfin", "private-jellyfin", 1) -> JellyfinRuntime.guestSiteInputs()
                    Triple("donetick", "private-donetick", 3) -> DonetickRuntime.guestSiteInputs(origin("donetick"))
                    Triple("opensearch", "private-opensearch", 2) -> OpenSearchRuntime.guestSiteInputs()
                    Triple("planka", "planka-postgres", 2) -> planka(fragment)
                    // Release already provides the path-only environment. Native WebUI config
                    // needs explicit legal approval and PBKDF2 derivation from the real ingress grant.
                    Triple("qbittorrent", "private-qbittorrent", 1) -> emptyMap()
                    else -> emptyMap()
                }
                val owned = fragment.inputs.filter { it.owner == fragment.product }.map { it.name }.toSet()
                for ((name, text) in outputs) {
                    require(name in owned && !name.endsWith(".pem")) { "Undeclared local site template: $name" }
                    require(put(name, text) == null) { "Duplicate local site template: $name" }
                }
            }
        }
    }

    private fun planka(fragment: GraphFragment): Map<String, String> {
        val runtime = RuntimeDatabaseAccess("planka", "postgres", "postgres", "planka", "planka",
            "planka-runtime.env", "planka-data")
        val migration = RuntimeDatabaseAccess("planka-init", "postgres", "postgres", "planka", "planka_migrate",
            "planka-migration.env", "planka-data")
        require(fragment.install.databaseAccess.size == 2 &&
            fragment.install.databaseAccess.toSet() == setOf(runtime, migration) &&
            fragment.restore.databaseAccess == listOf(runtime)) { "Unexpected Planka database access scope" }
        return PlankaRuntime.guestSiteInputs(origin("planka"))
    }
}
