package net.datamancy.platform

/** Homepage configuration comes only from owned, exact approved routes. It never
 * manufactures an upstream, publishes a private service or embeds an auth token.
 * Acquired Homepage and an authenticated ingress are separate admission gates.
 */
internal object CanonicalPortalSource {
    fun settingsYaml(): String = "title: Platform Zero\nheaderStyle: clean\n" +
        "hideVersion: true\nshowStats: false\n"
    fun widgetsYaml(): String = "[]\n"

    fun inputs(routes: List<SiteRouteOwner>, approved: Set<String>, selectedR9: Boolean = false,
        portable: PortablePrivateRoutes? = null): Map<String, String> {
        val full = portable == null && (selectedR9 || CanonicalSharedYamlGraph.manifest().revision == 9)
        val selected = portable?.hosts?.values?.toSet()
        require(routes.isNotEmpty() && routes.map { it.host }.distinct().size == routes.size &&
            routes.all { it.host in approved && (if (selected != null) it.host in selected
                else it.host.matches(Regex("[a-z0-9-]+\\.datamancy\\.net")) ||
                    full && (it.host == "datamancy.net" ||
                        it.host.matches(Regex("[a-z0-9-]+\\.[a-z0-9-]+\\.datamancy\\.net")))) &&
                it.product.matches(Regex("[a-z][a-z0-9-]{0,63}")) })
        return mapOf("portal-settings.yaml" to settingsYaml(),
            "portal-services.yaml" to servicesYaml(routes), "portal-widgets.yaml" to widgetsYaml()) +
            if (portable == null) emptyMap() else mapOf("portal.env" to environment(portable.host("portal")))
    }

    fun guestInputs(fragments: List<GraphFragment>): Map<String, String> {
        val routes = CanonicalGraphCaddyfile.guestBrowserRoutes(fragments)
        val host = "portal.${GuestIdentitySiteInputs.ZONE}"
        val portalHosts = routes.filter { it.product == "portal" }.map { it.host }
        require(host in portalHosts && routes.all {
            it.host == GuestIdentitySiteInputs.ZONE || it.host.endsWith(".${GuestIdentitySiteInputs.ZONE}")
        })
        val allowed = listOf(host) + (portalHosts - host)
        return mapOf("portal-services.yaml" to servicesYaml(routes),
            "portal.env" to environment(allowed.joinToString(",")))
    }

    private fun environment(host: String) = "LOG_TARGETS=stdout\nHOMEPAGE_ALLOWED_HOSTS=$host,portal:3000\n"

    private fun servicesYaml(routes: List<SiteRouteOwner>): String = buildString {
        append("- Platform Zero:\n")
        routes.sortedBy { it.host }.forEach { route ->
            append("    - ").append(route.product).append(":\n")
            append("        href: https://").append(route.host).append("/\n")
            append("        description: Private, owner-controlled route\n")
        }
    }
}
