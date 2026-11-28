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
        val yaml = buildString {
            append("- Platform Zero:\n")
            routes.sortedBy { it.host }.forEach { route ->
                append("    - ").append(route.product).append(":\n")
                append("        href: https://").append(route.host).append("/\n")
                append("        description: Private, owner-controlled route\n")
            }
        }
        return mapOf("portal-settings.yaml" to settingsYaml(),
            "portal-services.yaml" to yaml, "portal-widgets.yaml" to widgetsYaml()) +
            if (portable == null) emptyMap() else mapOf("portal.env" to
                "LOG_TARGETS=stdout\nHOMEPAGE_ALLOWED_HOSTS=${portable.host("portal")},portal:3000\n")
    }
}
