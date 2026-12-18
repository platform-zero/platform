package net.datamancy.platform

/** Off-guest renderers for audited full-image fragments. These strings are templates, not
 * usable credentials: P0SITE owns commissioning, slot generation, and substitution.
 * Site-independent executable inputs are provided separately by the release. */
internal object GuestLocalSiteInputs {
    private const val privateDomain = "p0.home.arpa"
    private fun origin(role: String) = "https://$role.$privateDomain"

    fun forSelection(fragments: List<GraphFragment>, choreRoster: Boolean = false, direct: Boolean = false, fullStack: Boolean = false): Map<String, String> {
        require(fragments.distinctBy { it.product }.size == fragments.size) { "Select one revision per product" }
        return buildMap {
            for (fragment in fragments) {
                val outputs = when (Triple(fragment.product, fragment.id, fragment.revision)) {
                    Triple("jellyfin", "private-jellyfin", 1) -> JellyfinRuntime.guestSiteInputs().let { if (GuestMediaAuth.wired(fragment)) GuestMediaAuth.inputs(it, fullStack) else it }
                    Triple("donetick", "private-donetick", 3) -> DonetickRuntime.guestSiteInputs(origin(if (direct) "donetick-native" else "donetick"), androidClient = choreRoster && !GuestChoreAuth.wired(fragment)).let { if (GuestChoreAuth.wired(fragment)) GuestChoreAuth.ssoInputs(it, fullStack) else it }
                    Triple("opensearch", "private-opensearch", 2) -> OpenSearchRuntime.guestSiteInputs()
                    Triple("qbittorrent", "private-qbittorrent", 1) -> QbittorrentRuntime.guestSiteInputs(privateDomain).let {
                        if (GuestTransferAuth.wired(fragment)) GuestTransferAuth.inputs(it, fullStack) else it
                    }
                    else -> guestApplications.inputs(fragment)?.site?.invoke(fragment, fullStack).orEmpty()
                }
                val owned = fragment.inputs.filter { it.owner == fragment.product }.map { it.name }.toSet()
                for ((name, text) in outputs) {
                    require(name in owned && fragment.templates.none { it.output == name } && !name.endsWith(".pem")) {
                        "Undeclared or conflicting local site template: $name"
                    }
                    require(put(name, text) == null) { "Duplicate local site template: $name" }
                }
            }
        }
    }
}
