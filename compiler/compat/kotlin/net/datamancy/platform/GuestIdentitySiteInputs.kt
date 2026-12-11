package net.datamancy.platform

/** Canonical private identity templates. Only P0SITE can commission the owner and
 * materialize the shared subject and independent native credential slots. */
internal object GuestIdentitySiteInputs {
    const val ZONE = "p0.home.arpa"
    const val ISSUER_ORIGIN = "https://auth.$ZONE"
    const val ISSUER = "$ISSUER_ORIGIN/realms/p0v3"
    const val OWNER_SUBJECT = "{{p0:uuid:site-owner-sub}}"
    private const val PROXY_CA_PATH = "/run/secrets/identity-ca.pem"

    // The 7.15.2 flag is singular (--provider-ca-file), but the config/env key
    // is plural. Without it, discovery uses the image's public trust store.
    fun oauth2ProxyEnvironment(template: String): String {
        val legacy = "OAUTH2_PROXY_PROVIDER_CA_FILE=$PROXY_CA_PATH"
        val native = "OAUTH2_PROXY_PROVIDER_CA_FILES=$PROXY_CA_PATH"
        val lines = template.split('\n')
        require(lines.filter { it.startsWith("OAUTH2_PROXY_PROVIDER_CA_FILE") } == listOf(legacy)) {
            "Unexpected oauth2-proxy CA binding"
        }
        return lines.joinToString("\n") { if (it == legacy) native else it }
    }

    fun forSelection(fragments: List<GraphFragment>): Map<String, String> {
        val byProduct = fragments.associateBy { it.product }
        require(byProduct.size == fragments.size) { "Select one revision per product" }
        fun selected(product: String, id: String, revision: Int) = byProduct[product]?.takeIf {
            it.id == id && it.revision == revision
        }
        val identity = selected("keycloak", "identity-keycloak", 3)
        val gateway = selected("keycloak-auth-gateway", "private-keycloak-auth-gateway", 1)
        val mas = selected("matrix-authentication-service", "private-matrix-authentication-service", 3)
        val bookstack = selected("bookstack", "private-bookstack", 4)
        val finance = selected("firefly-iii", "private-firefly-iii", 5)
        val portal = selected("portal", "private-portal", 1)
        return buildMap {
            fun own(fragment: GraphFragment, files: Map<String, String>) {
                val ref = "v3/${fragment.product}/r${fragment.revision}"
                val sourced = GuestReleaseInputs.forFragment(ref, fragment).keys +
                    GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
                for ((name, text) in files) {
                    if (name in sourced) continue
                    require(!name.endsWith(".pem") && fragment.inputs.any {
                        it.owner == fragment.product && it.name == name
                    }) { "Undeclared identity site input: $name" }
                    require(put(name, text) == null) { "Duplicate identity site input: $name" }
                }
            }
            if (identity != null) {
                val clients = buildList {
                    if (gateway != null) add("p0v3-edge")
                    if (mas != null) add("matrix-mas")
                    if (GuestForgejoAuth.wired(byProduct["forgejo"])) add(GuestForgejoAuth.clientId)
                    if (GuestHomeAuth.wired(byProduct["homeassistant"])) add(GuestHomeAuth.clientId)
                    if (GuestMediaAuth.wired(byProduct["jellyfin"])) add(GuestMediaAuth.clientId)
                    if (GuestSocialAuth.wired(byProduct["mastodon"])) add(GuestSocialAuth.clientId)
                    if (GuestFilesAuth.wired(byProduct["seafile"])) add(GuestFilesAuth.clientId)
                    if (GuestBoardAuth.wired(byProduct["planka"])) add(GuestBoardAuth.clientId)
                    if (GuestTransferAuth.wired(byProduct["qbittorrent"])) add(GuestTransferAuth.clientId)
                    if (GuestGroupwareAuth.wired(byProduct["sogo"])) add(GuestGroupwareAuth.clientId)
                    if (GuestHubRoster.oidc(byProduct["jupyterhub"])) add(GuestHubRoster.clientId)
                    if (GuestGrafanaAuth.wired(byProduct["grafana"])) add(GuestGrafanaAuth.clientId)
                    if (GuestDeskAuth.wired(byProduct["erpnext"])) add(GuestDeskAuth.clientId)
                    if (GuestChoreAuth.wired(byProduct["donetick"])) add("donetick")
                    if (bookstack != null) add("bookstack")
                    if (byProduct["wikijs"]?.let(GuestWiki::selected) == true) add("wikijs")
                    if (finance != null) {
                        add("firefly-sso")
                        add("firefly-importer-sso")
                    }
                }
                own(identity, IdentityRuntime.guestInputs(clients, financeLogout = finance?.templates?.any { it.resource == "guest-consent-provider.php" } == true))
                // Business owns both proxy environment files; only their realm clients belong here.
            }
            if (portal != null) own(portal, CanonicalPortalSource.guestInputs(fragments))
            // Ingress owns caddy.json. This realm does not grant host controller roles.
        }.toSortedMap()
    }
}
