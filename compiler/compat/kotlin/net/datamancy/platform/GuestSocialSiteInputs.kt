package net.datamancy.platform

/** Off-guest templates only. GuestCoreSiteInputs binds the bridge tokens and shared
 * Valkey ACL; guest PKI binds the HTTPS leaf and the publisher's copy of its CA.
 * Site rendering supplies VAPID and the commissioned owner's private bootstrap
 * scalars. The publisher token ledger is a native initializer output, never a site seed.
 */
internal object GuestSocialSiteInputs {
    fun forSelection(fragments: List<GraphFragment>): Map<String, String> {
        require(fragments.map { it.product }.distinct().size == fragments.size) { "Select one revision per product" }
        return buildMap {
            for (fragment in fragments.sortedBy { it.product }) {
                val files = when (Triple(fragment.product, fragment.id, fragment.revision)) {
                    Triple("mastodon", "private-mastodon-shared-redis-bridge", 5) ->
                        CanonicalFreshMastodonSource.guestTemplates("social.p0.home.arpa",
                            GuestCoreSiteInputs.MASTODON_GENERATION, hex("postgres-admin"),
                            hex("mastodon-db-migration"), hex("mastodon-db-runtime"), hex("valkey-mastodon-front"),
                            MastodonRuntime.RailsSecrets(secretKeyBase = hex("mastodon-secret-key-base"),
                                primaryKey = hex("mastodon-active-record-primary-key"),
                                deterministicKey = hex("mastodon-active-record-deterministic-key"),
                                keyDerivationSalt = hex("mastodon-active-record-key-derivation-salt"))) +
                            if (fragments.any { it.product == "mastodon-rss-publisher" && it.revision == 1 })
                                mapOf("rss-bootstrap.rb" to CanonicalFreshMastodonSource.guestRssIssuer()) else emptyMap()
                    Triple("mastodon-rss-publisher", "private-mastodon-rss-publisher", 1) -> {
                        require(fragment.restore.processOverrides.getValue("mastodon-rss-publisher").command.last() ==
                            "serve-disabled")
                        mapOf("mastodon-rss-config.json" to GuestRssPublisherSource.disabledConfig())
                    }
                    else -> emptyMap()
                }
                for ((name, template) in files) {
                    require(fragment.inputs.singleOrNull { it.name == name }?.owner == fragment.product &&
                        fragment.templates.none { it.output == name } && !name.endsWith(".pem")) {
                        "Undeclared site-only social template: $name"
                    }
                    require(put(name, template) == null) { "Duplicate social template: $name" }
                }
            }
        }
    }

    private fun hex(slot: String) = "{{p0:hex:$slot}}"
}
