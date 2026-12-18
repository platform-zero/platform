package net.datamancy.platform

/** Off-guest templates only. GuestCoreSiteInputs binds the bridge tokens and shared
 * Valkey ACL; guest PKI binds the HTTPS leaf and the publisher's copy of its CA.
 * Site rendering supplies VAPID and the commissioned owner's private bootstrap
 * scalars. The publisher token ledger is a native initializer output, never a site seed.
 */
internal object GuestSocialSiteInputs {
    /** A Mastodon-only guest must not start an issuer for an unselected RSS publisher. */
    fun wire(fragments: List<GraphFragment>): List<GraphFragment> {
        if (fragments.any { it.product == "mastodon-rss-publisher" }) return fragments
        val job = "mastodon-rss-feature"
        return fragments.map { f ->
            if (f.id != "private-mastodon-shared-redis-bridge" || f.revision != 5) return@map f
            val finalizer = "mastodon-db-finalize"
            require(f.install.dependencies.getValue(job) == listOf("mastodon-fresh-users", "mastodon-redis-bridge") &&
                f.install.dependencies.getValue(finalizer) == listOf(job) && job !in f.restore.processes)
            f.copy(processes = f.processes.filterNot { it.id == job }, inputs = f.inputs.mapNotNull {
                val consumers = it.consumers - job
                if (consumers.isEmpty()) null else it.copy(consumers = consumers)
            }, install = f.install.copy(processes = f.install.processes - job, dependencies =
                (f.install.dependencies - job) + (finalizer to listOf("mastodon-fresh-users")))).validate()
        }
    }

    fun forSelection(fragments: List<GraphFragment>, generated: Boolean = false, full: Boolean = false): Map<String, String> {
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
                                keyDerivationSalt = hex("mastodon-active-record-key-derivation-salt"))).filterKeys {
                                it != "rss-accounts.json" || fragment.processes.any { p -> p.id == "mastodon-rss-feature" }
                            } +
                            if (fragments.any { it.product == "mastodon-rss-publisher" && it.revision == 1 })
                                mapOf("rss-bootstrap.rb" to CanonicalFreshMastodonSource.guestRssIssuer()) else emptyMap()
                    Triple("mastodon-rss-publisher", "private-mastodon-rss-publisher", 1) -> {
                        require(fragment.restore.processOverrides.getValue("mastodon-rss-publisher").command.last() ==
                            "serve-disabled")
                        mapOf("mastodon-rss-config.json" to GuestRssPublisherSource.disabledConfig())
                    }
                    else -> emptyMap()
                }
                val base = if (generated && fragment.product == "mastodon") {
                    // The annual public/shareable report is outside the private journey and
                    // its event keys are deliberately not in the Redis bridge admission profile.
                    val init = "mastodon-fresh-users.rb"; val source = files.getValue(init)
                    val transaction = "  User.transaction do\n"
                    require(source.split(transaction).size == 2)
                    files + (init to source.replace(transaction, transaction + "    Setting.wrapstodon = false\n"))
                } else files
                val active = if (GuestSocialAuth.wired(fragment)) GuestSocialAuth.inputs(base, full) else base
                for ((name, template) in active) {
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
