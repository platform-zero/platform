package net.datamancy.platform

import kotlinx.serialization.json.*

/** Configuration for the native r1 guest publisher, not a release schedule or an enrollment receipt. */
internal object GuestRssPublisherSource {
    val database = GuestDatabaseRequest("rss", setOf("mastodon-rss-state-init", "mastodon-rss-account-bootstrap", "mastodon-rss-publisher"), environment = "rss-db.env") { _ ->
        add("rss-db.env", connection)
    }

    // The publisher joins mastodon-web, not ingress-control. Use the direct private
    // backend name and port from the native contract; guest PKI covers that name.
    fun disabledConfig(): String = buildJsonObject {
        put("schemaVersion", 1)
        put("origin", "https://social:8443")
        put("mode", "disabled")
        put("feeds", JsonArray(emptyList()))
    }.toString() + "\n"
}

/** Validates retained committed consumption OR the distinct externally signed original-site
 * ordinal-zero head. Neither path mints authority or consumes a caller-supplied permit. */
