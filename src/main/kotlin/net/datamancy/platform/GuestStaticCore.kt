package net.datamancy.platform

/** Audited site-independent inputs for the selected full-release fragment revisions. */
internal object GuestStaticCore {
    fun inputs(owner: String, revision: Int): Map<String, String> = when (owner to revision) {
        "caddy" to 3 -> mapOf("caddy.env" to CaddyRuntime.runtimeEnv())
        "openbao" to 1 -> mapOf("bao.env" to OpenBaoRuntime.runtimeEnv())
        "opensearch" to 2 -> mapOf("opensearch-search.env" to OpenSearchRuntime.runtimeEnv())
        "portal" to 1 -> mapOf(
            "portal-settings.yaml" to CanonicalPortalSource.settingsYaml(),
            "portal-widgets.yaml" to CanonicalPortalSource.widgetsYaml(),
        )
        "qbittorrent" to 1 -> mapOf("qbittorrent-qbittorrent.env" to QbittorrentRuntime.pathOnlyEnv())
        "searxng" to 1 -> mapOf("searxng-searxng.env" to SearxngRuntime.runtimeEnv())
        else -> emptyMap()
    }
}
