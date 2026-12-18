package net.datamancy.platform

/** Isolated media fixture: no host media, devices, discovery network or public port is mounted. */
internal object JellyfinRuntime {

    // The native startup wizard is deliberately left incomplete; no pre-created admin or library.
    fun guestSiteInputs(): Map<String, String> = canonicalize(configurationInputs())

    private fun canonicalize(source: Map<String, String>): Map<String, String> =
        source.mapKeys { (key, _) -> "jellyfin-$key" }

    private fun configurationInputs(): Map<String, String> =
            mapOf("system.xml" to "<?xml version=\"1.0\" encoding=\"utf-8\"?><ServerConfiguration><IsStartupWizardCompleted>false</IsStartupWizardCompleted><PluginRepositories><RepositoryInfo><Name>Jellyfin Stable</Name><Url>https://repo.jellyfin.org/files/plugin/manifest.json</Url><Enabled>false</Enabled></RepositoryInfo></PluginRepositories><EnableAutomaticRestart>false</EnableAutomaticRestart></ServerConfiguration>\n",
                "jellyfin.env" to "JELLYFIN_DATA_DIR=/config\nJELLYFIN_CONFIG_DIR=/config/config\nJELLYFIN_LOG_DIR=/config/log\nJELLYFIN_CACHE_DIR=/cache\nJELLYFIN_FFMPEG=/usr/lib/jellyfin-ffmpeg/ffmpeg\n")
}
