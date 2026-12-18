package net.datamancy.platform

/** Authenticated private transfer fixture. No trackers, DHT, peer discovery, UPnP or host media mounts. */
internal object QbittorrentRuntime {

    // Kept separate as a release input; no raw WebUI credential in the daemon env.
    fun pathOnlyEnv(): String = "HOME=/config\nXDG_CONFIG_HOME=/config\nXDG_DATA_HOME=/config\n"

    fun guestSiteInputs(domain: String): Map<String, String> = mapOf(
        "qbittorrent-qbittorrent.conf" to configuration(
            username = "{{p0:policy:owner-login}}",
            passwordSetting = "{{p0:qbt-pbkdf:qbt-native}}",
            legalNotice = "{{p0:policy:qbt-legal}}",
            // Quote the QSettings string: semicolons outside quotes start an INI comment.
            serverDomains = "\"qbittorrent;qbittorrent.$domain;qbittorrent-native.$domain\""))

    private fun configuration(username: String, passwordSetting: String, legalNotice: String, serverDomains: String): String = """
        [LegalNotice]
        Accepted=$legalNotice
        [AutoRun]
        enabled=false
        program=
        [BitTorrent]
        Session\DefaultSavePath=/downloads/
        Session\DHTEnabled=false
        Session\PeXEnabled=false
        Session\LSDEnabled=false
        Session\Port=6881
        [Preferences]
        Connection\UPnP=false
        Connection\PortRangeMin=6881
        Downloads\SavePath=/downloads/
        WebUI\Address=*
        WebUI\Port=8080
        WebUI\Username=$username
        WebUI\Password_PBKDF2="$passwordSetting"
        WebUI\LocalHostAuth=true
        WebUI\AuthSubnetWhitelistEnabled=false
        WebUI\CSRFProtection=true
        WebUI\ClickjackingProtection=true
        WebUI\HostHeaderValidation=true
        WebUI\ServerDomains=$serverDomains
    """.trimIndent() + "\n"
}
