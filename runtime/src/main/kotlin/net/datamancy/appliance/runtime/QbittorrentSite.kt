package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import net.datamancy.appliance.contracts.readBounded

internal object QbittorrentSite {
    private const val marker = "qbittorrent-local-v1\n"

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { work ->
        val user = SiteCustody.SERVICE_UID
        val password = SiteCustody.randomHex(32)
        SiteCustody.secretFile(work.resolve("operator-password"), "$password\n")
        listOf("profile", "profile/qBittorrent", "downloads").forEach {
            SiteCustody.owner(Files.createDirectory(work.resolve(it)), user, "rwx------")
        }
        val file = work.resolve("profile/qBittorrent/qBittorrent.conf")
        SiteCustody.secretFile(file, config(password))
        SiteCustody.owner(file, user, "rw-------")
    }

    private fun validate(work: Path) {
        SiteCustody.checkPath(work, 0, "rwx------", true)
        val password = work.resolve("operator-password")
        SiteCustody.checkPath(password, 0, "rw-------")
        require(readBounded(password, 65).decodeToString().matches(Regex("[0-9a-f]{64}\n")))
        listOf("profile", "profile/qBittorrent", "downloads").forEach {
            SiteCustody.checkPath(work.resolve(it), SiteCustody.SERVICE_UID, "rwx------", dir = true)
        }
        // Qt saves this file on shutdown and may change its mode. The containing directories remain private.
        require(Files.isRegularFile(work.resolve("profile/qBittorrent/qBittorrent.conf"), java.nio.file.LinkOption.NOFOLLOW_LINKS))
    }

    private fun config(password: String): String {
        val salt = ByteArray(16).also(SecureRandom()::nextBytes)
        val key = PBEKeySpec(password.toCharArray(), salt, 100000, 512)
        val encoded = Base64.getEncoder()
        val hash = try { encoded.encodeToString(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(key).encoded) }
        finally { key.clearPassword() }
        return """
            [LegalNotice]
            Accepted=true
            [AutoRun]
            enabled=false
            program=
            [BitTorrent]
            Session\DefaultSavePath=/downloads/
            Session\DHTEnabled=false
            Session\PeXEnabled=false
            Session\LSDEnabled=false
            Session\Port=16881
            Session\Interface=lo
            Session\InterfaceAddress=127.0.0.1
            [Preferences]
            Connection\UPnP=false
            WebUI\UseUPnP=false
            WebUI\Address=127.0.0.1
            WebUI\Port=8088
            WebUI\Username=p0operator
            WebUI\Password_PBKDF2="@ByteArray(${encoded.encodeToString(salt)}:$hash)"
            WebUI\LocalHostAuth=true
            WebUI\AuthSubnetWhitelistEnabled=false
            WebUI\CSRFProtection=true
            WebUI\ClickjackingProtection=true
            WebUI\HostHeaderValidation=true
            WebUI\ServerDomains=127.0.0.1
        """.trimIndent() + "\n"
    }
}
