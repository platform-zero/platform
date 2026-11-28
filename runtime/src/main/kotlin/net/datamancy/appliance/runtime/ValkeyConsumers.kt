package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import net.datamancy.appliance.contracts.readBounded

/** A separate store. The legacy valkey unit, volume, listener and ABI are untouched. */
internal object ValkeyConsumers {
    private const val marker = "valkey-consumers-v1\n"
    private val actors = listOf("seafile", "erpnext")
    private val server = """
        bind 0.0.0.0
        port 6379
        protected-mode yes
        aclfile /p0/users.acl
        dir /data
        appendonly yes
        save ""
        maxmemory 64mb
        maxmemory-policy noeviction
    """.trimIndent() + "\n"

    private fun acl(passwords: Map<String, String>) = buildString {
        appendLine("user default reset off")
        for ((actor, password) in passwords) {
            val digest = MessageDigest.getInstance("SHA-256").digest(password.encodeToByteArray()).toHexString()
            appendLine("user $actor reset on #$digest ~app:$actor:* +ping +get +set +del +expire +pttl")
        }
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { root ->
        val uid = SiteCustody.SERVICE_UID
        SiteCustody.owner(Files.createDirectory(root.resolve("data")), uid, "rwx------")
        val passwords = actors.associateWith { actor ->
            SiteCustody.randomHex(32).also { SiteCustody.secretFile(root.resolve("$actor.password"), it) }
        }
        SiteCustody.secretFile(root.resolve("server.conf"), server)
        SiteCustody.owner(root.resolve("server.conf"), uid, "r--------")
        SiteCustody.secretFile(root.resolve("users.acl"), acl(passwords))
        SiteCustody.owner(root.resolve("users.acl"), uid, "r--------")
    }

    private fun validate(root: Path) {
        SiteCustody.checkPath(root, 0, "rwx------", true)
        SiteCustody.checkPath(root.resolve("data"), SiteCustody.SERVICE_UID, "rwx------", dir = true)
        for (actor in actors) {
            val file = root.resolve("$actor.password")
            SiteCustody.checkPath(file, 0, "rw-------")
            require(readBounded(file, 64).decodeToString().matches(Regex("[0-9a-f]{64}")))
        }
        for (file in listOf("server.conf", "users.acl"))
            SiteCustody.checkPath(root.resolve(file), SiteCustody.SERVICE_UID, "r--------")
    }
}
