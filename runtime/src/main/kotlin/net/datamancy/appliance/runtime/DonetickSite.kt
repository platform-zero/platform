package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/** Native account enrollment in this projection is reachable only in the no-network namespace. */
internal object DonetickSite {
    private const val marker = "donetick-local-v1\n"
    private const val uid = SiteCustody.SERVICE_UID

    private fun validate(state: Path) {
        SiteCustody.initialized(state, marker)
        SiteCustody.checkPath(state.resolve("selfhosted.yaml"), uid, "rw-------")
        val data = state.resolve("data")
        SiteCustody.checkPath(data, uid, "rwx------", true)
        val db = data.resolve("donetick.db")
        val admitted = state.resolve("admitted")
        if (Files.exists(admitted, NOFOLLOW_LINKS)) {
            SiteCustody.checkPath(admitted, 0, "rw-------")
            requireDatabase(db)
        } else if (Files.exists(db, NOFOLLOW_LINKS)) requireDatabase(db)
    }

    private fun requireDatabase(db: Path) {
        require(Files.isRegularFile(db, NOFOLLOW_LINKS) && Files.size(db) > 0 &&
            Files.getAttribute(db, "unix:uid", NOFOLLOW_LINKS) == uid) { "missing or invalid DoneTick database" }
    }

    fun admit(state: Path) {
        requireDatabase(state.resolve("data/donetick.db"))
        val admitted = state.resolve("admitted")
        if (!Files.exists(admitted, NOFOLLOW_LINKS)) SiteCustody.secretFile(admitted, "ready\n")
        validate(state)
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { work ->
        SiteCustody.owner(Files.createDirectory(work.resolve("data")), uid, "rwx------")
        val config = work.resolve("selfhosted.yaml")
        SiteCustody.secretFile(config, """
            name: selfhosted
            is_done_tick_dot_com: false
            is_user_creation_disabled: false
            database:
              type: sqlite
              migration: true
            jwt:
              secret: ${SiteCustody.randomHex(32)}
              session_time: 24h
              max_refresh: 168h
            server:
              port: 2021
              read_timeout: 10s
              write_timeout: 10s
              rate_period: 60s
              rate_limit: 300
              cors_allow_origins: ['http://127.0.0.1:2021']
              serve_frontend: true
              serve_swagger: false
              public_host: http://127.0.0.1:2021
            logging:
              level: error
              encoding: json
              development: false
            email:
              log_raw_url: false
            storage:
              storage_type: local
              base_path: /p0/state/uploads
            bridge:
              enabled: false
            realtime:
              enabled: false
        """.trimIndent() + "\n")
        SiteCustody.owner(config, uid, "rw-------")
    }
}
