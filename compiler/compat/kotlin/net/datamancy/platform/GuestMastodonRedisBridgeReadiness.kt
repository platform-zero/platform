package net.datamancy.platform

/** Only called for the install-time r5 bridge; use that process's selected interpreter and mounts. */
internal object GuestMastodonRedisBridgeReadiness {
    fun project(p: RuntimeProcess): RuntimeProcess {
        val python = requireNotNull(p.entrypoint)
        val script = p.files.single { it.file == "mastodon-redis-bridge.py" }.target
        val config = p.files.single { it.file == "mastodon-redis-bridge.json" }.target
        val journal = p.volumes.single { it.volume == "mastodon-redis-bridge-journal" }.target
        require(p.id == "mastodon-redis-bridge" && !p.oneShot && p.userId == 1000 && "mastodon-bridge-journal-init" in p.dependencies &&
            p.command == listOf("-I", script, config) && p.readiness == listOf("/bin/sh", "-ec",
                "test -d $journal; test \"\$(stat -c %a $journal)\" = 700"))
        // Exercise the authenticated RESP2 and Sidekiq RESP3 paths with the selected interpreter.
        return p.copy(readiness = listOf(python, "-I", script, "--check-ready", config))
    }
}
