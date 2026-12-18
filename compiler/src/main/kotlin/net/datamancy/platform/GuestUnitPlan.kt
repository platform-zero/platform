package net.datamancy.platform

/** Final post-OCI deployment. The renderer cannot receive a policy for a different process list. */
internal class GuestUnitPlan(val spec: GuestDeployment, requests: Map<String, GuestUnitRequest>) {
    val policy = GuestUnitPolicy(spec.processes, requests)
    val dependencies = spec.processes.associate { p ->
        p.id to (p.dependencies + spec.databaseAccess.filter { it.consumer == p.id }.map { it.provider }).distinct()
    }
    val order: List<String>
    val firstDaemon: String?
    val handoffs: Map<String, GuestHandoff>

    init {
        require(spec.unmountedRecoveryVolumes.isEmpty() && spec.volumes.all { it.mappedOwners.isEmpty() }) {
            "Guest does not support unmounted recovery volumes or explicit owner mappings"
        }
        GuestValidation.validateGuest(spec)
        order = DependencyOrder.resolve(dependencies)
        firstDaemon = SharedStoreOrdering.first(spec.processes, dependencies)
        handoffs = GuestHandoff.review(spec.processes)
    }
}

/** This is only a scheduling hint. It must not create new dependencies or affect initializer IDs. */
private object SharedStoreOrdering {
    fun first(processes: List<RuntimeProcess>, dependencies: Map<String, List<String>>): String? {
        if ("valkey" !in dependencies["auth-gateway"].orEmpty()) return null
        val cache = processes.single { it.id == "valkey" }
        require(!cache.oneShot && dependencies.getValue(cache.id).isEmpty()) {
            "Shared Valkey must be a root daemon to order unrelated network jobs"
        }
        return cache.id
    }
}

/** Closed set of installed helpers. There is no application-supplied systemd directive. */
internal enum class GuestHandoff(val executable: String) {
    RSS_TOKEN("/usr/libexec/p0/rss-token-handoff");

    companion object {
        fun review(processes: List<RuntimeProcess>): Map<String, GuestHandoff> {
            val enroll = processes.singleOrNull { it.id == "mastodon-rss-account-bootstrap" } ?: return emptyMap()
            val issuer = processes.single { it.id == "mastodon-rss-feature" }
            require(enroll.oneShot && enroll.userId == 10000 && enroll.groupId == 10000 &&
                "mastodon-rss-tokens.json" in enroll.files.map { it.file } &&
                enroll.dependencies.containsAll(listOf(issuer.id, "social")) && issuer.oneShot && issuer.userId == 991 &&
                issuer.groupId == 991 && RuntimeMount("mastodon-bootstrap", "/bootstrap") in issuer.volumes) {
                "Unexpected native RSS token handoff endpoints"
            }
            return mapOf(enroll.id to RSS_TOKEN)
        }
    }
}
