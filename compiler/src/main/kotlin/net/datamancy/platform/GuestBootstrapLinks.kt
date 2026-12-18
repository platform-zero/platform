package net.datamancy.platform

/** Legacy fragments borrow the administrative link without declaring it as a provider network.
 * Only the named bootstrap jobs may do so; an ordinary graph edge must not grant this privilege. */
internal object GuestBootstrapLinks {
    const val network = "db-admin"
    private data class Grant(val id: String, val revisions: IntRange, val jobs: Set<String>)
    private fun jobs(name: String) = setOf("$name-db-init", "$name-db-finalize")
    private val legacy = mapOf(
        "forgejo" to Grant("forgejo-postgres", 1..5, jobs("forgejo")),
        "keycloak" to Grant("identity-keycloak", 1..3, jobs("identity")),
        "planka" to Grant("planka-postgres", 1..2, jobs("planka")),
        "wikijs" to Grant("private-wikijs", 1..1, jobs("wikijs")),
        "firefly-iii" to Grant("private-firefly-iii", 1..5, jobs("firefly")),
        "mastodon" to Grant("private-mastodon-shared-redis-bridge", 2..5, jobs("mastodon")),
        "matrix-authentication-service" to Grant("private-matrix-authentication-service", 1..3, setOf("mas-db-init")),
        "synapse" to Grant("private-synapse", 1..1, setOf("synapse-db-init")),
        "sogo" to Grant("private-sogo-mail-groupware", 1..2, setOf("sogo-db-init")),
    )

    fun validate(definitions: List<GraphFragment>, attachments: Map<String, Set<String>>) {
        require(attachments.none { (id, networks) -> network in networks && id != "postgres" }) {
            "Cannot attach another daemon to the database bootstrap link"
        }
        val participants = definitions.filter { f -> network in f.networks || f.processes.any { network in it.networks } }
        if (participants.isEmpty()) return
        val provider = requireNotNull(participants.singleOrNull { it.product == "postgres" })
        require(provider.id == "postgres-timescale" && provider.revision == 1 &&
            provider.processes.filter { network in it.networks }.associate { it.id to it.oneShot } ==
                mapOf("postgres" to false, "postgres-init" to true))
        for (f in participants - provider) {
            val allowed = when {
                GuestPostgres.enabled(f) -> setOf(GuestPostgres.bootstrapJob(f.product))
                f.product == "mastodon" && f.revision == 1 && f.id == "private-mastodon" -> jobs("mastodon")
                else -> requireNotNull(legacy[f.product]?.takeIf { it.id == f.id && f.revision in it.revisions }) {
                    "Unreviewed database bootstrap consumer ${f.product}"
                }.jobs
            }
            val users = f.processes.filter { network in it.networks }
            require("postgres" in f.providers && users.isNotEmpty() && users.all {
                it.oneShot && it.id in allowed && it.id in f.install.processes && it.id !in f.restore.processes
            }) { "Unexpected database bootstrap access for ${f.product}" }
        }
    }
}
