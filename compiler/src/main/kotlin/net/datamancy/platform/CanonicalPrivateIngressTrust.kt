package net.datamancy.platform

internal object CanonicalPrivateIngressTrust {
    internal data class FrontLeaf(val hostname: String, val product: String, val ca: String,
        val leaf: RuntimeFile, val key: RuntimeFile, val guestCopies: Map<String, String> = emptyMap()) {
        val files get() = listOf(leaf, key)

        fun guestFiles(owner: GraphFragment, reader: FragmentProcess): List<RuntimeFile> {
            require(owner.product == product)
            val sourceReaders = owner.processes.filter { p -> p.files.any { it.file == key.file } }
            require(sourceReaders.isNotEmpty() && sourceReaders.any { !it.oneShot } &&
                sourceReaders.map { it.userId }.distinct().size == 1) { "No unambiguous runtime key owner for $hostname" }
            if (sourceReaders.first().userId == reader.userId) return files
            require(guestCopies.keys == files.map { it.file }.toSet()) {
                "$hostname must declare scoped Caddy copies for a cross-UID leaf/key"
            }
            return files.map { it.copy(file = guestCopies.getValue(it.file)) }
        }
    }

    private fun front(host: String, product: String, ca: String, source: String, target: String = source,
        copyForGuest: Boolean = false) = FrontLeaf("$host.datamancy.net", product, "$ca-ca.pem",
        RuntimeFile("$source-web.pem", "/run/secrets/$target-web.pem"),
        RuntimeFile("$source-web-key.pem", "/run/secrets/$target-web-key.pem"),
        if (copyForGuest) mapOf("$source-web.pem" to "$source-caddy-web.pem",
            "$source-web-key.pem" to "$source-caddy-web-key.pem") else emptyMap())

    // Order matches the existing host mount inventory; Keycloak's pair is already in Caddy's source fragment.
    internal val frontLeaves = listOf(
        front("auth", "keycloak", "identity", "identity"),
        front("office", "onlyoffice", "onlyoffice-office", "onlyoffice-office", "office", copyForGuest = true),
        front("files", "seafile", "seafile", "seafile", "files"),
        front("work", "huly", "huly", "huly", "work"),
        front("groupware", "sogo", "sogo", "sogo", "groupware", copyForGuest = true),
        front("firefly", "firefly-iii", "finance-ingress", "finance-ingress", copyForGuest = true)
    )

}
