package net.datamancy.platform

/** A provider-less application contribution, compiled into the one fixed canonical member.
 * Its spec is a partial graph: external provider edges are resolved by composeProviders, not
 * by creating another SQL/cache daemon or copying a provider volume into an application member.
 */
internal enum class CanonicalIdentityWebConsumer(val product: String, val process: String) {
    MAS("matrix-authentication-service", "mas"), BOOKSTACK_PHP("bookstack", "bookstack-php")
}
internal data class CanonicalProviderFragment(val product: String, val spec: GuestDeployment,
    val providerNetworks: Map<String, Set<String>> = emptyMap(),
    val webNetworks: Set<String> = emptySet(),
    /** Only fixed, reviewed process IDs on the existing private Caddy/Keycloak identity-web. */
    val identityWebConsumers: Set<CanonicalIdentityWebConsumer> = emptySet())
/** A selected application's unique Valkey principal; only its exact key/channel namespace is granted. */
internal data class CanonicalCachePrincipal(val product: String, val password: String) {
    val username: String get() = product.replace('-', '_')
    val namespace: String get() = if (product == "erpnext") "p0_erp|" else "app:$product:"
    /** Frappe v15.125.0 uses a DB-qualified cache namespace, RQ v1.15.1 uses
     * separate queue/worker keys, and realtime publishes fixed channels. This
     * principal is ONLY injected into the A09 authenticated fixed bridge; ERP
     * daemons never obtain this password or a direct cache-data edge. The bridge
     * restricts KEYS (Valkey 7.2.15 has no key spec) and rejects arbitrary SCAN,
     * scripting, key enumeration and non-ERP channels before this ACL is reached.
     */
    fun aclRule(): String {
        require(product != "mastodon") {
            "Original Mastodon Redis/Sidekiq keys and channels have no authenticated namespace projection; " +
                "a shared Valkey ACL would either expose peer keys or reject live work"
        }
        return if (product == "erpnext") {
        "user $username on >$password ~p0_erp|* ~rq:[^q]* ~rq:queues ~rq:queue:p0v3-erp:* " +
            "&events &open_in_editor &rq:pubsub:* -@all +@read +@write +@pubsub +@connection " +
            "+@scripting +@transaction -@admin -@dangerous +keys +ping\n"
    } else {
        // Seahub 13.0.28 uses Django's default VERSION=1 for UserLoginAttempt_ counters.
        val loginCounter = if (product == "seafile") " (+incrby ~${namespace}:1:UserLoginAttempt_*)" else ""
        "user $username on >$password ~${namespace}* &${namespace}* -@all +get +set +del +exists +expire +ttl +lpush +rpush +lpop +rpop +llen +ping$loginCounter\n"
    }
    }
}
