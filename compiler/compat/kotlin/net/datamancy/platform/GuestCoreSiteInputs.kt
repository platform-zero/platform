package net.datamancy.platform

/** Additional fresh-guest templates, not materialized credentials or recovered site inputs. */
internal object GuestCoreSiteInputs {
    private const val DOMAIN = "p0.home.arpa"

    // The native broker accepts q- plus exactly twelve hex digits, not a UUID or a 32-byte
    // secret slot. Reserve a guest-local namespace on the fresh, private Valkey volume.
    // The native Mastodon config and authenticated script attestation must use this same ID.
    internal const val MASTODON_GENERATION = "q-703067756573"

    private fun hex(slot: String) = "{{p0:hex:$slot}}"
    private fun b64url(slot: String) = "{{p0:b64url:$slot}}"


    fun forSelection(fragments: List<GraphFragment>): Map<String, String> {
        require(fragments.map { it.product }.distinct().size == fragments.size) { "Duplicate guest product" }
        val refs = fragments.map { it.id to it.revision }.toSet()
        require(refs.size == fragments.size) { "Duplicate guest fragment reference" }
        val cacheConsumers = fragments.filter { "valkey" in it.providers }.map { it.id to it.revision }.toSet()
        val reviewed = setOf("private-erpnext" to 1, "private-seafile" to 2,
            "private-keycloak-auth-gateway" to 1, "private-mastodon-shared-redis-bridge" to 5)
        if (("shared-valkey-acl" to 2) in refs) {
            require(reviewed.containsAll(cacheConsumers)) { "Selected Valkey consumer has no reviewed site ACL" }
        }
        return buildMap {
            for (fragment in fragments.sortedBy { it.product }) {
                val files = when (Triple(fragment.product, fragment.id, fragment.revision)) {
                    Triple("keycloak-auth-gateway", "private-keycloak-auth-gateway", 1) ->
                        CanonicalAuthGatewaySource.guestInputs(DOMAIN, hex("oidc-gateway"),
                            b64url("oidc-gateway-cookie"), hex("valkey-gateway")).mapValues { (_, env) -> GuestIdentitySiteInputs.oauth2ProxyEnvironment(env) }
                    Triple("openbao", "private-openbao", 1) ->
                        mapOf("bao.hcl" to OpenBaoRuntime.serverConfig(nativeUi = true))
                    Triple("crowdsec", "private-crowdsec", 1) -> CrowdsecRuntime.canonicalConfigurationInputs()
                    Triple("searxng", "private-searxng", 1) ->
                        SearxngRuntime.guestConfigurationInputs("websearch.$DOMAIN", hex("searxng-secret"))
                    Triple("ntfy", "shared-ntfy", 3) -> CanonicalFreshNtfySource.guestInputs(DOMAIN)
                    Triple("valkey", "shared-valkey-acl", 2) -> if (cacheConsumers.isNotEmpty()) valkeyInputs(cacheConsumers) else emptyMap()
                    Triple("mastodon", "private-mastodon-shared-redis-bridge", 5) -> if (("shared-valkey-acl" to 2) in refs &&
                        (fragment.id to fragment.revision) in cacheConsumers) mapOf(
                        "mastodon-bridge-frontend.token" to "${hex("valkey-mastodon-front")}\n",
                        "mastodon-bridge-backend.token" to "${hex("valkey-mastodon-back")}\n") else emptyMap()
                    else -> emptyMap()
                }
                for ((name, text) in files) {
                    require(fragment.inputs.singleOrNull { it.name == name }?.owner == fragment.product &&
                        fragment.templates.none { it.output == name } && !name.endsWith(".pem")) {
                        "${fragment.product} does not own additional guest site input $name"
                    }
                    require(put(name, text) == null) { "Duplicate guest site input $name" }
                }
            }
        }
    }

    private fun valkeyInputs(consumers: Set<Pair<String, Int>>): Map<String, String> {
        val health = hex("valkey-health")
        val gateway = hex("valkey-gateway")
        // The historical broker renderer validates a concrete hex credential. Render with a
        // non-secret sentinel and replace only its password field in the resulting ACL rule.
        val sentinel = "0".repeat(64)
        val broker = if (("private-mastodon-shared-redis-bridge" to 5) in consumers)
            MastodonRedisBridgeSource.acl(sentinel, MASTODON_GENERATION).let { rule ->
                val passwordField = ">$sentinel "
                check(rule.split(passwordField).size == 2)
                rule.replace(passwordField, ">${hex("valkey-mastodon-back")} ")
            } else ""
        return mapOf(
            // The shared store carries job queues as well as expendable cache
            // entries. Do not acknowledge a write while waiting for a 1s timer
            // or silently discard an incomplete tail on recovery.
            "valkey.conf" to "bind 0.0.0.0\nprotected-mode yes\nport 6379\ndir /data\nappendonly yes\n" +
                "appendfsync always\nno-appendfsync-on-rewrite no\naof-load-truncated no\naclfile /etc/valkey/users.acl\n",
            "valkey-health.env" to "VALKEY_HEALTH_PASSWORD=$health\n",
            "valkey.acl" to "user default off\nuser health on >$health -@all +ping\n" +
                (if (("private-seafile" to 2) in consumers) CanonicalCachePrincipal("seafile", hex("valkey-seafile")).aclRule() else "") +
                (if (("private-erpnext" to 1) in consumers) CanonicalCachePrincipal("erpnext", hex("valkey-erp")).aclRule() else "") +
                (if (("private-keycloak-auth-gateway" to 1) in consumers)
                    "user auth-gateway on >$gateway ~_p0v3_edge-* -@all +ping +select +get +set +del +exists +eval +evalsha\n" else "") +
                broker)
    }
}
