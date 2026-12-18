package net.datamancy.platform

/** Single-node private search with real TLS/client-certificate authorization; no demo security installation. */
internal object OpenSearchRuntime {

    // Release owns search.env; the site PKI provisioner owns the TLS inputs.
    fun guestSiteInputs(): Map<String, String> = configurationInputs(freshReader = true)
        .filterKeys { it != "search.env" }.mapKeys { (key, _) -> "opensearch-$key" }

    fun runtimeEnv(): String = "OPENSEARCH_PATH_CONF=/config\nOPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m\nDISABLE_INSTALL_DEMO_CONFIG=true\n"

    private fun configurationInputs(freshReader: Boolean): Map<String, String> {
        val readerRole = if (freshReader)
            "caddy_reader:\n  cluster_permissions: ['cluster:monitor/main', 'cluster:monitor/health']\n" +
                "  index_permissions:\n    - index_patterns: ['*']\n      allowed_actions: ['read']\n  tenant_permissions: []\n"
            else ""
        val readerMapping = if (freshReader) "caddy_reader:\n  users: ['p0v3-caddy-reader']\n" else ""
        return mapOf(
            "search.env" to runtimeEnv(),
            "admin.env" to "OPENSEARCH_JAVA_HOME=/usr/share/opensearch/jdk\nJAVA_OPTS=-Xms64m -Xmx256m\n",
            "opensearch.yml" to """
                cluster.name: p0v3-private-search
                node.name: opensearch
                network.host: 0.0.0.0
                discovery.type: single-node
                path.data: /data/index
                path.logs: /tmp/logs
                node.store.allow_mmap: false
                plugins.security.ssl.transport.pemcert_filepath: node.pem
                plugins.security.ssl.transport.pemkey_filepath: node-key.pem
                plugins.security.ssl.transport.pemtrustedcas_filepath: ca.pem
                plugins.security.ssl.transport.enforce_hostname_verification: true
                plugins.security.ssl.http.enabled: true
                plugins.security.ssl.http.pemcert_filepath: node.pem
                plugins.security.ssl.http.pemkey_filepath: node-key.pem
                plugins.security.ssl.http.pemtrustedcas_filepath: ca.pem
                plugins.security.ssl.http.clientauth_mode: REQUIRE
                plugins.security.authcz.admin_dn: ['CN=p0v3-admin']
                plugins.security.nodes_dn: ['CN=opensearch']
                plugins.security.allow_default_init_securityindex: false
                plugins.security.audit.type: internal_opensearch
            """.trimIndent() + "\n",
            "security.yml" to """
                _meta:
                  type: config
                  config_version: 2
                config:
                  dynamic:
                    http:
                      anonymous_auth_enabled: false
                    authc:
                      certificate_auth_domain:
                        http_enabled: true
                        transport_enabled: false
                        order: 0
                        http_authenticator:
                          type: clientcert
                          challenge: false
                          config:
                            username_attribute: cn
                        authentication_backend:
                          type: noop
            """.trimIndent() + "\n",
            "roles.yml" to "_meta:\n  type: roles\n  config_version: 2\nnode_health:\n  cluster_permissions: ['cluster:monitor/health']\n  index_permissions: []\n  tenant_permissions: []\n" + readerRole,
            "roles-mapping.yml" to "_meta:\n  type: rolesmapping\n  config_version: 2\nnode_health:\n  users: ['opensearch']\n" + readerMapping,
            "internal-users.yml" to "_meta:\n  type: internalusers\n  config_version: 2\n")
    }

}
