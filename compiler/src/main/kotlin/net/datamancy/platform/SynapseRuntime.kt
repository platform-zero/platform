package net.datamancy.platform

/** Private local Matrix homeserver. Federation, public signup, previews and telemetry are disabled. */
internal object SynapseRuntime {

    fun loggingConfig(): String =
        "version: 1\nhandlers:\n  console:\n    class: logging.StreamHandler\n    stream: ext://sys.stdout\nroot:\n  level: WARNING\n  handlers: [console]\ndisable_existing_loggers: false\n"

    /** Pure file renderer; the caller binds either validated values or typed site slots. */
    internal fun serverInputs(postgresAdminPassword: String, databasePassword: String,
        serverName: String): Map<String, String> = mapOf(
            "synapse-db-admin.env" to "PGHOST=postgres\nPGUSER=postgres\nPGDATABASE=postgres\nPOSTGRES_PASSWORD=$postgresAdminPassword\nPGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\nSYNAPSE_PASSWORD=$databasePassword\n",
            "synapse-runtime.env" to "TZ=UTC\nSYNAPSE_DB_PASSWORD=$databasePassword\n",
            "synapse-homeserver.yaml" to """
                server_name: $serverName
                public_baseurl: https://$serverName/
                pid_file: /tmp/synapse.pid
                listeners:
                  - port: 8008
                    tls: false
                    type: http
                    bind_addresses: ['0.0.0.0']
                    x_forwarded: true
                    resources:
                      - names: [client, openid]
                        compress: false
                database:
                  name: psycopg2
                  args:
                    user: synapse
                    password: '$databasePassword'
                    database: synapse
                    host: postgres
                    port: 5432
                    sslmode: verify-full
                    sslrootcert: /run/secrets/postgres-ca.pem
                    cp_min: 2
                    cp_max: 5
                media_store_path: /data/media
                signing_key_path: /data/homeserver.signing.key
                log_config: /run/secrets/synapse-logging.yaml
                report_stats: false
                enable_registration: false
                allow_guest_access: false
                trusted_key_servers: []
                federation_domain_whitelist: []
                allow_public_rooms_without_auth: false
                allow_public_rooms_over_federation: false
                url_preview_enabled: false
                max_upload_size: 10M
            """.trimIndent() + "\n")

}
