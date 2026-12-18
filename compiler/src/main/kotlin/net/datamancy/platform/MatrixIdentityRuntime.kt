package net.datamancy.platform

import kotlinx.serialization.json.*

/** Separate private MAS/Keycloak/Synapse fixture; never migrates the existing Matrix deployment. */
internal object MatrixIdentityRuntime {
    const val PROVIDER = "01HFVBY12TMNTYTBV8W921M5FA"
    const val CLIENT = "01J00000000000000000000000"
    const val ELEMENT_CLIENT = "01J00000000000000000000001"

    // MAS verifies the selected issuer through its own CA mount, not public ACME.
    fun canonicalEnvironment(): String = "RUST_LOG=mas=warn\nSSL_CERT_FILE=/run/secrets/identity-ca.pem\n"

    /** No signing material or enrollment is produced by this renderer. */
    internal fun serverInputs(postgresAdminPassword: String, masPassword: String, upstreamClientSecret: String,
        encryptionSecret: String, matrixSharedSecret: String, origin: String, issuer: String, matrix: String,
        chat: String, allowedUsernames: String, providerName: String, localPasswords: Boolean = false): Map<String, String> = mapOf(
            "mas-db-admin.env" to "PGHOST=postgres\nPGUSER=postgres\nPGDATABASE=postgres\nPOSTGRES_PASSWORD=$postgresAdminPassword\nPGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\nMAS_PASSWORD=$masPassword\n",
            "mas.yaml" to """
                http:
                  public_base: $origin/
                  listeners:
                    - name: internal
                      resources:
                        - name: discovery
                        - name: human
                        - name: oauth
                        - name: compat
                        - name: graphql
                        - name: assets
                          path: /usr/local/share/mas-cli/assets/
                        - name: health
                      binds:
                        - address: '0.0.0.0:8080'
                database:
                  uri: postgresql://mas:$masPassword@postgres:5432/mas?sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca.pem
                  max_connections: 10
                matrix:
                  kind: synapse
                  homeserver: $matrix
                  endpoint: http://synapse:8008
                  secret: '$matrixSharedSecret'
                secrets:
                  encryption: '$encryptionSecret'
                  keys:
                    - kid: original-mas-rsa
                      key_file: /run/secrets/mas-signing.pem
                passwords:
                  enabled: $localPasswords
                clients:
                  - client_id: $ELEMENT_CLIENT
                    client_auth_method: none
                    redirect_uris: ['$chat/', '$chat/?no_universal_links=true']
                upstream_oauth2:
                  providers:
                    - id: $PROVIDER
                      human_name: $providerName
                      issuer: $issuer
                      client_id: matrix-mas
                      client_secret: '$upstreamClientSecret'
                      token_endpoint_auth_method: client_secret_basic
                      scope: 'openid profile email'
                      pkce_method: always
                      discovery_mode: oidc
                      claims_imports:
                        subject:
                          template: '{{ user.sub }}'
                        skip_confirmation: true
                        localpart:
                          action: require
                          template: '{{ user.preferred_username }}'
                          on_conflict: fail
                        displayname:
                          action: force
                        email:
                          action: ignore
                policy:
                  data:
                    registration:
                      allowed_usernames:
                        literals: [$allowedUsernames]
            """.trimIndent().let { yaml -> if (!localPasswords) yaml else {
                require(allowedUsernames.isEmpty() && yaml.split("upstream_oauth2:\n").size == 2)
                yaml.substringBefore("upstream_oauth2:\n") + "account:\n  password_login_enabled: true\n  password_registration_enabled: false\n  account_recovery_allowed: false"
            } } + "\n")

}
