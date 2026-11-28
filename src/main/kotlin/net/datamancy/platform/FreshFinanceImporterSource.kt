package net.datamancy.platform

import java.util.Base64
import java.util.HexFormat

/** Fresh-only pinned importer 2.3.5 manual-file mode. It has its own key,
 * subject-owned job metadata and volume; never receives a global Firefly API
 * bearer or auto-import secret. Passport client is minted in the Firefly native
 * user intent and is read back before that intent's successful receipt.
 */
internal object FreshFinanceImporterSource {
    fun inputs(publicClientId: String, keyHex: String, generation: String, routes: PortablePrivateRoutes? = null): String {
        require(routes == null || generation == routes.context.generation)
        val importerOrigin = routes?.origin("firefly-importer") ?: "https://firefly-importer.datamancy.net"
        val fireflyOrigin = routes?.origin("firefly") ?: "https://firefly.datamancy.net"
        val issuer = routes?.issuer ?: NativeBaoCandidate.ISSUER
        require(publicClientId.matches(Regex("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")) &&
            keyHex.matches(Regex("[a-f0-9]{64}")) && generation.matches(Regex("q-[a-f0-9]{12}")))
        val appKey = Base64.getEncoder().encodeToString(HexFormat.of().parseHex(keyHex))
        return environment(publicClientId, appKey, importerOrigin, fireflyOrigin, issuer, "P0V3_GENERATION=$generation")
    }

    /** The deferred guest policy adapter converts the persistent site slot to the native
     * compact recovery label. The client UUID is an intended Passport ID, not enrollment. */
    internal fun guestInputs(publicClientId: String, appKey: String, importerOrigin: String,
        fireflyOrigin: String, issuer: String, generationSeed: String): String =
        environment(publicClientId, appKey, importerOrigin, fireflyOrigin, issuer,
            "P0_GUEST_IMPORTER_GENERATION_SEED=$generationSeed")

    private fun environment(publicClientId: String, appKey: String, importerOrigin: String,
        fireflyOrigin: String, issuer: String, generationEnv: String): String = """
            APP_ENV=production
            APP_DEBUG=false
            APP_KEY=base64:$appKey
            APP_URL=$importerOrigin
            FIREFLY_III_PATH=/var/www/html
            FIREFLY_III_URL=$fireflyOrigin
            VANITY_URL=$fireflyOrigin
            FIREFLY_III_CLIENT_ID=$publicClientId
            FIREFLY_OIDC_ISSUER=$issuer
            $generationEnv
            FIREFLY_III_ACCESS_TOKEN=
            CAN_POST_AUTOIMPORT=false
            CAN_POST_FILES=false
            AUTO_IMPORT_SECRET=
            EXPECT_SECURE_URL=true
            VERIFY_TLS_SECURITY=true
            CURL_CA_BUNDLE=/run/secrets/finance-ingress-ca.pem
            SSL_CERT_FILE=/run/secrets/finance-ingress-ca.pem
            FAKE_DATA=false
            STORE_FAKE_DATA=false
            ENABLE_MAIL_REPORT=false
            ENABLE_BANKING_IMPORT_IP=127.0.0.1
            LOG_LEVEL=warning
            LOG_OUTPUT_LEVEL=warn
            LOG_CHANNEL=stderr
            AUTORUN_ENABLED=false
            DISABLE_DEFAULT_CONFIG=true
            S6_READ_ONLY_ROOT=1
            APP_CONFIG_CACHE=/run/firefly-importer-config.php
            IS_DOCKER=true
            SESSION_DRIVER=file
            SESSION_LIFETIME=15
            SESSION_COOKIE=__Host-firefly_importer_app
            SESSION_SECURE_COOKIE=true
            TRUSTED_PROXIES=**
            TZ=UTC
        """.trimIndent() + "\n"
}
