package net.datamancy.platform

import java.util.Base64
import java.util.HexFormat
import kotlinx.serialization.json.*

/** Historical auth-gateway support, not an additional selected product. The
 * private proxy authenticates via the exact original realm; Caddy must still
 * enforce its own per-request revocation/subject authorization before a route
 * can be called protected. A proxy login cookie alone is NOT that evidence.
 */
internal object CanonicalAuthGatewaySource {
    fun client(secret: String, routes: PortablePrivateRoutes? = null): JsonObject {
        require(secret.matches(Regex("[a-f0-9]{64}")))
        return clientAt(secret, routes?.origin("keycloak-auth") ?: "https://keycloak-auth.datamancy.net")
    }

    private fun clientAt(secret: String, gateway: String): JsonObject = buildJsonObject {
        put("clientId", "p0v3-edge"); put("enabled", true); put("protocol", "openid-connect")
        put("publicClient", false); put("secret", secret)
        put("standardFlowEnabled", true); put("directAccessGrantsEnabled", false)
        put("serviceAccountsEnabled", false); put("fullScopeAllowed", false)
        // OLD configure-runtime.sh attaches its owned groups scope to the
        // edge client; do not derive app RBAC from preferred_username.
        put("optionalClientScopes", buildJsonArray { add("groups") })
        put("redirectUris", buildJsonArray { add("$gateway/oauth2/callback") })
        put("webOrigins", buildJsonArray { add(gateway) })
    }

    fun inputs(clientSecret: String, cookieKeyHex: String, sessionPassword: String,
        routes: PortablePrivateRoutes? = null): Map<String, String> {
        client(clientSecret, routes)
        val issuer = routes?.issuer ?: NativeBaoCandidate.ISSUER
        val gateway = routes?.origin("keycloak-auth") ?: "https://keycloak-auth.datamancy.net"
        val domain = routes?.domain ?: "datamancy.net"
        require(cookieKeyHex.matches(Regex("[a-f0-9]{64}")) &&
            sessionPassword.matches(Regex("[a-f0-9]{64}")) &&
            setOf(clientSecret, cookieKeyHex, sessionPassword).size == 3)
        val cookie = Base64.getEncoder().encodeToString(HexFormat.of().parseHex(cookieKeyHex))
        return environment(issuer, gateway, domain, clientSecret, cookie, sessionPassword)
    }

    private fun requireTemplate(value: String, encoding: String) {
        require(Regex("\\{\\{p0:$encoding:[a-z][a-z0-9]*(?:-[a-z0-9]+)*}}").matches(value))
    }

    /** The realm owner can use this same confidential client template without creating any users. */
    fun guestClient(domain: String, clientSecret: String): JsonObject {
        requireTemplate(clientSecret, "hex")
        val client = clientAt(clientSecret, "https://keycloak-auth.$domain")
        return JsonObject(client + ("optionalClientScopes" to JsonArray(
            client.getValue("optionalClientScopes").jsonArray + guestIdentityScopes().map { it.getValue("name") })))
    }

    /** Requested by this proxy only. These are ID-token projections, not realm defaults
     * or user grants. In particular email_verified reads the actual stored boolean. */
    fun guestIdentityScopes(): List<JsonObject> {
        fun scope(name: String, vararg fields: Triple<String, String, String>) = buildJsonObject {
            put("name", name); put("protocol", "openid-connect")
            put("attributes", buildJsonObject {
                put("include.in.token.scope", "true"); put("display.on.consent.screen", "false")
            })
            put("protocolMappers", buildJsonArray {
                for ((property, claim, type) in fields) add(buildJsonObject {
                    put("name", claim); put("protocol", "openid-connect")
                    put("protocolMapper", "oidc-usermodel-property-mapper")
                    put("config", buildJsonObject {
                        put("user.attribute", property); put("claim.name", claim); put("jsonType.label", type)
                        put("id.token.claim", "true")
                        for (token in listOf("access.token", "userinfo.token", "introspection.token", "access.tokenResponse"))
                            put("$token.claim", "false")
                    })
                })
            })
        }
        return listOf(scope("profile", Triple("username", "preferred_username", "String")),
            scope("email", Triple("email", "email", "String"), Triple("emailVerified", "email_verified", "boolean")))
    }

    fun guestInputs(domain: String, clientSecret: String, cookie: String, sessionPassword: String): Map<String, String> {
        requireTemplate(clientSecret, "hex")
        requireTemplate(cookie, "b64url")
        requireTemplate(sessionPassword, "hex")
        require(listOf(clientSecret, cookie, sessionPassword).map { it.substringAfterLast(':') }.distinct().size == 3)
        return environment("https://auth.$domain/realms/p0v3", "https://keycloak-auth.$domain",
            domain, clientSecret, cookie, sessionPassword, guest = true)
    }

    private fun environment(issuer: String, gateway: String, domain: String, clientSecret: String,
        cookie: String, sessionPassword: String, guest: Boolean = false): Map<String, String> = mapOf("auth-gateway.env" to """
            OAUTH2_PROXY_PROVIDER=keycloak-oidc
            OAUTH2_PROXY_OIDC_ISSUER_URL=$issuer
            OAUTH2_PROXY_PROVIDER_CA_FILE=/run/secrets/identity-ca.pem
            OAUTH2_PROXY_CLIENT_ID=p0v3-edge
            OAUTH2_PROXY_CLIENT_SECRET=$clientSecret
            ${if (guest) "OAUTH2_PROXY_OIDC_EMAIL_CLAIM=email" else "OAUTH2_PROXY_USER_ID_CLAIM=sub"}
            OAUTH2_PROXY_REDIRECT_URL=$gateway/oauth2/callback
            OAUTH2_PROXY_HTTP_ADDRESS=0.0.0.0:4180
            OAUTH2_PROXY_UPSTREAMS=static://202
            OAUTH2_PROXY_EMAIL_DOMAINS=*
            OAUTH2_PROXY_COOKIE_SECRET=$cookie
            OAUTH2_PROXY_COOKIE_NAME=_p0v3_edge
            OAUTH2_PROXY_COOKIE_DOMAINS=$domain,.$domain
            OAUTH2_PROXY_WHITELIST_DOMAINS=$domain,.$domain
            OAUTH2_PROXY_SESSION_STORE_TYPE=redis
            OAUTH2_PROXY_REDIS_CONNECTION_URL=redis://auth-gateway:$sessionPassword@valkey:6379/2
            OAUTH2_PROXY_COOKIE_SECURE=true
            OAUTH2_PROXY_COOKIE_HTTPONLY=true
            OAUTH2_PROXY_COOKIE_SAMESITE=lax
            OAUTH2_PROXY_COOKIE_EXPIRE=15m
            OAUTH2_PROXY_COOKIE_REFRESH=1m
            OAUTH2_PROXY_REVERSE_PROXY=true
            OAUTH2_PROXY_SET_XAUTHREQUEST=true
            OAUTH2_PROXY_PASS_ACCESS_TOKEN=false
            OAUTH2_PROXY_PASS_AUTHORIZATION_HEADER=false
            OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256
            OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true
            OAUTH2_PROXY_SCOPE=openid profile email groups
        """.trimIndent() + "\n")
}
