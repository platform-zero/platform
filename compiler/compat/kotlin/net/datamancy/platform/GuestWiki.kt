package net.datamancy.platform

import kotlinx.serialization.json.*

/** Fresh Wiki.js bindings. Database migration, local setup and serving have separate credentials. */
internal object GuestWiki {
    const val host = "wiki.${GuestIdentitySiteInputs.ZONE}"
    const val origin = "https://$host"
    const val imageId = "3f949405b08d268a431a0afd232ba31fa29a9246133c31220a35090ad7f0bda6"
    fun selected(f: GraphFragment) = f.product == "wikijs" && f.id == "private-wikijs" && f.revision == 1
    fun inputs(): Map<String, String> {
        val ca = "/run/secrets/postgres-ca.pem"
        val admin = "PGHOST=postgres\nPGDATABASE=postgres\nPGUSER=postgres\nPGPASSWORD={{p0:hex:postgres-admin}}\nPGSSLMODE=verify-full\nPGSSLROOTCERT=$ca\n"
        val migrate = "{{p0:hex:wikijs-migration}}"; val runtime = "{{p0:hex:wikijs-db}}"
        val common = "CONFIG_FILE=/run/secrets/wikijs.yml\n"
        return mapOf("wikijs-admin.env" to admin + "WIKI_MIGRATE=$migrate\nWIKI_RUNTIME=$runtime\n",
            "wikijs-init.env" to common + "WIKI_TLS=false\nBIND_IP=127.0.0.1\nDB_USER=wikijs_migrate\nDB_PASS=$migrate\nWIKI_ADMIN={{p0:hex:wikijs-admin}}\nWIKI_ORIGIN=$origin\n",
            "wikijs.env" to common + "WIKI_TLS=true\nBIND_IP=0.0.0.0\nDB_USER=wikijs\nDB_PASS=$runtime\nWIKI_CLIENT_SECRET={{p0:hex:oidc-wikijs}}\nWIKI_ISSUER=${GuestIdentitySiteInputs.ISSUER}\nWIKI_ORIGIN=$origin\nNODE_EXTRA_CA_CERTS=/run/secrets/identity-ca.pem\n")
    }

    fun client(): JsonObject {
        val client = IdentityRuntime.browserClient("wikijs", origin, "{{p0:hex:oidc-wikijs}}", "/login/keycloak/callback")
        return JsonObject(client + mapOf("defaultClientScopes" to JsonArray(listOf(JsonPrimitive("groups"))),
            "optionalClientScopes" to JsonArray(emptyList()),
            "protocolMappers" to buildJsonArray {
                for ((property, claim, type) in listOf(Triple("email", "email", "String"),
                    Triple("emailVerified", "email_verified", "boolean"), Triple("username", "preferred_username", "String"))) add(buildJsonObject {
                    put("name", "wiki-userinfo-$property"); put("protocol", "openid-connect")
                    put("protocolMapper", "oidc-usermodel-property-mapper"); put("config", buildJsonObject {
                        put("user.attribute", property); put("claim.name", claim); put("jsonType.label", type)
                        put("userinfo.token.claim", "true"); put("access.token.claim", "false"); put("id.token.claim", "false")
                    })
                })
            }))
    }
}
