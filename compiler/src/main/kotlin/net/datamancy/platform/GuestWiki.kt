package net.datamancy.platform

import kotlinx.serialization.json.*

/** Fresh Wiki.js bindings. Database migration, local setup and serving have separate credentials. */
internal object GuestWiki {
    const val host = "wiki.${GuestIdentitySiteInputs.ZONE}"
    const val origin = "https://$host"
    const val imageId = "3f949405b08d268a431a0afd232ba31fa29a9246133c31220a35090ad7f0bda6"
    fun selected(f: GraphFragment) = f.product == "wikijs" && f.id == "private-wikijs" && f.revision == 1
    fun native(f: GraphFragment) = selected(f) && "keycloak" !in f.providers
    private const val bindings = "wikijs-members.json"
    fun bound(f: GraphFragment) = selected(f) && f.inputs.any { it.name == bindings }
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        if (mode == GuestAuthGraph.Mode.sso) return f.copy(inputs=f.inputs+FragmentInput(bindings,"wikijs",FragmentInputPurpose.BOOTSTRAP,listOf("wikijs-init")),
            processes=f.processes.map { if(it.id=="wikijs-init") it.copy(files=it.files+RuntimeFile(bindings,"/run/secrets/$bindings")) else it }).validate()
        require(selected(f))
        val removed = setOf("wikijs-auth.js","wikijs-member.yml","identity-ca.pem")
        return f.copy(providers=f.providers-"keycloak", providerNetworks=f.providerNetworks-"keycloak",
            networks=f.networks-"identity-web", inputs=f.inputs.filterNot { it.name in removed },
            templates=f.templates.filterNot { it.output in removed }, processes=f.processes.map { p ->
                p.copy(networks=p.networks-"identity-web",files=p.files.filterNot { it.file in removed }) }).validate()
    }
    fun inputs(native: Boolean = false, bound: Boolean = false): Map<String, String> {
        val ca = "/run/secrets/postgres-ca.pem"
        val admin = "PGHOST=postgres\nPGDATABASE=postgres\nPGUSER=postgres\nPGPASSWORD={{p0:hex:postgres-admin}}\nPGSSLMODE=verify-full\nPGSSLROOTCERT=$ca\n"
        val migrate = "{{p0:hex:wikijs-migration}}"; val runtime = "{{p0:hex:wikijs-db}}"
        val common = "CONFIG_FILE=/run/secrets/wikijs.yml\n"
        val roster = if (native) "WIKI_NATIVE=true\nWIKI_ALICE={{p0:hex:wiki-native-alice}}\nWIKI_BOB={{p0:hex:wiki-native-bob}}\nWIKI_VISITOR={{p0:hex:wiki-native-visitor}}\n" else ""
        val issuer = if (native) "" else "WIKI_CLIENT_SECRET={{p0:hex:oidc-wikijs}}\nWIKI_ISSUER=${GuestIdentitySiteInputs.ISSUER}\nNODE_EXTRA_CA_CERTS=/run/secrets/identity-ca.pem\n"
        return mapOf("wikijs-admin.env" to admin + "WIKI_MIGRATE=$migrate\nWIKI_RUNTIME=$runtime\n",
            "wikijs-init.env" to common + "WIKI_TLS=false\nBIND_IP=127.0.0.1\nDB_USER=wikijs_migrate\nDB_PASS=$migrate\nWIKI_ADMIN={{p0:hex:wikijs-admin}}\nWIKI_ORIGIN=$origin\n" + roster,
            "wikijs.env" to common + "WIKI_TLS=true\nBIND_IP=0.0.0.0\nDB_USER=wikijs\nDB_PASS=$runtime\nWIKI_ORIGIN=$origin\n" + issuer + (if(bound) "WIKI_BOUND=true\n" else "")) +
            (if(bound) mapOf(bindings to "{\"handbookalice\":\"{{p0:uuid:wiki-member-a-sub}}\",\"handbookbob\":\"{{p0:uuid:wiki-member-b-sub}}\"}\n") else emptyMap())
    }

    fun operatorBootstrap(base: Map<String,String>): Map<String,String> {
        require(base.getValue(bindings) == inputs(bound = true).getValue(bindings))
        return mapOf(bindings to buildJsonObject { put("p0-operator", GuestIdentitySiteInputs.OWNER_SUBJECT) }.toString() + "\n")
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
