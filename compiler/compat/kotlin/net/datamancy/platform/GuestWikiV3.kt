package net.datamancy.platform

import kotlinx.serialization.json.*

/** Exact upstream 3.9.0 candidate. The source proof is required before any overlay ships. */
internal object GuestWikiV3 {
    private const val config = "62b2fc07e984027e10c7e5407148f52ebc2b95e59743291096ed356aa98ca1ff"
    private const val manifest = "3919984ce06c6d124da5bda510fdffaeffef52db8b13c9e599f0125531166b8f"
    const val callback = "/_api/auth/926366d4-050c-4e44-a945-31589a860e55/callback"
    private const val runtime = "wikijs-v3-runtime.ts"
    private const val configFile = "wikijs.yml"
    private const val init = "wikijs-init"
    private const val daemon = "wikijs"
    val overlay = mapOf("wikijs-v3-index.ts" to "index.ts", "wikijs-v3-db.ts" to "core/db.ts",
        "wikijs-v3-users.ts" to "models/users.ts", "wikijs-v3-oidc.ts" to "modules/authentication/oidc/authentication.ts")
    fun matches(image: AcquiredImage) = image.product == "wikijs" && image.os == "linux" && image.architecture == "amd64" &&
        image.imageId == config && image.selectedManifestDigest == "sha256:$manifest"
    fun projected(fragment: GraphFragment) = GuestWiki.selected(fragment) && fragment.inputs.any { it.name == runtime }

    fun project(f: GraphFragment): GraphFragment {
        require(GuestWiki.selected(f) && (GuestWiki.native(f) || GuestWiki.bound(f)))
        val removed = setOf("wikijs-no-setup.js", "wikijs-init.cjs", "wikijs-en.json", "wikijs-auth.js", "wikijs-member.yml")
        val shared = (overlay + (runtime to "p0-wiki.ts")).map { RuntimeFile(it.key, "/wiki/backend/${it.value}") }
        val child = listOf("--no-experimental-webstorage", "backend")
        return f.copy(inputs = f.inputs.filterNot { it.name in removed }.map { input ->
            if (input.name == "identity-ca.pem") input.copy(consumers = listOf(init, daemon)) else input
        } + shared.map { FragmentInput(it.file, daemon, FragmentInputPurpose.RUNTIME, listOf(init, daemon)) },
            templates = f.templates.filterNot { it.output in removed || it.output == configFile } +
                listOf(FragmentTemplateSpec(configFile, "wikijs-v3.yml", FragmentTemplateFormat.LITERAL, emptyMap()),
                    FragmentTemplateSpec(runtime, runtime, FragmentTemplateFormat.LITERAL, emptyMap())),
            processes = f.processes.map { original ->
                val p = original.copy(files = original.files.filterNot { it.file in removed })
                when (p.id) {
                    init -> p.copy(command = child, files = p.files + shared +
                        if (GuestWiki.native(f)) emptyList() else listOf(RuntimeFile("identity-ca.pem", "/run/secrets/identity-ca.pem")))
                    daemon -> p.copy(command = child, files = p.files + shared, readinessHttpPort = null,
                        readiness = listOf("/usr/local/bin/node", "-e", "const f=require('fs'),h=require('https');" +
                            "h.get({hostname:'127.0.0.1',servername:'wikijs',port:3443,path:'/_ready'," +
                            "ca:f.readFileSync('/run/secrets/wikijs-ca.pem'),timeout:3000},r=>process.exit(r.statusCode===200?0:1))" +
                            ".on('error',()=>process.exit(1)).on('timeout',()=>process.exit(1))"))
                    "wikijs-db-finalize" -> p.copy(command = listOf("-ec", """
                        psql -X -d wikijs -v ON_ERROR_STOP=1 --single-transaction <<'SQL'
                        REVOKE ALL ON SCHEMA wiki FROM PUBLIC;
                        GRANT USAGE ON SCHEMA wiki TO wikijs;
                        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA wiki TO wikijs;
                        REVOKE INSERT, UPDATE, DELETE ON TABLE wiki.migrations FROM wikijs;
                        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA wiki TO wikijs;
                        ALTER ROLE wikijs_migrate NOLOGIN;
                        SQL
                    """.trimIndent()))
                    else -> p
                }
            }).validate()
    }

    fun inputs(fragment: GraphFragment): Map<String, String> {
        val native = GuestWiki.native(fragment)
        val base = GuestWiki.inputs(native, GuestWiki.bound(fragment)).toMutableMap()
        val mode = if (native) "direct" else "sso"
        val bootIssuer = if (native) "" else "WIKI_CLIENT_SECRET={{p0:hex:oidc-wikijs}}\nWIKI_ISSUER=${GuestIdentitySiteInputs.ISSUER}\nNODE_EXTRA_CA_CERTS=/run/secrets/identity-ca.pem\n"
        base["wikijs-init.env"] = base.getValue("wikijs-init.env") + bootIssuer +
            "ADMIN_EMAIL=wiki-admin@p0.invalid\nADMIN_PASS={{p0:hex:wikijs-admin}}\nP0_WIKI_PHASE=init\nP0_WIKI_PORT=3000\nP0_WIKI_AUTH=$mode\nTZ=UTC\n"
        base["wikijs.env"] = base.getValue("wikijs.env").lineSequence().filterNot { it.startsWith("WIKI_CLIENT_SECRET=") }
            .joinToString("\n").trimEnd() + "\nP0_WIKI_PHASE=serve\nP0_WIKI_PORT=3443\nP0_WIKI_AUTH=$mode\nTZ=UTC\n"
        return base
    }

    /** Keep exactly one callback; do not admit a wildcard for the native strategy ID. */
    fun issuerRealm(text: String): String {
        val realm = Json.parseToJsonElement(text).jsonObject
        val clients = realm.getValue("clients").jsonArray
        require(clients.count { it.jsonObject["clientId"] == JsonPrimitive("wikijs") } == 1)
        return JsonObject(realm + ("clients" to JsonArray(clients.map { item ->
            val x = item.jsonObject
            if (x["clientId"] == JsonPrimitive("wikijs")) {
                require(x["redirectUris"] == JsonArray(listOf(JsonPrimitive(GuestWiki.origin + "/login/keycloak/callback"))))
                JsonObject(x + ("redirectUris" to JsonArray(listOf(JsonPrimitive(GuestWiki.origin + callback)))))
            } else item
        }))).toString() + "\n"
    }
}
