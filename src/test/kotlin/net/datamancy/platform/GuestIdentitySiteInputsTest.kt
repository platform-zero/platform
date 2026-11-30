package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class GuestIdentitySiteInputsTest {
    private fun selection() = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        .jsonObject.getValue("fragments").jsonArray.associate { entry ->
            val ref = entry.jsonPrimitive.content
            ref to GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
        }

    @Test fun `canonical selection emits only selected private identity inputs`() {
        val selected = selection()
        assertEquals(40, selected.size)
        val fragments = selected.values.toList()
        val templates = GuestIdentitySiteInputs.forSelection(fragments)
        assertEquals(templates, GuestIdentitySiteInputs.forSelection(fragments.reversed()))
        assertEquals(setOf("identity-db-admin.env", "identity-migration.env", "identity-runtime.env",
            "identity-realm.json"), templates.keys)
        val sourced = selected.flatMap { (ref, fragment) ->
            GuestReleaseInputs.forFragment(ref, fragment).keys + GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
        } + CanonicalGuestPki.plan(selected).outputs.map { it.name }
        assertTrue(templates.keys.intersect(sourced.toSet()).isEmpty())
        assertFalse(templates.values.any { "datamancy.net" in it || "BEGIN PRIVATE KEY" in it })
        assertEquals(setOf(FragmentInputPurpose.BOOTSTRAP, FragmentInputPurpose.RUNTIME),
            fragments.flatMap { it.inputs }.filter { it.name in templates }.map { it.purpose }.toSet())
        assertFalse(templates.values.any { "bookstack" in it || "portal.p0.home.arpa" in it })
    }

    @Test fun `private owner delivery changes neither identity nor default grants and uses disjoint local principals`() {
        val fragments = selection().values.toList()
        val inputs = GuestIdentitySiteInputs.forSelection(fragments) + GuestFederationSiteInputs.forSelection(fragments)
        val mail = GuestOwnerMail.templates(inputs)
        assertEquals(setOf("identity-realm.json", "identity-runtime.env", "mail-seed.json", "mail-users.json"), mail.keys)
        fun realm(m: Map<String,String>) = Json.parseToJsonElement(m.getValue("identity-realm.json")).jsonObject
        assertEquals(realm(inputs).filterKeys { it != "requiredActions" }, realm(mail).filterKeys { it !in setOf("requiredActions", "smtpServer", "verifyEmail") })
        assertEquals(JsonPrimitive(false), realm(mail).getValue("users").jsonArray.single().jsonObject["emailVerified"])
        assertEquals(JsonPrimitive(true), realm(mail)["verifyEmail"])
        val smtp = realm(mail).getValue("smtpServer").jsonObject
        assertEquals("mail", smtp.getValue("host").jsonPrimitive.content); assertEquals("true", smtp.getValue("ssl").jsonPrimitive.content)
        val passwords = Json.parseToJsonElement(mail.getValue("mail-users.json")).jsonObject
        assertEquals(setOf("mailbox", "sender"), passwords.keys)
        assertEquals(smtp["password"], passwords["sender"]); assertFalse(passwords["mailbox"] == passwords["sender"])
        val seed = Json.parseToJsonElement(mail.getValue("mail-seed.json")).jsonArray
        val users = seed.single { it.jsonObject["method"] == JsonPrimitive("x:Account/set") }.jsonObject
            .getValue("arguments").jsonObject.getValue("create").jsonObject
        fun rights(key: String) = users.getValue(key).jsonObject.getValue("permissions").jsonObject.let {
            assertEquals(JsonPrimitive("Replace"), it["@type"]); it.getValue("enabledPermissions").jsonObject.keys
        }
        assertEquals(setOf("authenticate", "emailSend"), rights("sender"))
        assertEquals(setOf("authenticate", "emailReceive", "imapAuthenticate", "imapCapability", "imapExamine", "imapSearch", "imapFetch"), rights("mailbox"))
        assertContains(mail.getValue("mail-seed.json"), "\"allowRelaying\":{\"else\":\"false\"}")
        assertEquals("{}", inputs["mail-users.json"]); assertFalse("smtpServer" in realm(inputs))
        val onlyKc = fragments.filter { it.product == "keycloak" }; assertEquals(onlyKc, GuestOwnerMail.wire(onlyKc))
        val kc = GuestOwnerMail.wire(fragments).single { it.product == "keycloak" }
        assertEquals(listOf("mail"), kc.providerProcesses["mailserver"])
        assertEquals(listOf("identity-mail"), kc.providerNetworks["mailserver"])
        val runtime = kc.processes.single { it.id == "keycloak" }; assertContains(runtime.networks, "identity-mail")
        assertFalse("mail-data" in runtime.networks); assertTrue(runtime.files.any { it.file == "mail-ca.pem" })
        assertFalse(runtime.files.any { it.file in setOf("mail-users.json", "mail-bootstrap.env") })
    }

    @Test fun `wiki roster adds three unverified identities with disjoint read-only mailboxes`() {
        val fs = selection().values.toList()
        val delivery = GuestOwnerMail.templates(GuestIdentitySiteInputs.forSelection(fs) + GuestFederationSiteInputs.forSelection(fs))
        val team = GuestWikiMembers.templates(delivery)
        fun obj(m: Map<String,String>, k: String) = Json.parseToJsonElement(m.getValue(k)).jsonObject
        val realm = obj(team, "identity-realm.json")
        val users = realm.getValue("users").jsonArray.map { it.jsonObject }
        assertEquals(4, users.size); assertEquals(obj(delivery, "identity-realm.json").getValue("users").jsonArray.single(), users.first())
        assertFalse("defaultGroups" in realm); assertEquals(JsonPrimitive(true), realm["verifyEmail"])
        val readers = obj(team, "mail-users.json")
        val accounts = Json.parseToJsonElement(team.getValue("mail-seed.json")).jsonArray.single { it.jsonObject["method"] == JsonPrimitive("x:Account/set") }.jsonObject.getValue("arguments").jsonObject.getValue("create").jsonObject
        assertEquals(accounts.keys, readers.keys); assertEquals(5, readers.values.distinct().size)
        for ((index, role) in listOf("member-a", "member-b", "nonmember").withIndex()) {
            val person = users[index + 1]; val id = role.replace("-", ""); val account = accounts.getValue(id).jsonObject
            assertEquals(JsonPrimitive("{{p0:uuid:wiki-$role-sub}}"), person["id"])
            assertEquals(JsonPrimitive("{{p0:policy:wiki-$role}}@p0.home.arpa"), person["email"])
            assertEquals(JsonPrimitive(false), person["emailVerified"]); assertFalse("clientRoles" in person || "realmRoles" in person)
            assertEquals(if (index < 2) listOf(JsonPrimitive("/users")) else emptyList(), person.getValue("groups").jsonArray.toList())
            val pass = person.getValue("credentials").jsonArray.single().jsonObject
            assertEquals(JsonPrimitive(true), pass["temporary"]); assertEquals(JsonPrimitive("{{p0:hex:wiki-$role-password}}"), pass["value"])
            assertEquals(JsonPrimitive("{{p0:hex:wiki-$role-reader}}"), readers[id]); assertFalse(pass["value"] in readers.values)
            assertEquals(person["username"], account["name"]); assertEquals(accounts.getValue("mailbox").jsonObject["permissions"], account["permissions"])
            assertEquals(JsonPrimitive("@password:$id"), account.getValue("credentials").jsonObject.getValue("0").jsonObject["secret"])
        }
    }

    @Test fun `guest portal mounts inert release defaults and checks native loopback health`() {
        val ref = "v3/portal/r1"
        val selected = selection()
        val source = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
        val guest = GuestPortalWiring.project(source)
        val original = source.processes.single()
        val portal = guest.processes.single()
        val defaults = mapOf("bookmarks" to "[]\n", "docker" to "{}\n", "kubernetes" to "{}\n", "proxmox" to "{}\n")
        assertEquals(GuestReleaseInputs.forFragment(ref, source) + defaults.mapKeys { "portal-${it.key}.yaml" },
            GuestReleaseInputs.forFragment(ref, guest))
        assertEquals(original.copy(files = original.files + defaults.keys.map { RuntimeFile("portal-$it.yaml", "/app/config/$it.yaml") }), portal)
        val runtime = RuntimeProcess("portal", "example", "0".repeat(64), 1000, readinessHttpPort = portal.readinessHttpPort, readinessHttpPath = portal.readinessHttpPath)
        val check = GuestPortalWiring.probe(runtime)
        assertEquals(null, check.readinessHttpPort)
        assertEquals(listOf("/usr/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:3000/api/healthcheck"), check.readiness)
        assertEquals(source.install, guest.install)
        assertEquals(source.restore, guest.restore)
        assertEquals(GuestIdentitySiteInputs.forSelection(selected.values.toList()),
            GuestIdentitySiteInputs.forSelection(selected.values.map(GuestPortalWiring::project)))
    }

    @Test fun `realm binds only selected browser clients without delegated administration`() {
        val fragments = selection().values.toList()
        val templates = GuestIdentitySiteInputs.forSelection(fragments)
        val core = GuestCoreSiteInputs.forSelection(fragments)
        val federation = GuestFederationSiteInputs.forSelection(fragments)
        val business = GuestBusinessSiteInputs.forSelection(fragments)
        val realm = Json.parseToJsonElement(templates.getValue("identity-realm.json")).jsonObject
        assertEquals(JsonPrimitive("p0v3"), realm["realm"])
        assertEquals(JsonPrimitive("all"), realm["sslRequired"])
        assertEquals(JsonPrimitive(false), realm["registrationAllowed"])
        assertEquals(1, realm.getValue("users").jsonArray.size)
        assertEquals(setOf("account"), realm.getValue("clientScopeMappings").jsonObject.keys)
        val clients = realm.getValue("clients").jsonArray.map { it.jsonObject }
            .associateBy { it.getValue("clientId").jsonPrimitive.content }
            .filterKeys { it !in setOf("account", "account-console") }
        val redirectAndSlot = mapOf(
            "p0v3-edge" to ("https://keycloak-auth.p0.home.arpa/oauth2/callback" to "oidc-gateway"),
            "matrix-mas" to ("https://matrix-auth.p0.home.arpa/upstream/callback/${MatrixIdentityRuntime.PROVIDER}" to "oidc-mas"),
            "wikijs" to ("https://wiki.p0.home.arpa/login/keycloak/callback" to "oidc-wikijs"),
            "firefly-sso" to ("https://firefly.p0.home.arpa/oauth2/callback" to "oidc-firefly"),
            "firefly-importer-sso" to ("https://firefly-importer.p0.home.arpa/oauth2/callback" to "oidc-firefly-importer"))
        assertEquals(redirectAndSlot.keys, clients.keys)
        redirectAndSlot.forEach { (id, pair) ->
            val (redirect, slot) = pair
            val client = clients.getValue(id)
            assertEquals(JsonArray(listOf(JsonPrimitive(redirect))), client["redirectUris"])
            assertEquals(JsonPrimitive("{{p0:hex:$slot}}"), client["secret"])
            assertEquals(JsonPrimitive(false), client["serviceAccountsEnabled"])
            assertEquals(JsonPrimitive(false), client["directAccessGrantsEnabled"])
            assertFalse("roles" in client)
            when (id) {
                "p0v3-edge" -> assertContains(core.getValue("auth-gateway.env"), "OAUTH2_PROXY_CLIENT_SECRET={{p0:hex:$slot}}\n")
                "matrix-mas" -> assertContains(federation.getValue("mas.yaml"), "client_secret: '{{p0:hex:$slot}}'")
                "wikijs" -> {
                    assertEquals(JsonPrimitive("S256"), client.getValue("attributes").jsonObject["pkce.code.challenge.method"])
                    assertContains(GuestWiki.inputs().getValue("wikijs.env"), "WIKI_CLIENT_SECRET={{p0:hex:$slot}}\n")
                }
            }
            if (id.startsWith("firefly")) {
                val env = business.getValue("$id.env")
                assertEquals(FreshFinanceSsoSource.guestEnvironment(id).replace(
                    "OAUTH2_PROXY_PROVIDER_CA_FILE=", "OAUTH2_PROXY_PROVIDER_CA_FILES="), env)
                assertContains(env, "OAUTH2_PROXY_OIDC_ISSUER_URL=https://auth.p0.home.arpa/realms/p0v3\n")
                assertContains(env, "OAUTH2_PROXY_PROVIDER_CA_FILES=/run/secrets/identity-ca.pem\n")
                assertFalse("OAUTH2_PROXY_PROVIDER_CA_FILE=" in env)
                assertContains(env, "OAUTH2_PROXY_CLIENT_SECRET={{p0:hex:$slot}}\n")
                assertContains(env, "OAUTH2_PROXY_REDIRECT_URL=$redirect\n")
                assertContains(env, "OAUTH2_PROXY_COOKIE_SECRET={{p0:b64url:$slot-cookie}}\n")
            }
        }
    }

    @Test fun `only the native console projects the commissioned owner's self read role`() {
        val realm = Json.parseToJsonElement(GuestIdentitySiteInputs.forSelection(selection().values.toList())
            .getValue("identity-realm.json")).jsonObject
        fun strings(vararg values: String) = JsonArray(values.map(::JsonPrimitive))
        val clients = realm.getValue("clients").jsonArray.map { it.jsonObject }
            .associateBy { it.getValue("clientId").jsonPrimitive.content }
        val account = clients.getValue("account")
        val console = clients.getValue("account-console")
        assertEquals(strings("manage-account", "view-profile"), account["defaultRoles"])
        assertFalse("defaultRoles" in console)
        for (client in listOf(account, console)) {
            for (flag in listOf("publicClient", "standardFlowEnabled")) assertEquals(JsonPrimitive(true), client[flag])
            for (flag in listOf("fullScopeAllowed", "directAccessGrantsEnabled", "serviceAccountsEnabled"))
                assertEquals(JsonPrimitive(false), client[flag])
            assertFalse("secret" in client)
            assertEquals(strings("/realms/p0v3/account/*"), client["redirectUris"])
            assertEquals(strings(), client["defaultClientScopes"])
            assertEquals(strings(), client["optionalClientScopes"])
        }
        assertEquals(JsonPrimitive("S256"), console.getValue("attributes").jsonObject["pkce.code.challenge.method"])
        assertEquals(buildJsonObject { put("account", buildJsonArray { add(buildJsonObject {
            put("client", "account-console"); put("roles", strings("view-profile"))
        }) }) }, realm["clientScopeMappings"])
        val roles = realm.getValue("roles").jsonObject.getValue("client").jsonObject
        assertEquals(setOf("account"), roles.keys)
        val defaults = roles.getValue("account").jsonArray.map { it.jsonObject }
            .associateBy { it.getValue("name").jsonPrimitive.content }
        assertEquals(setOf("manage-account", "manage-account-links", "view-profile", "view-applications",
            "manage-consent", "view-consent", "view-groups"), defaults.keys)
        assertEquals(mapOf("manage-account" to strings("manage-account-links"), "manage-consent" to strings("view-consent")),
            defaults.filterValues { "composites" in it }.mapValues { (_, role) ->
                role.getValue("composites").jsonObject.getValue("client").jsonObject.getValue("account")
            })
        assertFalse("defaultDefaultClientScopes" in realm || "defaultOptionalClientScopes" in realm || "attributes" in realm)
        assertTrue(clients.filterKeys { it !in setOf("account-console", "wikijs") }.values.none { "protocolMappers" in it })
        val wiki = clients.getValue("wikijs").getValue("protocolMappers").jsonArray.map { it.jsonObject }
        assertEquals(setOf("preferred_username", "email", "email_verified"), wiki.map {
            assertEquals(JsonPrimitive("oidc-usermodel-property-mapper"), it["protocolMapper"])
            val cfg = it.getValue("config").jsonObject
            assertEquals(JsonPrimitive("true"), cfg["userinfo.token.claim"])
            assertEquals(JsonPrimitive("false"), cfg["id.token.claim"])
            cfg.getValue("claim.name").jsonPrimitive.content
        }.toSet())
        val mappers = console.getValue("protocolMappers").jsonArray.map { it.jsonObject }
        assertEquals(4, mappers.size)
        assertEquals(buildJsonObject {
            put("name", "audience resolve"); put("protocol", "openid-connect")
            put("protocolMapper", "oidc-audience-resolve-mapper"); put("config", buildJsonObject {})
        }, mappers.first())
        assertEquals(buildJsonObject {
            put("name", "account-self-read"); put("protocol", "openid-connect")
            put("protocolMapper", "oidc-usermodel-client-role-mapper"); put("config", buildJsonObject {
                put("usermodel.clientRoleMapping.clientId", "account"); put("claim.name", "resource_access.account.roles")
                put("jsonType.label", "String"); put("multivalued", "true"); put("access.token.claim", "true")
                for (token in listOf("id.token", "userinfo.token", "introspection.token", "access.tokenResponse"))
                    put("$token.claim", "false")
            })
        }, mappers[1])
        assertEquals(mapOf("preferred_username" to "username", "email" to "email"),
            mappers.drop(2).associate { mapper ->
                val config = mapper.getValue("config").jsonObject
                assertEquals(JsonPrimitive("oidc-usermodel-property-mapper"), mapper["protocolMapper"])
                assertEquals(JsonPrimitive("true"), config["userinfo.token.claim"])
                for (token in listOf("id.token", "access.token", "introspection.token", "access.tokenResponse"))
                    assertEquals(JsonPrimitive("false"), config["$token.claim"])
                config.getValue("claim.name").jsonPrimitive.content to config.getValue("user.attribute").jsonPrimitive.content
            })
        val owner = realm.getValue("users").jsonArray.single().jsonObject
        assertEquals(JsonPrimitive(false), owner["emailVerified"])
        assertEquals(buildJsonObject { put("account", strings("view-profile")) }, owner["clientRoles"])
        assertFalse("realmRoles" in owner)
        assertTrue(realm.getValue("groups").jsonArray.all { it.jsonObject.keys == setOf("name") })
    }

    @Test fun `only the edge may request native email verification and username in its ID token`() {
        val realm = Json.parseToJsonElement(GuestIdentitySiteInputs.forSelection(selection().values.toList())
            .getValue("identity-realm.json")).jsonObject
        val scopes = realm.getValue("clientScopes").jsonArray.map { it.jsonObject }.associateBy { it.getValue("name").jsonPrimitive.content }
        assertEquals(setOf("groups", "profile", "email"), scopes.keys)
        val expected = mapOf("profile" to listOf(Triple("username", "preferred_username", "String")),
            "email" to listOf(Triple("email", "email", "String"), Triple("emailVerified", "email_verified", "boolean")))
        for ((name, fields) in expected) {
            val scope = scopes.getValue(name)
            assertEquals(setOf("name", "protocol", "attributes", "protocolMappers"), scope.keys)
            assertEquals(JsonArray(fields.map { (property, claim, type) -> buildJsonObject {
                put("name", claim); put("protocol", "openid-connect"); put("protocolMapper", "oidc-usermodel-property-mapper")
                put("config", buildJsonObject {
                    put("user.attribute", property); put("claim.name", claim); put("jsonType.label", type)
                    put("id.token.claim", "true")
                    for (token in listOf("access.token", "userinfo.token", "introspection.token", "access.tokenResponse"))
                        put("$token.claim", "false")
                })
            } }), scope["protocolMappers"])
        }
        for (client in realm.getValue("clients").jsonArray.map { it.jsonObject }) {
            val optional = client["optionalClientScopes"]?.jsonArray.orEmpty().map { it.jsonPrimitive.content }
            if (client.getValue("clientId").jsonPrimitive.content == "p0v3-edge")
                assertEquals(listOf("groups", "profile", "email"), optional)
            else assertTrue(optional.none { it in expected })
            assertTrue(client["defaultClientScopes"]?.jsonArray.orEmpty().none { it.jsonPrimitive.content in expected })
        }
        val withoutGateway = Json.parseToJsonElement(IdentityRuntime.guestInputs(listOf("firefly-sso"))
            .getValue("identity-realm.json")).jsonObject
        assertEquals(JsonArray(listOf(scopes.getValue("groups"))), withoutGateway["clientScopes"])
    }

    @Test fun `native proxy TLS binding changes only the provider CA key`() {
        val legacy = "OAUTH2_PROXY_PROVIDER_CA_FILE=/run/secrets/identity-ca.pem\n"
        val native = "OAUTH2_PROXY_PROVIDER_CA_FILES=/run/secrets/identity-ca.pem\n"
        val rendered = CanonicalAuthGatewaySource.guestInputs(GuestIdentitySiteInputs.ZONE,
            "{{p0:hex:oidc-gateway}}", "{{p0:b64url:oidc-gateway-cookie}}", "{{p0:hex:valkey-gateway}}")
            .getValue("auth-gateway.env")
        val bound = GuestIdentitySiteInputs.oauth2ProxyEnvironment(rendered)
        assertContains(bound, native)
        assertFalse(legacy in bound)
        assertEquals(rendered, bound.replace(native, legacy))
        assertFailsWith<IllegalArgumentException> { GuestIdentitySiteInputs.oauth2ProxyEnvironment(legacy + native) }
        assertFailsWith<IllegalArgumentException> { GuestIdentitySiteInputs.oauth2ProxyEnvironment("SSL_CERT_FILE=/wrong.pem\n") }
    }

    @Test fun `one commissioned subject has only native account enrollment and explicit product membership`() {
        val keycloak = selection().getValue("v3/keycloak/r3")
        val render = GuestSiteRender.plan(listOf(keycloak)).single { it.name == "identity-realm.json" }
        assertEquals("1000:0", render.owner)
        assertEquals("0400", render.mode)
        assertEquals(FragmentInputPurpose.BOOTSTRAP, render.purpose)
        val job = keycloak.processes.single { it.id == "identity-realm-init" }
        assertTrue(job.oneShot)
        assertEquals(listOf("import", "--optimized", "--file=/run/secrets/identity-realm.json"), job.command)
        val realm = Json.parseToJsonElement(render.text).jsonObject
        fun strings(vararg values: String) = JsonArray(values.map(::JsonPrimitive))
        val owner = realm.getValue("users").jsonArray.single().jsonObject
        assertEquals("{{p0:uuid:site-owner-sub}}", owner.getValue("id").jsonPrimitive.content)
        assertEquals("{{p0:policy:owner-login}}", owner.getValue("username").jsonPrimitive.content)
        assertEquals("{{p0:policy:owner-email}}", owner.getValue("email").jsonPrimitive.content)
        assertEquals(JsonPrimitive(true), owner["enabled"])
        assertEquals(JsonPrimitive(false), owner["emailVerified"])
        assertEquals(strings("/operators", "/users"), owner["groups"])
        assertEquals(setOf("operators", "users"), realm.getValue("groups").jsonArray.map {
            it.jsonObject.getValue("name").jsonPrimitive.content
        }.toSet())
        assertTrue(owner.keys.intersect(setOf("clientRoles", "realmRoles", "serviceAccountClientId")).isEmpty())
        assertEquals(strings("UPDATE_PASSWORD", "CONFIGURE_TOTP"), owner["requiredActions"])
        val providers = realm.getValue("requiredActions").jsonArray.map { it.jsonObject }
        assertEquals(listOf("UPDATE_PASSWORD", "CONFIGURE_TOTP"), providers.map { it.getValue("alias").jsonPrimitive.content })
        assertTrue(providers.all { it["enabled"] == JsonPrimitive(true) })
        assertEquals(buildJsonObject {
            put("type", "password"); put("temporary", true); put("value", "{{p0:hex:keycloak-owner-password}}")
        }, owner.getValue("credentials").jsonArray.single())
        assertEquals(JsonPrimitive(false), realm["resetPasswordAllowed"])
        assertEquals(JsonPrimitive(true), realm["bruteForceProtected"])
    }

    @Test fun `DB and Forgejo pair has no dependency on owner commissioning`() {
        val selected = selection()
        val pair = listOf(selected.getValue("v2/postgres/r1"), selected.getValue("v2/forgejo/r5"))
        assertTrue(GuestIdentitySiteInputs.forSelection(pair).isEmpty())
        val plan = GuestSiteRender.plan(pair)
        assertTrue(plan.any { it.name == "forgejo-runtime.env" })
        assertTrue(plan.none { "{{p0:policy:" in it.text || "site-owner-sub" in it.text })
    }

    @Test fun `minimal selection has no foreign clients and preserves database privilege separation`() {
        val selected = selection()
        val templates = GuestIdentitySiteInputs.forSelection(listOf(selected.getValue("v2/postgres/r1"),
            selected.getValue("v3/keycloak/r3")))
        assertTrue(GuestIdentitySiteInputs.forSelection(emptyList()).isEmpty())
        assertEquals(4, templates.size)
        assertTrue(Json.parseToJsonElement(templates.getValue("identity-realm.json")).jsonObject
            .getValue("clients").jsonArray.isEmpty())
        val admin = templates.getValue("identity-db-admin.env")
        val migration = templates.getValue("identity-migration.env")
        val runtime = templates.getValue("identity-runtime.env")
        assertContains(admin, "PGPASSWORD={{p0:hex:postgres-admin}}\n")
        assertContains(admin, "PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n")
        assertContains(admin, "KEYCLOAK_MIGRATION_PASSWORD={{p0:hex:keycloak-migration}}\n")
        assertContains(admin, "KEYCLOAK_PASSWORD={{p0:hex:keycloak-runtime}}\n")
        assertContains(migration, "KC_DB_USERNAME=keycloak_migrate\nKC_DB_PASSWORD={{p0:hex:keycloak-migration}}\nKC_OVERRIDE=false\n")
        assertContains(runtime, "KC_DB_USERNAME=keycloak\nKC_DB_PASSWORD={{p0:hex:keycloak-runtime}}\n")
        assertContains(runtime, "KC_HTTP_ENABLED=false\nKC_HOSTNAME=https://auth.p0.home.arpa\n")
        assertFalse("KC_OVERRIDE" in runtime || "keycloak-migration" in runtime)
        assertTrue(listOf(admin, migration, runtime).none { "KC_BOOTSTRAP_ADMIN" in it || "keycloak-owner-password" in it })
        assertTrue(listOf(migration, runtime).all { "sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca.pem" in it })
    }
}
