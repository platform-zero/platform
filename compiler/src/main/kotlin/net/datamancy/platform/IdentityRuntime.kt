package net.datamancy.platform

import kotlinx.serialization.json.*

/** Persistent private Keycloak deployment, not public identity activation. */
internal object IdentityRuntime {
    private const val IMAGE = "localhost/p0v3-keycloak@sha256:ff264e6231948cf3b879dc3d08f89cbdd0dbef24c044ef1c4dcd71f571b77c1e"
    private const val IMAGE_ID = "345177fdf5102c9a0b017e1ef0eb409a0020c74ee4feaca82b1389758de041e1"

    private val adminRoles = listOf("manage-users", "view-users", "manage-clients", "view-clients", "manage-realm")

    private fun canonicalRealm(clients: JsonArray, groupClients: Set<String> = setOf("p0v3-edge"),
        commissionedGroups: Set<String> = emptySet(), users: JsonArrayBuilder.() -> Unit): JsonObject {
        val clientIds = clients.map { it.jsonObject.getValue("clientId").jsonPrimitive.content }
        val groupScope = clientIds.any { it in groupClients }
        return buildJsonObject {
            put("realm", "p0v3"); put("enabled", true); put("sslRequired", "all"); put("registrationAllowed", false)
            // Admin-issued required-action links are bounded to one 30-minute
            // enrollment/recovery window. This is NOT a password expiry claim.
            put("actionTokenGeneratedByAdminLifespan", 1800)
            put("actionTokenGeneratedByUserLifespan", 1800)
            put("accessCodeLifespanUserAction", 1800)
            put("loginWithEmailAllowed", false); put("duplicateEmailsAllowed", false)
            put("resetPasswordAllowed", false); put("bruteForceProtected", true); put("accessTokenLifespan", 300)
            put("ssoSessionIdleTimeout", 900); put("ssoSessionMaxLifespan", 3600)
            // Keycloak 26.8 RealmRepresentation accepts requiredActions provider
            // representations, not the unsupported defaultRequiredActions field.
            // Keep the existing per-user requiredActions as a separate guard.
            put("requiredActions", buildJsonArray {
                listOf("UPDATE_PASSWORD", "CONFIGURE_TOTP").forEach { alias ->
                    add(buildJsonObject {
                        put("alias", alias); put("providerId", alias)
                        put("enabled", true); put("defaultAction", true)
                    })
                }
            })
            put("otpPolicyType", "totp"); put("otpPolicyAlgorithm", "HmacSHA256"); put("otpPolicyDigits", 6)
            put("otpPolicyPeriod", 30); put("otpPolicyLookAheadWindow", 1)
            if ("identity-controller" in clientIds || "managed-lane-reader" in clientIds ||
                "managed-restore-controller" in clientIds) {
                put("clientScopeMappings", buildJsonObject {
                    if ("identity-controller" in clientIds) put("identity-controller", buildJsonArray { add(buildJsonObject {
                        put("client", "realm-management")
                        put("roles", buildJsonArray { adminRoles.forEach { add(it) } })
                    }) })
                    if ("managed-lane-reader" in clientIds) put("managed-lane-reader", buildJsonArray { add(buildJsonObject {
                        put("client", "realm-management")
                        put("roles", buildJsonArray { add("view-users") })
                    }) })
                    if ("managed-restore-controller" in clientIds) put("managed-restore-controller", buildJsonArray {
                        add(buildJsonObject {
                            put("client", "realm-management")
                            put("roles", buildJsonArray {
                                listOf("view-users", "view-clients", "manage-clients", "manage-realm").forEach { add(it) }
                            })
                        })
                    })
                })
            }
            if ("identity-controller" in clientIds || groupScope) {
                put("clientScopes", buildJsonArray {
                    if (groupScope) add(buildJsonObject {
                        put("name", "groups"); put("protocol", "openid-connect")
                        put("attributes", buildJsonObject {
                            put("include.in.token.scope", "true")
                            put("display.on.consent.screen", "false")
                        })
                        put("protocolMappers", buildJsonArray { add(buildJsonObject {
                            put("name", "groups"); put("protocol", "openid-connect")
                            put("protocolMapper", "oidc-group-membership-mapper")
                            put("config", buildJsonObject {
                                put("full.path", "false"); put("id.token.claim", "true")
                                put("access.token.claim", "true"); put("userinfo.token.claim", "true")
                                put("claim.name", "groups"); put("jsonType.label", "String")
                                put("multivalued", "true")
                            })
                        }) })
                    })
                    for (name in if ("identity-controller" in clientIds)
                        listOf("identity:manage", "bao:recover", "credentials:rotate") else emptyList()) {
                        add(buildJsonObject {
                            put("name", name); put("protocol", "openid-connect")
                            put("attributes", buildJsonObject {
                                put("include.in.token.scope", "true")
                                put("display.on.consent.screen", "false")
                            })
                            if (name == "identity:manage") put("protocolMappers", buildJsonArray { add(buildJsonObject {
                                put("name", "controller-audience"); put("protocol", "openid-connect")
                                put("protocolMapper", "oidc-audience-mapper")
                                put("config", buildJsonObject {
                                    put("included.custom.audience", "controller")
                                    put("access.token.claim", "true"); put("introspection.token.claim", "true")
                                })
                            }) })
                        })
                    }
                })
            }
            // OLD Caddy's group allowlists and the pinned Keycloak runtime scope
            // refer to these exact names. Declaring the groups grants nobody
            // membership; historical grants require authenticated import.
            if (groupScope || commissionedGroups.isNotEmpty()) put("groups", buildJsonArray {
                val names = if (groupScope) listOf("admins", "operators", "users", "developers", "agents")
                    else commissionedGroups.sorted()
                for (name in names) add(buildJsonObject { put("name", name) })
            })
            put("clients", clients)
            put("users", buildJsonArray(users))
        }
    }

    /** Fresh private realm and its one locally commissioned owner. Built-in account
     * management handles the human password/TOTP actions; no fixture/controller grants. */
    fun guestInputs(clientIds: List<String>, financeLogout: Boolean = false): Map<String, String> {
        require(!financeLogout || "firefly-sso" in clientIds)
        require(clientIds.distinct().size == clientIds.size)
        val zone = GuestIdentitySiteInputs.ZONE
        val clients = JsonArray(clientIds.map { id ->
            when (id) {
                "p0v3-edge" -> CanonicalAuthGatewaySource.guestClient(zone, "{{p0:hex:oidc-gateway}}")
                "matrix-mas" -> browserClient(id, "https://matrix-auth.$zone", "{{p0:hex:oidc-mas}}",
                    "/upstream/callback/${MatrixIdentityRuntime.PROVIDER}", explicitNarrowScope = false)
                "wikijs" -> GuestWiki.client()
                "donetick" -> GuestChoreAuth.client()
                GuestForgejoAuth.clientId -> GuestForgejoAuth.client()
                GuestGrafanaAuth.clientId -> GuestGrafanaAuth.client()
                GuestHomeAuth.clientId -> GuestHomeAuth.client()
                GuestMediaAuth.clientId -> GuestMediaAuth.client()
                GuestSocialAuth.clientId -> GuestSocialAuth.client()
                GuestFilesAuth.clientId -> GuestFilesAuth.client()
                GuestBoardAuth.clientId -> GuestBoardAuth.client()
                GuestTransferAuth.clientId -> GuestTransferAuth.client()
                GuestGroupwareAuth.clientId -> GuestGroupwareAuth.client()
                GuestHubRoster.clientId -> GuestHubRoster.client()
                GuestDeskAuth.clientId -> GuestDeskAuth.client()
                "bookstack" -> browserClient(id, "https://bookstack.$zone", "{{p0:hex:oidc-bookstack}}",
                    "/oidc/callback", pkce = false)
                "firefly-sso", "firefly-importer-sso" -> FreshFinanceSsoSource.guestClient(id).let { client ->
                    if (id != "firefly-sso" || !financeLogout) client else {
                        val attributes = client.getValue("attributes").jsonObject
                        require("post.logout.redirect.uris" !in attributes)
                        JsonObject(client + ("attributes" to JsonObject(attributes + ("post.logout.redirect.uris" to
                            JsonPrimitive("https://firefly.$zone/sso/logged-out")))))
                    }
                }
                else -> error("Unsupported guest realm client: $id")
            }
        })
        // These are product-access memberships, not realm-management client roles.
        val ownerGroups = setOf("operators", "users")
        val groupClients = setOf("p0v3-edge", "firefly-sso", "firefly-importer-sso", "wikijs", GuestForgejoAuth.clientId, GuestGrafanaAuth.clientId)
        val scopedConsole = clientIds.any { it in groupClients }
        val realm = canonicalRealm(clients, groupClients, ownerGroups) {
            add(buildJsonObject {
                put("id", GuestIdentitySiteInputs.OWNER_SUBJECT)
                put("username", "{{p0:policy:owner-login}}")
                put("email", "{{p0:policy:owner-email}}")
                put("enabled", true); put("emailVerified", false)
                put("groups", buildJsonArray { ownerGroups.sorted().forEach { add("/$it") } })
                // Import does not assign defaults. Grant this owner self-read, not the
                // default role bundle (which includes account mutation), and not a group.
                if (scopedConsole) put("clientRoles", buildJsonObject {
                    put("account", buildJsonArray { add("view-profile") })
                })
                put("requiredActions", buildJsonArray { add("UPDATE_PASSWORD"); add("CONFIGURE_TOTP") })
                put("credentials", buildJsonArray { add(buildJsonObject {
                    put("type", "password"); put("temporary", true); put("value", "{{p0:hex:keycloak-owner-password}}")
                }) })
            })
        }
        val guestRealm = if ("p0v3-edge" in clientIds) JsonObject(realm + ("clientScopes" to JsonArray(
            realm.getValue("clientScopes").jsonArray + CanonicalAuthGatewaySource.guestIdentityScopes()))) else realm
        val inputs = databaseInputs("{{p0:hex:postgres-admin}}", "{{p0:hex:keycloak-migration}}",
            "{{p0:hex:keycloak-runtime}}", GuestIdentitySiteInputs.ISSUER_ORIGIN)
        // Keycloak 26's import command defaults to replacing an existing realm.
        // Keep the pinned command/graph and set its import-only --override option via env.
        return inputs + ("identity-migration.env" to (inputs.getValue("identity-migration.env") + "KC_OVERRIDE=false\n")) +
            ("identity-realm.json" to (if (scopedConsole) guestAccountConsole(guestRealm) else guestRealm).toString())
    }

    /** Keycloak 26.8.1 skips stock OIDC scopes when an import supplies clientScopes.
     * Do not enable all defaults (which attach profile/email/roles to other clients).
     * Import the native account pair together: an explicit account client tells Keycloak
     * to skip synthesizing both clients. Resolve the audience from assigned roles;
     * only the console projects the scoped account role into its own access token. */
    private fun guestAccountConsole(realm: JsonObject): JsonObject = buildJsonObject {
        require("roles" !in realm && "clientScopeMappings" !in realm &&
            realm.getValue("clients").jsonArray.none { it.jsonObject.getValue("clientId").jsonPrimitive.content in
                setOf("account", "account-console") }) { "Refusing to replace explicit guest account policy" }
        realm.forEach { (name, value) -> put(name, value) }
        fun accountClient(id: String, console: Boolean) = buildJsonObject {
            put("clientId", id); put("name", "\${client_$id}")
            put("protocol", "openid-connect"); put("enabled", true); put("publicClient", true)
            put("standardFlowEnabled", true); put("directAccessGrantsEnabled", false)
            put("serviceAccountsEnabled", false); put("fullScopeAllowed", false)
            put("rootUrl", "\${authBaseUrl}"); put("baseUrl", "/realms/p0v3/account/")
            put("redirectUris", buildJsonArray { add("/realms/p0v3/account/*") })
            put("defaultClientScopes", buildJsonArray {})
            put("optionalClientScopes", buildJsonArray {})
            put("attributes", buildJsonObject {
                put("post.logout.redirect.uris", "+")
                if (console) put("pkce.code.challenge.method", "S256")
            })
            if (!console) put("defaultRoles", buildJsonArray { add("manage-account"); add("view-profile") })
            else put("protocolMappers", buildJsonArray {
                add(buildJsonObject {
                    put("name", "audience resolve"); put("protocol", "openid-connect")
                    put("protocolMapper", "oidc-audience-resolve-mapper"); put("config", buildJsonObject {})
                })
                add(buildJsonObject {
                    put("name", "account-self-read"); put("protocol", "openid-connect")
                    put("protocolMapper", "oidc-usermodel-client-role-mapper")
                    put("config", buildJsonObject {
                        put("usermodel.clientRoleMapping.clientId", "account")
                        put("claim.name", "resource_access.account.roles"); put("jsonType.label", "String")
                        put("multivalued", "true"); put("access.token.claim", "true")
                        for (token in listOf("id.token", "userinfo.token", "introspection.token", "access.tokenResponse"))
                            put("$token.claim", "false")
                    })
                })
                for ((property, claim) in listOf("username" to "preferred_username", "email" to "email")) {
                    add(buildJsonObject {
                        put("name", "account-userinfo-$property"); put("protocol", "openid-connect")
                        put("protocolMapper", "oidc-usermodel-property-mapper")
                        put("config", buildJsonObject {
                            put("user.attribute", property); put("claim.name", claim); put("jsonType.label", "String")
                            put("userinfo.token.claim", "true")
                            for (token in listOf("id.token", "access.token", "introspection.token", "access.tokenResponse"))
                                put("$token.claim", "false")
                        })
                    })
                }
            })
        }
        put("clients", JsonArray(realm.getValue("clients").jsonArray +
            listOf(accountClient("account", false), accountClient("account-console", true))))
        put("roles", buildJsonObject { put("client", buildJsonObject { put("account", buildJsonArray {
            // The importer adds delete-account itself. These are the remaining stock roles.
            val children = mapOf("manage-account" to "manage-account-links", "manage-consent" to "view-consent")
            for (name in listOf("manage-account", "manage-account-links", "view-profile", "view-applications",
                "view-consent", "manage-consent", "view-groups")) add(buildJsonObject {
                put("name", name); put("description", "\${role_$name}")
                children[name]?.let { child ->
                    put("composite", true)
                    put("composites", buildJsonObject { put("client", buildJsonObject {
                        put("account", buildJsonArray { add(child) })
                    }) })
                }
            })
        }) }) })
        put("clientScopeMappings", buildJsonObject { put("account", buildJsonArray { add(buildJsonObject {
            put("client", "account-console")
            put("roles", buildJsonArray { add("view-profile") })
        }) }) })
    }

    /** Same canonical browser client shape, with client-specific scope and PKCE contracts. */
    internal fun browserClient(id: String, origin: String, secret: String, callback: String,
        groups: Boolean = false, pkce: Boolean = true, explicitNarrowScope: Boolean = true): JsonObject = buildJsonObject {
        put("clientId", id); put("enabled", true); put("protocol", "openid-connect")
        put("publicClient", false); put("secret", secret)
        put("standardFlowEnabled", true); put("directAccessGrantsEnabled", false)
        put("serviceAccountsEnabled", false)
        if (explicitNarrowScope) put("fullScopeAllowed", false)
        put("redirectUris", buildJsonArray { add("$origin$callback") })
        put("webOrigins", buildJsonArray { add(origin) })
        if (groups) put("optionalClientScopes", buildJsonArray { add("groups") })
        if (pkce) put("attributes", buildJsonObject { put("pkce.code.challenge.method", "S256") })
    }

    private fun databaseInputs(postgresAdminPassword: String, migration: String, runtime: String,
        issuerOrigin: String): Map<String, String> {
        val database = "KC_DB=postgres\nKC_DB_URL=jdbc:postgresql://postgres:5432/keycloak?sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca.pem\n"
        return mapOf(
            "identity-db-admin.env" to "PGHOST=postgres\nPGUSER=postgres\nPGDATABASE=postgres\nPGPASSWORD=$postgresAdminPassword\nPGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\nKEYCLOAK_MIGRATION_PASSWORD=$migration\nKEYCLOAK_PASSWORD=$runtime\n",
            "identity-migration.env" to database + "KC_DB_USERNAME=keycloak_migrate\nKC_DB_PASSWORD=$migration\n",
            "identity-runtime.env" to database + "KC_DB_USERNAME=keycloak\nKC_DB_PASSWORD=$runtime\nKC_HTTP_ENABLED=false\nKC_HOSTNAME=$issuerOrigin\nKC_HTTPS_PORT=8443\nKC_HTTPS_CERTIFICATE_FILE=/run/secrets/identity-web.pem\nKC_HTTPS_CERTIFICATE_KEY_FILE=/run/secrets/identity-web-key.pem\nKC_HTTP_MANAGEMENT_SCHEME=http\n"
        )
    }

}
