package net.datamancy.platform

import kotlinx.serialization.json.*

/** Isolated real-search fixture only. The browser and the CLI use the same forward-auth decision. */
internal object GuestSearchClient {
    private const val id = "p0-search-native"
    private const val role = "search-readers"

    fun realm(text: String, lanes: Boolean = false): String {
        val realm = Json.parseToJsonElement(text).jsonObject
        val groups = realm.getValue("groups").jsonArray
        val clients = realm.getValue("clients").jsonArray
        require(groups.none { it.jsonObject["name"] == JsonPrimitive(role) })
        require(clients.none { it.jsonObject["clientId"] == JsonPrimitive(id) })
        val reader = realm.getValue("users").jsonArray.single {
            it.jsonObject["username"] == JsonPrimitive("{{p0:policy:search-reader}}")
        }.jsonObject
        require(reader["groups"] == buildJsonArray { add("/$role") })
        val client = buildJsonObject {
            put("clientId", id); put("enabled", true); put("protocol", "openid-connect")
            put("publicClient", true); put("standardFlowEnabled", true); put("fullScopeAllowed", false)
            put("implicitFlowEnabled", false); put("directAccessGrantsEnabled", false); put("serviceAccountsEnabled", false)
            putJsonArray("redirectUris") { add("http://127.0.0.1/return") }
            putJsonArray("webOrigins") {}
            putJsonArray("optionalClientScopes") { add("groups"); add("profile"); add("email") }
            putJsonObject("attributes") {
                put("pkce.code.challenge.method", "S256"); put("access.token.lifespan", "120")
                put("access.token.signed.response.alg", "RS256"); put("oauth2.device.authorization.grant.enabled", "false")
            }
            putJsonArray("protocolMappers") {
                add(buildJsonObject {
                    put("protocol", "openid-connect"); put("name", "search-subject"); put("protocolMapper", "oidc-sub-mapper")
                    putJsonObject("config") { put("access.token.claim", "true") }
                })
                add(buildJsonObject {
                    put("protocol", "openid-connect"); put("name", "search-audience"); put("protocolMapper", "oidc-audience-mapper")
                    putJsonObject("config") {
                        put("included.custom.audience", id); put("access.token.claim", "true")
                        put("id.token.claim", "false"); put("userinfo.token.claim", "false")
                    }
                })
            }
        }
        val native = JsonObject(realm + mapOf("clients" to JsonArray(clients + client),
            "groups" to JsonArray(groups + buildJsonObject { put("name", role) })))
        if (!lanes) return native.toString()
        // Only the separate disposable lane selection imports these accounts. No human
        // password, browser flow, token exchange, SSH audience or realm-management role.
        val registrations = mutableListOf<JsonElement>()
        val users = native.getValue("users").jsonArray.toMutableList()
        for (name in listOf("research", "parked")) {
            val key = "p0-search-$name"
            val username = "service-account-$key"
            require(clients.none { it.jsonObject["clientId"] == JsonPrimitive(key) })
            require(users.none { it.jsonObject["username"] == JsonPrimitive(username) })
            registrations.add(buildJsonObject {
                put("clientId", key); put("enabled", true); put("protocol", "openid-connect")
                put("standardFlowEnabled", false); put("implicitFlowEnabled", false)
                put("directAccessGrantsEnabled", false); put("fullScopeAllowed", false)
                put("serviceAccountsEnabled", true); put("publicClient", false)
                put("clientAuthenticatorType", "client-secret"); put("secret", "{{p0:hex:$key-client}}")
                putJsonArray("redirectUris") {}; putJsonArray("webOrigins") {}
                put("optionalClientScopes", client.getValue("optionalClientScopes"))
                put("protocolMappers", client.getValue("protocolMappers"))
                putJsonObject("attributes") {
                    put("access.token.lifespan", "120"); put("access.token.signed.response.alg", "RS256")
                    put("oauth2.device.authorization.grant.enabled", "false")
                    put("client_credentials.use_refresh_token", "false")
                }
            })
            users.add(buildJsonObject {
                put("id", "{{p0:uuid:$key-sub}}"); put("username", username); put("enabled", true)
                put("serviceAccountClientId", key); put("email", "$key@example.invalid"); put("emailVerified", true)
                putJsonArray("groups") { if (name == "research") add("/$role") }
            })
        }
        return JsonObject(native + mapOf("clients" to JsonArray(clients + client + registrations),
            "users" to JsonArray(users))).toString()
    }

    fun gateway(text: String): String {
        require("OAUTH2_PROXY_PROVIDER=keycloak-oidc\n" in text && "OAUTH2_PROXY_PASS_AUTHORIZATION_HEADER=false\n" in text)
        require(listOf("SKIP_JWT_BEARER_TOKENS", "OIDC_EXTRA_AUDIENCES", "BEARER_TOKEN_LOGIN_FALLBACK").none { it in text })
        return text.trimEnd('\n') + "\nOAUTH2_PROXY_SKIP_JWT_BEARER_TOKENS=true\n" +
            "OAUTH2_PROXY_OIDC_EXTRA_AUDIENCES=$id\nOAUTH2_PROXY_BEARER_TOKEN_LOGIN_FALLBACK=false\n"
    }

    fun ingress(text: String): String {
        val config = Json.parseToJsonElement(text)
        var hosts = 0; var strips = 0; var grants = 0; var upstreams = 0; var failures = 0
        val auth = buildJsonObject {
            put("handler", "headers"); putJsonObject("request") { putJsonArray("delete") { add("Authorization") } }
        }
        val native = buildJsonObject {
            putJsonArray("method") { add("GET") }; putJsonArray("path") { add("/search") }
            putJsonObject("header_regexp") { putJsonObject("Authorization") {
                put("name", "search_access"); put("pattern", "^Bearer [A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")
            } }
        }
        fun adjust(v: JsonElement): JsonElement = when {
            v == auth -> {
                strips++
                buildJsonObject {
                    put("handler", "subroute"); putJsonArray("routes") {
                        add(buildJsonObject {
                            putJsonArray("match") { add(native) }
                            putJsonArray("handle") { add(buildJsonObject {
                                put("handler", "headers"); putJsonObject("request") { putJsonArray("delete") { add("Cookie") } }
                            }) }
                        })
                        add(buildJsonObject {
                            putJsonArray("match") { add(buildJsonObject { putJsonArray("not") { add(native) } }) }
                            putJsonArray("handle") { add(auth) }
                        })
                    }
                }
            }
            v is JsonObject && v["upstreams"]?.jsonArray?.singleOrNull()?.jsonObject?.get("dial") == JsonPrimitive("searxng-web:8443") -> {
                upstreams++
                val headers = v.getValue("headers").jsonObject
                val request = headers.getValue("request").jsonObject
                require("delete" !in request && "tls" in v.getValue("transport").jsonObject)
                val scrubbed = JsonObject(request + ("delete" to buildJsonArray { add("Authorization"); add("Cookie") }))
                JsonObject(v + ("headers" to JsonObject(headers + ("request" to scrubbed))))
            }
            v is JsonObject && v["match"] == buildJsonObject { putJsonArray("status_code") { add(401); add(403) } } -> {
                // A denied native request must not initiate an interactive login or forward its token there.
                failures++
                val refuse = buildJsonObject {
                    putJsonArray("match") { add(native) }; put("terminal", true)
                    putJsonArray("handle") { add(buildJsonObject { put("handler", "static_response"); put("status_code", 401) }) }
                }
                JsonObject(v + ("routes" to JsonArray(listOf(refuse) + v.getValue("routes").jsonArray)))
            }
            v is JsonObject && "Remote-Groups" in v && "X-Webservices-SSO-Subject" in v -> {
                val matcher = v.getValue("Remote-Groups").jsonObject
                val pattern = matcher.getValue("pattern").jsonPrimitive.content
                require("(admins|operators|agents)" in pattern)
                grants++
                JsonObject(v + ("Remote-Groups" to JsonObject(matcher + ("pattern" to
                    JsonPrimitive(pattern.replace("(admins|operators|agents)", "($role)"))))))
            }
            v is JsonObject -> JsonObject(v.mapValues { adjust(it.value) })
            v is JsonArray -> JsonArray(v.map(::adjust))
            else -> v
        }
        val match = buildJsonArray { add(buildJsonObject { putJsonArray("host") { add("websearch.p0.home.arpa") } }) }
        fun visit(v: JsonElement): JsonElement = when {
            v is JsonObject && v["match"] == match -> { hosts++; adjust(v) }
            v is JsonObject -> JsonObject(v.mapValues { visit(it.value) })
            v is JsonArray -> JsonArray(v.map(::visit))
            else -> v
        }
        val result = visit(config)
        require(listOf(hosts, strips, grants, upstreams, failures).all { it == 1 }) { "Unexpected search admission graph" }
        return result.toString()
    }
}
