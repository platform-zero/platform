package net.datamancy.platform

import java.util.UUID
import kotlinx.serialization.json.*

/** New source recipe. `private-native-bao-v1` and historical selectors retain their meaning. */
internal object NativeBaoPrincipalCandidate {
    const val RECIPE = "private-native-bao-principals-v2"
    const val LOGIN_ROLE = "principal"
    const val GROUP = "keykeeper-vault-members"
    const val POLICY = "keykeeper-vault-member"
    const val SESSION = "keykeeper-session"
    const val SESSION_SECONDS = 300
    private val sha = Regex("[a-f0-9]{64}")
    private val accessor = Regex("[A-Za-z0-9_-]{8,128}")
    private fun uuid(value: String) = require(runCatching { UUID.fromString(value).toString() }.getOrNull() == value &&
        value != "00000000-0000-0000-0000-000000000000")
    private fun strings(vararg values: String) = JsonArray(values.map(::JsonPrimitive))

    /** Same private process topology, different sealed recipe identity. No historical selector calls it. */
    fun spec(inventory: AcquiredInventory, name: String, phase: FragmentPhase): PrivateDeploymentSpec =
        CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory, name, phase)

    /** No subject or membership selects application privileges in an issuer login client. */
    class AuthenticationSelection(val machineClientSecret: String? = null) {
        init { require(machineClientSecret == null || sha.matches(machineClientSecret)) }
    }

    private fun client(secret: String, machine: Boolean): JsonObject {
        val id = if (machine) NativeBaoCandidate.MACHINE_CLIENT else NativeBaoCandidate.HUMAN_CLIENT
        val source = NativeBaoCandidate.client(id, secret, machine)
        return if (machine) source else JsonObject(source - "protocolMappers")
    }

    /** Fresh authentication-only clients. No accounts/groups/assignments are added or migrated. */
    fun realmSource(realm: JsonObject, selection: AuthenticationSelection, oidcSecret: String): JsonObject {
        require(realm["realm"] == JsonPrimitive("p0v3") && oidcSecret != selection.machineClientSecret)
        val clients = realm.getValue("clients").jsonArray
        require(clients.none { value ->
            val obj = value.jsonObject
            obj["clientId"]?.jsonPrimitive?.content in setOf(NativeBaoCandidate.HUMAN_CLIENT, NativeBaoCandidate.MACHINE_CLIENT,
                "keykeeper-human", "keykeeper-agent", "keykeeper-introspection") || obj["secret"] == JsonPrimitive(oidcSecret) ||
                (selection.machineClientSecret != null && obj["secret"] == JsonPrimitive(selection.machineClientSecret))
        })
        return JsonObject(realm + ("clients" to JsonArray(clients + client(oidcSecret, false) +
            listOfNotNull(selection.machineClientSecret?.let { client(it, true) }))))
    }

    private fun policy(rules: Map<String, List<String>>) = buildJsonObject {
        put("policy", rules.entries.joinToString("\n", postfix = "\n") { (path, caps) ->
            "path \"$path\" { capabilities = ${strings(*caps.toTypedArray())} }"
        })
    }
    private val sessionRules = linkedMapOf("auth/token/lookup-self" to listOf("read"),
        "auth/token/revoke-self" to listOf("update"), "sys/capabilities-self" to listOf("update"))
    private val applicationRules = linkedMapOf("${NativeBaoCandidate.KV}/data/*" to listOf("create", "read", "update"),
        "${NativeBaoCandidate.KV}/metadata" to listOf("list"),
        "${NativeBaoCandidate.KV}/metadata/*" to listOf("list", "read"))

    /** Fresh config only. JWT requires explicit issuer client + exact service-account readback.
     * Both roles issue only the same technical session policy; neither assigns application grants. */
    fun authentication(phase: FragmentPhase, realm: JsonObject, issuerCa: String,
        machine: NativeBaoCandidate.MachineReadback? = null,
        routes: PortablePrivateRoutes? = null): List<NativeBaoCandidate.SetupStep> {
        val issuer = routes?.issuer ?: NativeBaoCandidate.ISSUER
        require(phase == FragmentPhase.INSTALL && realm["realm"] == JsonPrimitive("p0v3"))
        require(issuerCa.startsWith("-----BEGIN CERTIFICATE-----\n") &&
            issuerCa.trimEnd().endsWith("-----END CERTIFICATE-----") && issuerCa.length <= 65536)
        val clients = realm.getValue("clients").jsonArray.map { it.jsonObject }
        val human = clients.single { it["clientId"] == JsonPrimitive(NativeBaoCandidate.HUMAN_CLIENT) }
        val secret = human.getValue("secret").jsonPrimitive.content
        require(human == client(secret, false) && clients.none { it["clientId"]?.jsonPrimitive?.content in
            setOf("keykeeper-human", "keykeeper-agent", "keykeeper-introspection") })
        val machineClients = clients.filter { it["clientId"] == JsonPrimitive(NativeBaoCandidate.MACHINE_CLIENT) }
        require(machineClients.size == if (machine == null) 0 else 1)
        machine?.let {
            it.validate(routes)
            val entry = machineClients.single()
            val machineSecret = entry.getValue("secret").jsonPrimitive.content
            require(secret != machineSecret && entry == client(machineSecret, true) &&
                realm.getValue("users").jsonArray.none { user -> user.jsonObject["id"] == JsonPrimitive(it.subject) })
        }
        fun auth(oidc: Boolean, machineSubject: String? = null): List<NativeBaoCandidate.SetupStep> {
            val method = if (oidc) "oidc" else "jwt"
            val mount = if (oidc) NativeBaoCandidate.HUMAN_MOUNT else NativeBaoCandidate.MACHINE_MOUNT
            val client = if (oidc) NativeBaoCandidate.HUMAN_CLIENT else NativeBaoCandidate.MACHINE_CLIENT
            val config = buildJsonObject {
                put("oidc_discovery_url", issuer); put("bound_issuer", issuer)
                put("oidc_discovery_ca_pem", issuerCa); put("jwt_supported_algs", strings("RS256"))
                if (oidc) {
                    put("oidc_client_id", client); put("oidc_client_secret", secret)
                    put("oidc_response_types", strings("code")); put("oidc_response_mode", "query")
                }
            }
            val role = buildJsonObject {
                put("role_type", method); put("user_claim", "sub"); put("bound_audiences", strings(client))
                put("bound_claims_type", "string")
                put("bound_claims", buildJsonObject { put("azp", client); if (!oidc) put("typ", "Bearer") })
                if (oidc) put("allowed_redirect_uris", strings(NativeBaoCandidate.UI_CALLBACK, NativeBaoCandidate.CLI_CALLBACK))
                else {
                    put("bound_subject", requireNotNull(machineSubject)); put("clock_skew_leeway", -1)
                    put("expiration_leeway", -1); put("not_before_leeway", -1)
                }
                put("token_type", "service"); put("token_no_default_policy", true); put("token_policies", strings(SESSION))
                put("token_ttl", SESSION_SECONDS); put("token_explicit_max_ttl", SESSION_SECONDS)
            }
            return listOf(NativeBaoCandidate.SetupStep("sys/auth/$mount", buildJsonObject { put("type", method) }),
                NativeBaoCandidate.SetupStep("auth/$mount/config", config),
                NativeBaoCandidate.SetupStep("auth/$mount/role/$LOGIN_ROLE", role))
        }
        return listOf(
            NativeBaoCandidate.SetupStep("sys/mounts/${NativeBaoCandidate.KV}", buildJsonObject {
                put("type", "kv"); put("options", buildJsonObject { put("version", "2") }) }),
            NativeBaoCandidate.SetupStep("${NativeBaoCandidate.KV}/config", buildJsonObject { put("cas_required", true) }),
            NativeBaoCandidate.SetupStep("sys/policies/acl/$SESSION", policy(sessionRules)),
            NativeBaoCandidate.SetupStep("sys/policies/acl/$POLICY", policy(applicationRules)),
        ) + auth(true) + (machine?.let { auth(false, it.subject) } ?: emptyList())
    }

    /** Owner-verified issuer subject. Different subjects never share an entity across mounts. */
    class Principal private constructor(val issuer: String, val subject: String, expectedIssuer: String) {
        constructor(issuer: String, subject: String) : this(issuer, subject, NativeBaoCandidate.ISSUER)
        constructor(issuer: String, subject: String, routes: PortablePrivateRoutes) : this(issuer, subject, routes.issuer)
        init { require(issuer == expectedIssuer); uuid(subject) }
        override fun equals(other: Any?) = other is Principal && issuer == other.issuer && subject == other.subject
        override fun hashCode() = 31 * issuer.hashCode() + subject.hashCode()
        val entityName get() = "p0-keykeeper-" + ReleaseLocks.sha256("$issuer\u0000$subject".encodeToByteArray())
        val metadata get() = buildJsonObject { put("issuer", issuer); put("subject", subject) }
    }
    data class Mount(val path: String, val type: String, val accessorId: String) {
        init {
            require((path == NativeBaoCandidate.HUMAN_MOUNT && type == "oidc" ||
                path == NativeBaoCandidate.MACHINE_MOUNT && type == "jwt") && accessor.matches(accessorId))
        }
    }
    data class EntityReadback(val id: String, val name: String, val metadata: JsonObject,
        val policies: Set<String> = emptySet(), val disabled: Boolean = false) {
        fun requireOriginal(principal: Principal) {
            uuid(id); require(name == principal.entityName && metadata == principal.metadata && policies.isEmpty() && !disabled)
        }
    }
    data class AliasReadback(val id: String, val entityId: String, val name: String, val mountAccessor: String) {
        fun requireOriginal(entity: EntityReadback, principal: Principal, mount: Mount) {
            uuid(id); require(entityId == entity.id && name == principal.subject && mountAccessor == mount.accessorId)
        }
    }
    data class LinkedPrincipal(val principal: Principal, val entity: EntityReadback, val mount: Mount, val alias: AliasReadback) {
        init { entity.requireOriginal(principal); alias.requireOriginal(entity, principal, mount) }
    }
    fun entity(phase: FragmentPhase, principal: Principal): NativeBaoCandidate.SetupStep {
        require(phase == FragmentPhase.INSTALL)
        return NativeBaoCandidate.SetupStep("identity/entity/name/${principal.entityName}", buildJsonObject {
            put("name", principal.entityName); put("metadata", principal.metadata)
        })
    }
    fun alias(phase: FragmentPhase, principal: Principal, entity: EntityReadback,
        mount: Mount): NativeBaoCandidate.SetupStep {
        require(phase == FragmentPhase.INSTALL)
        entity.requireOriginal(principal)
        return NativeBaoCandidate.SetupStep("identity/entity-alias", buildJsonObject {
            put("name", principal.subject); put("canonical_id", entity.id); put("mount_accessor", mount.accessorId)
        })
    }
    /** Explicit administrative choice from read-back principal links, no class-based defaults. */
    fun assignment(phase: FragmentPhase, roster: List<LinkedPrincipal>, selected: Set<Principal>): NativeBaoCandidate.SetupStep {
        require(phase == FragmentPhase.INSTALL && roster.map { it.principal }.toSet().size == roster.size &&
            roster.map { it.entity.id }.toSet().size == roster.size && roster.map { it.alias.id }.toSet().size == roster.size &&
            roster.map { it.principal }.toSet().containsAll(selected))
        return NativeBaoCandidate.SetupStep("identity/group/name/$GROUP", buildJsonObject {
            put("name", GROUP); put("type", "internal"); put("policies", strings(POLICY));
            put("member_entity_ids", strings(*roster.filter { it.principal in selected }.map { it.entity.id }.sorted().toTypedArray()))
        })
    }
}
