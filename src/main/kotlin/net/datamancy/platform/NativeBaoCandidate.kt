package net.datamancy.platform

import java.util.UUID
import kotlinx.serialization.json.*

/** New, unadmitted source projection only. No HTTP, storage, issuance or actuation. */
internal object NativeBaoCandidate {
    const val RECIPE = "private-native-bao-v1"
    const val ORIGIN = "https://bao:8200"
    const val ISSUER = "https://auth.datamancy.net/realms/p0v3"
    const val UI = "$ORIGIN/ui/"
    const val HUMAN_MOUNT = "keykeeper-oidc"
    const val HUMAN_ROLE = "team-example"
    const val HUMAN_CLIENT = "keykeeper-bao-human"
    const val HUMAN_POLICY = "keykeeper-example-human"
    const val HUMAN_GROUP = "keepers-example"
    const val GROUP_CLAIM = "keykeeper_groups"
    const val UI_CALLBACK = "$UI" + "vault/auth/$HUMAN_MOUNT/oidc/callback"
    const val CLI_CALLBACK = "http://127.0.0.1:8250/oidc/callback"
    const val MACHINE_MOUNT = "keykeeper-jwt"
    const val MACHINE_ROLE = "automation-example"
    const val MACHINE_CLIENT = "keykeeper-bao-automation-example"
    const val MACHINE_POLICY = "keykeeper-example-machine"
    const val KV = "keykeeper-team-example"
    const val HUMAN_PATH = "demos/sample"
    const val MACHINE_PATH = "automation/example"
    const val LEGACY_ARTIFACT = "keykeeper-adapted"
    const val LEGACY_FRAGMENT = "private-keykeeper-bao-oidc"
    private val legacyClients = setOf("keykeeper-human", "keykeeper-agent", "keykeeper-introspection")
    private val sha = Regex("[a-f0-9]{64}")

    /** Explicitly reviewed human member; optional machine credential is distinct Keycloak client custody. */
    class IdentitySelection(val humanSubject: String, val machineClientSecret: String? = null) {
        init {
            requireUuid(humanSubject)
            require(machineClientSecret == null || sha.matches(machineClientSecret))
        }
    }

    private fun requireUuid(value: String) {
        require(runCatching { UUID.fromString(value).toString() }.getOrNull() == value &&
            value != "00000000-0000-0000-0000-000000000000")
    }

    fun manifest(reviewedR10: CanonicalSharedManifest): CanonicalSharedManifest {
        require(reviewedR10.revision == 10 && reviewedR10.fragments.count { it.id == LEGACY_FRAGMENT } == 1)
        val old = requireNotNull(reviewedR10.integratedReference)
        require(old.modules.flatMap { it.privateRoutes }.none {
            it.host == "keykeeper.datamancy.net" || it.process in setOf("keeper", "bao") || it.network == "keeper-web"
        }) { "Cannot inherit an external or legacy vault route into the native Bao candidate" }
        require(reviewedR10.extraBindings.single { it.id == "keykeeper" }.nativeDaemons == listOf("keeper"))
        return reviewedR10.copy(fragments = reviewedR10.fragments.filterNot { it.id == LEGACY_FRAGMENT },
            extraBindings = reviewedR10.extraBindings.filterNot { it.id == "keykeeper" },
            integratedReference = old.copy(wiring = old.wiring.filterNot {
                it.source == "keykeeper" || it.target == "keykeeper"
            }))
    }

    fun inventory(source: AcquiredInventory): AcquiredInventory {
        require(source.images.count { it.product == "openbao" } == 1)
        return source.copy(status = "native-bao-candidate-source-only",
            images = source.images.filterNot { it.product in setOf(LEGACY_ARTIFACT, "keykeeper") })
    }

    fun runtimeInputs(bao: Map<String, String>): Map<String, String> {
        val config = bao.getValue("bao.hcl")
        require(config.lineSequence().count { it == "ui = false" } == 1 &&
            "api_addr = \"$ORIGIN\"" in config && "tls_cert_file" in config)
        return bao + ("bao.hcl" to config.replaceFirst("ui = false", "ui = true"))
    }

    private fun strings(vararg items: String) = JsonArray(items.map(::JsonPrimitive))

    internal fun client(id: String, secret: String, machine: Boolean): JsonObject = buildJsonObject {
        require(sha.matches(secret))
        put("clientId", id); put("secret", secret); put("protocol", "openid-connect"); put("enabled", true)
        put("publicClient", false); put("clientAuthenticatorType", "client-secret")
        put("standardFlowEnabled", !machine); put("serviceAccountsEnabled", machine)
        put("implicitFlowEnabled", false); put("directAccessGrantsEnabled", false); put("fullScopeAllowed", false)
        put("redirectUris", if (machine) strings() else strings(UI_CALLBACK, CLI_CALLBACK))
        put("webOrigins", strings())
        put("attributes", buildJsonObject {
            put("oauth2.device.authorization.grant.enabled", "false")
            put("access.token.signed.response.alg", "RS256")
            if (machine) put("access.token.lifespan", "120") else {
                put("pkce.code.challenge.method", "S256"); put("id.token.signed.response.alg", "RS256")
            }
        })
        put("protocolMappers", buildJsonArray {
            add(buildJsonObject {
                put("protocol", "openid-connect")
                put("name", if (machine) "native-bao-audience" else GROUP_CLAIM)
                put("protocolMapper", if (machine) "oidc-audience-mapper" else "oidc-group-membership-mapper")
                put("config", buildJsonObject {
                    put("id.token.claim", (!machine).toString()); put("access.token.claim", machine.toString())
                    put("userinfo.token.claim", "false")
                    if (machine) put("included.custom.audience", id) else {
                        put("claim.name", GROUP_CLAIM); put("full.path", "true")
                    }
                })
            })
        })
    }

    /** Fresh Realm import only; do not ever run for RESTORE. Leaves all existing users, other
     * clients (including managed-lane and restore clients) and their original memberships intact. */
    fun addFreshRealmSource(realm: JsonObject, selection: IdentitySelection, oidcSecret: String): JsonObject {
        require(realm["realm"] == JsonPrimitive("p0v3") && oidcSecret != selection.machineClientSecret)
        val (clients, groups, users) = listOf("clients", "groups", "users").map { realm.getValue(it).jsonArray }
        require(clients.none { it.jsonObject["clientId"]?.jsonPrimitive?.content in legacyClients +
            setOf(HUMAN_CLIENT, MACHINE_CLIENT) || it.jsonObject["secret"] == JsonPrimitive(oidcSecret) ||
            (selection.machineClientSecret != null && it.jsonObject["secret"] == JsonPrimitive(selection.machineClientSecret)) })
        require(groups.none { it.jsonObject["name"] == JsonPrimitive(HUMAN_GROUP) })
        val selected = users.single { it.jsonObject["id"] == JsonPrimitive(selection.humanSubject) }.jsonObject
        require(selected["serviceAccountClientId"] == null && selected["enabled"] == JsonPrimitive(true))
        require(users.none { user -> user.jsonObject["groups"]?.jsonArray.orEmpty().any {
            it == JsonPrimitive(HUMAN_GROUP) || it == JsonPrimitive("/$HUMAN_GROUP")
        } })
        val proposed = listOfNotNull(client(HUMAN_CLIENT, oidcSecret, false),
            selection.machineClientSecret?.let { client(MACHINE_CLIENT, it, true) })
        return JsonObject(realm + mapOf(
            "clients" to JsonArray(clients + proposed),
            "groups" to JsonArray(groups + buildJsonObject { put("name", HUMAN_GROUP) }),
            "users" to JsonArray(users.map { user -> if (user != selected) user else
                JsonObject(selected + ("groups" to JsonArray(selected["groups"]?.jsonArray.orEmpty() +
                    JsonPrimitive("/$HUMAN_GROUP")))) }),
        ))
    }

    /** Consume only owner-verified original Keycloak service-account readback, never a guessed ID. */
    data class MachineReadback(val issuer: String, val clientId: String, val subject: String,
        val serviceAccountClientId: String, val enabled: Boolean) {
        fun validate(routes: PortablePrivateRoutes? = null) {
            require(issuer == (routes?.issuer ?: ISSUER) && clientId == MACHINE_CLIENT && serviceAccountClientId == MACHINE_CLIENT && enabled)
            requireUuid(subject)
        }
    }

    // Details kept private by default; toString never serializes administrative request data.
    class SetupStep(val path: String, val payload: JsonObject) {
        override fun toString() = "SetupStep($path)"
    }

    private fun policy(rules: Map<String, List<String>>) = buildJsonObject {
        put("policy", rules.entries.joinToString("\n", postfix = "\n") { (path, caps) ->
            "path \"$path\" { capabilities = ${JsonArray(caps.map(::JsonPrimitive))} }"
        })
    }

    private val humanRules = linkedMapOf(
        "$KV/data/*" to listOf("create", "read", "update"),
        "$KV/metadata" to listOf("list"), "$KV/metadata/*" to listOf("list", "read"),
        "sys/capabilities-self" to listOf("update"), "auth/token/lookup-self" to listOf("read"),
        "auth/token/revoke-self" to listOf("update"))
    private val machineRules = linkedMapOf("$KV/data/$MACHINE_PATH" to listOf("read"),
        "auth/token/revoke-self" to listOf("update"))

    /** Ordered fresh setup POSTs after original initialization/unseal. Future operator must
     * verify each write/readback before retiring the bootstrap root. Not an executor or token grant. */
    fun originalSetup(phase: FragmentPhase, originalRealm: JsonObject, issuerCa: String,
        machine: MachineReadback? = null): List<SetupStep> {
        require(phase == FragmentPhase.INSTALL && originalRealm["realm"] == JsonPrimitive("p0v3"))
        require(issuerCa.startsWith("-----BEGIN CERTIFICATE-----\n") &&
            issuerCa.trimEnd().endsWith("-----END CERTIFICATE-----") && issuerCa.length <= 65536)
        val clients = originalRealm.getValue("clients").jsonArray.map { it.jsonObject }
        val human = clients.single { it["clientId"] == JsonPrimitive(HUMAN_CLIENT) }
        val oidcSecret = human.getValue("secret").jsonPrimitive.content
        require(human == client(HUMAN_CLIENT, oidcSecret, false) &&
            clients.none { it["clientId"]?.jsonPrimitive?.content in legacyClients })
        val machineClient = clients.singleOrNull { it["clientId"] == JsonPrimitive(MACHINE_CLIENT) }
        require(clients.count { it["clientId"] == JsonPrimitive(MACHINE_CLIENT) } <= 1)
        require(machineClient == null || machineClient == client(MACHINE_CLIENT,
            machineClient.getValue("secret").jsonPrimitive.content, true))
        require((machineClient == null) == (machine == null))
        machine?.validate()
        require(machine == null || originalRealm.getValue("users").jsonArray.none {
            it.jsonObject["id"] == JsonPrimitive(machine.subject)
        }) { "Machine subject must be the separately read native service account" }
        fun authConfig(oidc: Boolean) = buildJsonObject {
            put("oidc_discovery_url", ISSUER); put("bound_issuer", ISSUER)
            put("oidc_discovery_ca_pem", issuerCa); put("jwt_supported_algs", strings("RS256"))
            if (oidc) {
                put("oidc_client_id", HUMAN_CLIENT); put("oidc_client_secret", oidcSecret)
                put("oidc_response_types", strings("code")); put("oidc_response_mode", "query")
            }
        }
        fun role(machine: MachineReadback?) = buildJsonObject {
            val id = if (machine == null) HUMAN_CLIENT else MACHINE_CLIENT
            put("role_type", if (machine == null) "oidc" else "jwt"); put("user_claim", "sub")
            put("bound_audiences", strings(id)); put("bound_claims_type", "string")
            put("bound_claims", buildJsonObject {
                put("azp", id)
                if (machine == null) put(GROUP_CLAIM, "/$HUMAN_GROUP") else put("typ", "Bearer")
            })
            if (machine == null) put("allowed_redirect_uris", strings(UI_CALLBACK, CLI_CALLBACK)) else {
                put("bound_subject", machine.subject); put("clock_skew_leeway", -1)
                put("expiration_leeway", -1); put("not_before_leeway", -1)
            }
            put("token_type", "service"); put("token_no_default_policy", true)
            put("token_policies", strings(if (machine == null) HUMAN_POLICY else MACHINE_POLICY))
            val ttl = if (machine == null) "15m" else "5m"
            put("token_ttl", ttl); put("token_explicit_max_ttl", ttl)
        }
        return listOf(
            SetupStep("sys/mounts/$KV", buildJsonObject { put("type", "kv"); put("options", buildJsonObject { put("version", "2") }) }),
            SetupStep("$KV/config", buildJsonObject { put("cas_required", true) }),
            SetupStep("sys/policies/acl/$HUMAN_POLICY", policy(humanRules)),
            SetupStep("sys/auth/$HUMAN_MOUNT", buildJsonObject { put("type", "oidc") }),
            SetupStep("auth/$HUMAN_MOUNT/config", authConfig(true)),
            SetupStep("auth/$HUMAN_MOUNT/role/$HUMAN_ROLE", role(null)),
        ) + if (machine == null) emptyList() else listOf(
            SetupStep("sys/policies/acl/$MACHINE_POLICY", policy(machineRules)),
            SetupStep("sys/auth/$MACHINE_MOUNT", buildJsonObject { put("type", "jwt") }),
            SetupStep("auth/$MACHINE_MOUNT/config", authConfig(false)),
            SetupStep("auth/$MACHINE_MOUNT/role/$MACHINE_ROLE", role(machine)),
        )
    }

    /** Non-secret binding to verified owner-local evidence; no token or key/share in the interface.
     * An independent target verifier must confirm these pins and the actual restore before login. */
    data class RestoreInputs(val originalGeneration: String, val targetGeneration: String,
        val originalBundleSha256: String, val backupReceiptSha256: String, val raftSha256: String,
        val keycloakStateSha256: String, val encryptedOriginalInitSha256: String, val originalInitSha256: String) {
        init {
            require(originalGeneration != targetGeneration && listOf(originalGeneration, targetGeneration).all {
                it.matches(Regex("q-[a-f0-9]{12}"))
            })
            require(listOf(originalBundleSha256, backupReceiptSha256, raftSha256, keycloakStateSha256,
                encryptedOriginalInitSha256, originalInitSha256).all(sha::matches))
        }
    }

    data class OriginalValue(val logicalPath: String, val version: Int, val protectedValueSha256: String) {
        init {
            require(logicalPath in setOf(HUMAN_PATH, MACHINE_PATH) && version > 0 && sha.matches(protectedValueSha256))
        }
    }

    /** Expected readback only. RESTORE has no setup/write, proves original state with fresh caller
     * logins and explicit authorization/denial. No inferred native success/offsite acknowledgement. */
    data class RestoreContract(val inputs: RestoreInputs, val original: OriginalValue, val subject: String,
        val machine: MachineReadback? = null, val machineOriginal: OriginalValue? = null) {
        init {
            requireUuid(subject)
            require(original.logicalPath == HUMAN_PATH && (machine == null) == (machineOriginal == null))
            machine?.validate()
            require(machine == null || machine.subject != subject && machineOriginal?.logicalPath == MACHINE_PATH)
        }
        val dataPath get() = "$KV/data/${original.logicalPath}"
        val humanPolicy get() = HUMAN_POLICY
        val machineReadPath get() = machine?.let { "$KV/data/$MACHINE_PATH" }
        val denyPaths get() = setOf("keykeeper/data/legacy", "$KV/destroy/${original.logicalPath}", "sys/policies/acl")
        val restoreWrites: List<SetupStep> get() = emptyList()

        /** Compare independently collected target observations. This does not authenticate receipt
         * producers, derive a token, issue denies as writes, or prove network/restore isolation. */
        fun requireReadback(observed: RestoreReadback) {
            require(observed.inputs == inputs && observed.decryptedOriginalInitSha256 == inputs.originalInitSha256)
            requireUuid(observed.outsiderSubject)
            require(observed.human == CallerReadback(subject, HUMAN_MOUNT, HUMAN_ROLE, setOf(HUMAN_POLICY), original) &&
                observed.outsiderSubject !in setOf(subject, machine?.subject) &&
                observed.outsiderLoginStatus in setOf(400, 403) && observed.humanDeniedCapabilities == denyPaths)
            val machineExpected = machine?.let { CallerReadback(it.subject, MACHINE_MOUNT, MACHINE_ROLE,
                setOf(MACHINE_POLICY), requireNotNull(machineOriginal)) }
            require(observed.machine == machineExpected)
            require(observed.machineDeniedCapabilities == if (machineExpected == null) emptySet() else setOf(
                "list:$KV/metadata/", "update:$KV/data/$MACHINE_PATH", "read:$KV/data/$HUMAN_PATH"))
        }
    }

    /** No tokens, raw values, unseal shares, recovery/root credentials or offsite claims. */
    data class CallerReadback(val subject: String, val authMount: String, val role: String,
        val effectivePolicies: Set<String>, val value: OriginalValue)

    data class RestoreReadback(val inputs: RestoreInputs, val decryptedOriginalInitSha256: String,
        val human: CallerReadback, val outsiderSubject: String, val outsiderLoginStatus: Int,
        val humanDeniedCapabilities: Set<String>,
        val machine: CallerReadback? = null, val machineDeniedCapabilities: Set<String> = emptySet())
}
