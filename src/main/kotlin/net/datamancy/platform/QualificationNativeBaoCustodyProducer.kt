package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.UUID
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import net.datamancy.platform.QualificationNativeBaoCaseInputs as Inputs

/** Projects owner-captured, redacted native exchanges into the fixed case custody slot.
 * Transport and enrolled credential delivery are independent owner inputs; the retained owner
 * selects audit witnesses directly from the mounted non-raw file device.
 * Neither the runner nor a proposed context can select paths, issue leases, or attest audit events. */
internal object QualificationNativeBaoCustodyProducer {
    const val captureField = "nativeBaoCustodyCaptureSha256"
    private val json = Json { encodeDefaults = true }
    private val hash = Regex("[a-f0-9]{64}")
    private val account = Regex("[A-Za-z0-9_.@-]{1,128}")
    private val accessor = Regex("[A-Za-z0-9_-]{8,128}")
    private const val observer = "qualification-bao-authorization-observer"
    private const val cliObserver = "qualification-bao-keykeeper-observer"
    private const val operator = "qualification-bao-membership-operator"
    private const val role = NativeBaoPrincipalCandidate.LOGIN_ROLE
    private const val session = NativeBaoPrincipalCandidate.SESSION
    private const val policy = NativeBaoPrincipalCandidate.POLICY
    private const val oidc = NativeBaoCandidate.HUMAN_MOUNT
    private const val jwt = NativeBaoCandidate.MACHINE_MOUNT

    @Serializable data class Actor(val subject: String, val username: String? = null)
    /** This is an acquisition descriptor, NOT the resulting custody or audit evidence.
     * Capture bytes are owner-only and projected from native responses, never runner output. */
    @Serializable data class Capture(val schemaVersion: Int = 2, val generation: String, val bundleSha256: String,
        val runtimeFingerprint: String, val phase: String, val caseKey: String, val bindingSha256: String,
        val baoStartSha256: String, val baoLeafSha256: String, val setupObservedSha256: String,
        val clusterId: String, val primary: Actor, val peer: Actor, val keycloakLeafSha256: String?,
        val files: Map<String, String>, val responsesSha256: String,
        val originalAdmissionSha256: String? = null)

    /** Each successful exchange keeps the native response request_id and only the data fields
     * consumed below. No authorization headers, tokens, login request bodies or OTPs. */
    @Serializable data class Exchange(val method: String, val path: String, val credential: String?,
        val status: Int, val response: JsonObject)

    private fun uuid(value: String) = value.also {
        require(runCatching { UUID.fromString(it).toString() }.getOrNull() == it &&
            it != "00000000-0000-0000-0000-000000000000") { "Invalid native Bao identity or request identifier" }
    }
    private fun text(o: JsonObject, key: String) = o.getValue(key).jsonPrimitive.content
    private fun strings(o: JsonObject, key: String): List<String> = when (val v = o[key]) {
        null, JsonNull -> emptyList()
        else -> v.jsonArray.map { it.jsonPrimitive.content }
    }
    private fun pinned(file: Path, sha: String, limit: Int): ByteArray {
        require(hash.matches(sha)) { "Invalid Bao owner acquisition pin" }
        return ReleasePrivateFiles.read(file, limit).also { raw ->
            if (ReleaseLocks.sha256(raw) != sha) { raw.fill(0); error("Bao owner acquisition pin changed") }
        }
    }
    private inline fun <reified T> decode(raw: ByteArray): T = try {
        json.decodeFromString<T>(raw.decodeToString(throwOnInvalidSequence = true))
    } catch (_: Exception) { error("Malformed native Bao owner acquisition") }
    private fun <T> consume(raw: ByteArray, use: (ByteArray) -> T): T = try { use(raw) } finally { raw.fill(0) }

    private class Native(private val replies: List<Exchange>) {
        private val used = mutableSetOf<Exchange>()
        fun reply(method: String, path: String, credential: String?, status: Int = 200): JsonObject {
            val r = replies.single { it.method == method && it.path == path && it.credential == credential }
            require(r.status == status && used.add(r)) { "Missing or reused native Bao exchange" }
            return r.response
        }
        fun data(path: String, credential: String = "observer") = reply("GET", path, credential).getValue("data").jsonObject
        fun complete() = require(used.size == replies.size) { "Foreign native exchanges in the Bao acquisition" }
    }

    private val rule = Regex("""\s*path\s+"([A-Za-z0-9_/*-]+)"\s*\{\s*capabilities\s*=\s*(\[\s*"[a-z]+"(?:\s*,\s*"[a-z]+")*\s*\])\s*\}""")
    private fun rules(text: String): Map<String, Set<String>> {
        require(text.length <= 8192)
        val clean = text.lineSequence().filterNot { it.trimStart().startsWith('#') }.joinToString("\n")
        val paths = linkedMapOf<String, Set<String>>()
        var pos = 0
        while (clean.substring(pos).isNotBlank()) {
            val hit = requireNotNull(rule.matchAt(clean, pos)) { "Unrecognized Bao ACL rule" }
            val caps = decode<List<String>>(hit.groupValues[2].encodeToByteArray())
            require(caps.distinct().size == caps.size && paths.put(hit.groupValues[1], caps.toSet()) == null)
            pos = hit.range.last + 1
        }
        return paths
    }

    private fun roleReadback(native: Native, mount: String, machine: Boolean, subject: String?) {
        val method = if (machine) "jwt" else "oidc"
        val client = if (machine) NativeBaoCandidate.MACHINE_CLIENT else NativeBaoCandidate.HUMAN_CLIENT
        val config = native.data("auth/$mount/config")
        val doc = native.data("auth/$mount/role/$role")
        require(config["bound_issuer"] == JsonPrimitive(NativeBaoCandidate.ISSUER) && config["oidc_discovery_url"] == config["bound_issuer"] &&
            strings(config, "jwt_supported_algs") == listOf("RS256") && config["default_role"] in listOf(null, JsonNull, JsonPrimitive("")) &&
            (config["oidc_client_id"] ?: JsonPrimitive("")) == JsonPrimitive(if (machine) "" else client) &&
            doc["role_type"] == JsonPrimitive(method) && doc["user_claim"] == JsonPrimitive("sub") &&
            strings(doc, "bound_audiences") == listOf(client) && doc["bound_claims_type"] == JsonPrimitive("string") &&
            doc["bound_claims"] == buildJsonObject { put("azp", client); if (machine) put("typ", "Bearer") } &&
            strings(doc, "token_policies") == listOf(session) && doc["token_type"] == JsonPrimitive("service") &&
            doc["token_no_default_policy"] == JsonPrimitive(true) && doc["token_ttl"] == JsonPrimitive(300) &&
            doc["token_explicit_max_ttl"] == JsonPrimitive(300) &&
            listOf("token_period", "token_num_uses").all { doc[it] in listOf(null, JsonPrimitive(0)) } &&
            doc["verbose_oidc_logging"] in listOf(null, JsonPrimitive(false)) && strings(doc, "token_bound_cidrs").isEmpty() &&
            doc["groups_claim"] in listOf(null, JsonNull, JsonPrimitive("")) &&
            (doc["bound_subject"] ?: JsonPrimitive("")) == JsonPrimitive(subject.orEmpty())) { "Wrong Bao role/authentication readback" }
        if (machine) require(listOf("clock_skew_leeway", "expiration_leeway", "not_before_leeway").all { doc[it] == JsonPrimitive(-1) })
        else require(strings(config, "oidc_response_types") == listOf("code") && config["oidc_response_mode"] == JsonPrimitive("query") &&
            strings(doc, "allowed_redirect_uris").sorted() == listOf(NativeBaoCandidate.CLI_CALLBACK, NativeBaoCandidate.UI_CALLBACK).sorted())
    }

    private fun lease(native: Native, slot: String, expected: String) {
        val data = native.data("auth/token/lookup-self", slot)
        require(strings(data, "policies") == listOf(expected) && strings(data, "token_policies") == listOf(expected) &&
            strings(data, "identity_policies").isEmpty() && data["external_namespace_policies"] in listOf(null, JsonNull, JsonObject(emptyMap())) &&
            data["type"] == JsonPrimitive("service") && data["ttl"]?.jsonPrimitive?.intOrNull in 1..900 &&
            data["renewable"] == JsonPrimitive(false) && data["orphan"] == JsonPrimitive(true)) { "Required scoped Bao lease absent or too broad" }
    }

    private fun correlate(raw: ByteArray, requests: Map<String, Triple<String, String, String?>>) {
        val events = raw.decodeToString(throwOnInvalidSequence = true).lineSequence().filter { it.isNotBlank() }.map {
            require(it.length <= 65536)
            decode<JsonObject>(it.encodeToByteArray())
        }.toList()
        // Audit witness is the selected non-raw sink's request/response pair, not an adapter log.
        for ((id, expected) in requests) {
            val rows = events.filter { (it["request"] as? JsonObject)?.get("id") == JsonPrimitive(id) }
            require(rows.size == 2 && rows.map { text(it, "type") }.toSet() == setOf("request", "response")) {
                "Missing or ambiguous native Bao audit correlation"
            }
            require(rows.all {
                val r = it.getValue("request").jsonObject
                r["path"] == JsonPrimitive(expected.first) && r["operation"] == JsonPrimitive(expected.second) &&
                    it["error"] in listOf(null, JsonNull, JsonPrimitive(""))
            }) { "Native Bao audit request scope differs" }
            if (expected.third != null) {
                val response = rows.single { it["type"] == JsonPrimitive("response") }
                require(response.getValue("response").jsonObject.getValue("auth").jsonObject["entity_id"] == JsonPrimitive(expected.third)) {
                    "Native Bao audit response actor differs"
                }
            }
        }
        require(events.size == 2 * requests.size) { "Foreign entries in native Bao audit selection" }
    }

    /** Production CASE_PREPARE boundary after the retained controller authenticates the
     * phase binding, exact current start and original INSTALL result/oracle. */
    fun prepareCase(owner: Inputs.OwnerInput, root: Path, case: Path, key: String, selection: Inputs.Selection?,
        original: JsonObject, proposed: JsonObject, bindingSha256: String, baoStartSha256: String,
        setup: BaoPrincipalSetupResult, recovery: Inputs.Recovery?, browser: Path,
        auditSource: (Map<String, Triple<String, String, String?>>) -> ByteArray): JsonObject {
        val parity = key == Inputs.parityKey
        require(case.fileName.toString() == key && if (parity) selection == null else selection?.key == key && !selection.web)
        val sourceKeys = if (recovery == null) emptySet() else setOf("sourceInvocation", "sourceObservation")
        require(proposed.keys == original.keys + sourceKeys && proposed[captureField] == original[captureField])
        val produced = produce(owner, root, key, original, bindingSha256, baoStartSha256, setup, recovery, auditSource)
        val scoped = Inputs.admit(owner, root, key, produced, setup)
        val projected = JsonObject(scoped + proposed.filterKeys { it in sourceKeys })
        return if (parity) Inputs.projectParity(owner, root, case, scoped, projected, recovery, browser)
            else Inputs.project(requireNotNull(selection), owner, root, case, scoped, projected, recovery, browser)
    }

    private fun produce(owner: Inputs.OwnerInput, root: Path, key: String, original: JsonObject, bindingSha256: String,
        baoStartSha256: String, setup: BaoPrincipalSetupResult, recovery: Inputs.Recovery?,
        auditSource: (Map<String, Triple<String, String, String?>>) -> ByteArray): JsonObject {
        val parity = key == Inputs.parityKey
        require(parity || key == "keykeeper--workflow--headless--native")
        require(original.keys == setOf(captureField)) { "Exact protected native Bao acquisition pin required" }
        val slot = root.resolve("qualification-native-bao").resolve(key)
        val capturePin = text(original, captureField)
        val capture = consume(pinned(slot.resolve("custody.capture.json"), capturePin, 8192)) { decode<Capture>(it) }
        val restore = owner.phase == "RESTORE"
        require(owner.phase in setOf("INSTALL", "RESTORE") && restore == (recovery != null) && root.fileName.toString() == owner.generation &&
            capture.schemaVersion == 2 && capture.generation == owner.generation && capture.bundleSha256 == owner.bundleSha256 &&
            capture.runtimeFingerprint == owner.runtimeFingerprint && capture.phase == owner.phase && capture.caseKey == key &&
            hash.matches(bindingSha256) && capture.bindingSha256 == bindingSha256 && hash.matches(baoStartSha256) &&
            capture.baoStartSha256 == baoStartSha256 && capture.baoLeafSha256 == owner.leafSha256 &&
            capture.setupObservedSha256 == setup.observedSha256 &&
            capture.clusterId.matches(Regex("[a-zA-Z0-9_-]{8,128}")) && (capture.originalAdmissionSha256 != null) == restore &&
            uuid(capture.primary.subject) != uuid(capture.peer.subject) && capture.primary.username?.matches(account) == true &&
            (if (parity) capture.peer.username == null && capture.keycloakLeafSha256?.matches(hash) == true
             else capture.peer.username?.matches(account) == true && !capture.primary.username.equals(capture.peer.username, true) && capture.keycloakLeafSha256 == null))
        if (!restore) require(setup.target.generation == owner.generation && setup.target.bundleSha256 == owner.bundleSha256 &&
            setup.target.runtimeFingerprint == owner.runtimeFingerprint && setup.target.startSha256 == baoStartSha256 &&
            setup.target.leafSha256 == owner.leafSha256)
        val loginFiles = if (parity) setOf("oidc.password", "oidc.totp.json", "jwt.client-secret", "control.client-secret", "keycloak-ca.pem")
            else setOf("member.password", "member.totp.json", "outsider.password", "outsider.totp.json", "bao")
        val needsOperator = parity && !restore
        val files = capture.files
        require(files.keys == loginFiles + setOf("observer.token", "chromium") + if (needsOperator) setOf("assignment.token") else emptySet()) {
            "Missing scoped fixture credential or forbidden operator authority"
        }
        val sensitive = files.filterKeys { it !in setOf("keycloak-ca.pem", "chromium", "bao") }
        require(sensitive.values.toSet().size == sensitive.size && files.values.all(hash::matches))
        require(needsOperator || Files.notExists(slot.resolve("assignment.token"), NOFOLLOW_LINKS)) { "Unexpected membership writer in Bao fixture slot" }
        for ((name, sha) in files) if (name !in setOf("chromium", "bao")) {
            consume(pinned(slot.resolve(name), sha, if (name == "keycloak-ca.pem") 65536 else 8192)) { Unit }
        }
        if (parity) require(files.getValue("keycloak-ca.pem") == setup.issuerCaSha256)
        val native = Native(consume(pinned(slot.resolve("custody.responses.json"), capture.responsesSha256, 262144)) { decode<List<Exchange>>(it) })
        val health = native.reply("GET", "sys/seal-status", null)
        require(health["initialized"] == JsonPrimitive(true) && health["sealed"] == JsonPrimitive(false) &&
            health["type"] == JsonPrimitive("shamir") && health["cluster_id"] == JsonPrimitive(capture.clusterId))
        val observerPolicy = if (parity) observer else cliObserver
        lease(native, "observer", observerPolicy)
        val groupId = uuid(setup.appGroupId)
        if (needsOperator) lease(native, "operator", operator)
        val mounts = native.data("sys/auth")
        fun mount(name: String, type: String) = mounts.getValue("$name/").jsonObject.let {
            require(it["type"] == JsonPrimitive(type)); text(it, "accessor").also { value -> require(accessor.matches(value)) }
        }
        val humanAccessor = mount(oidc, "oidc")
        val peerAccessor = if (parity) mount(jwt, "jwt").also { require(it != humanAccessor) } else humanAccessor
        roleReadback(native, oidc, false, null)
        if (parity) roleReadback(native, jwt, true, capture.peer.subject)
        val groupPath = "identity/group/id/$groupId"
        val groupReply = native.reply("GET", groupPath, "observer")
        val group = groupReply.getValue("data").jsonObject
        val groupRequest = uuid(text(groupReply, "request_id"))
        val members = strings(group, "member_entity_ids").map(::uuid)
        require(group["id"] == JsonPrimitive(groupId) && group["type"] == JsonPrimitive("internal") &&
            group["name"] == JsonPrimitive(NativeBaoPrincipalCandidate.GROUP) && strings(group, "policies") == listOf(policy) &&
            strings(group, "member_group_ids").isEmpty() && strings(group, "parent_group_ids").isEmpty() &&
            group["alias"] in listOf(null, JsonNull, JsonObject(emptyMap())) && members.distinct().size == members.size)
        val auditRequests = linkedMapOf(groupRequest to Triple(groupPath, "read", null as String?))
        fun login(a: Actor, slotName: String, machine: Boolean, mountAccessor: String, assigned: Boolean): Inputs.LoginEvidence {
            val path = if (machine) "auth/$jwt/login" else "auth/$oidc/oidc/callback"
            // credential is a capture-side correlation label, not a Bao token/header.
            val reply = native.reply(if (machine) "POST" else "GET", path, slotName)
            val auth = reply.getValue("auth").jsonObject
            require(auth.keys == setOf("entity_id", "metadata", "token_policies", "identity_policies", "lease_duration") &&
                auth["metadata"]?.jsonObject?.get("role") == JsonPrimitive(role) && strings(auth, "token_policies") == listOf(session) &&
                strings(auth, "identity_policies") == if (assigned) listOf(policy) else emptyList<String>())
            require(auth["lease_duration"]?.jsonPrimitive?.intOrNull in 1..NativeBaoPrincipalCandidate.SESSION_SECONDS)
            val entity = uuid(text(auth, "entity_id"))
            require((entity in members) == assigned && entity != groupId)
            val doc = native.data("identity/entity/id/$entity")
            val principal = NativeBaoPrincipalCandidate.Principal(NativeBaoCandidate.ISSUER, a.subject)
            val expectedGroups = if (assigned) listOf(groupId) else emptyList()
            require(doc["id"] == JsonPrimitive(entity) && doc["name"] == JsonPrimitive(principal.entityName) && doc["metadata"] == principal.metadata &&
                doc["disabled"] == JsonPrimitive(false) && strings(doc, "policies").isEmpty() && strings(doc,"group_ids") == expectedGroups &&
                strings(doc,"direct_group_ids") == expectedGroups && strings(doc,"inherited_group_ids").isEmpty() && strings(doc,"merged_entity_ids").isEmpty())
            val alias = doc.getValue("aliases").jsonArray.single().jsonObject
            require(alias["canonical_id"] == JsonPrimitive(entity) && alias["name"] == JsonPrimitive(a.subject) &&
                alias["mount_accessor"] == JsonPrimitive(mountAccessor) && strings(alias,"merged_from_canonical_ids").isEmpty())
            val request = uuid(text(reply, "request_id"))
            require(auditRequests.put(request, Triple(path, if (machine) "update" else "read", entity)) == null)
            return Inputs.LoginEvidence(request, Inputs.PrincipalReadback(a.subject, entity, uuid(text(alias,"id")), mountAccessor))
        }
        val primary = login(capture.primary, "primary", false, humanAccessor, true)
        val peer = login(capture.peer, "peer", parity, peerAccessor, parity)
        val actors = listOf(primary.actor, peer.actor)
        require(primary.actor.entityId != peer.actor.entityId && primary.actor.aliasId != peer.actor.aliasId)
        if (parity) require(members.toSet() == actors.map { it.entityId }.toSet())
        fun acl(name: String) = text(native.data("sys/policies/acl/$name"), "policy")
        val aclPaths = setOf("auth/token/lookup-self", "sys/auth", groupPath, "auth/$oidc/config", "auth/$oidc/role/$role") +
            actors.map { "identity/entity/id/${it.entityId}" } +
            (listOf(observerPolicy, session, policy) + if (parity) listOf(operator) else emptyList()).map { "sys/policies/acl/$it" } +
            if (parity) setOf("auth/$jwt/config", "auth/$jwt/role/$role") else emptySet()
        require(rules(acl(observerPolicy)) == aclPaths.associateWith { setOf("read") }) { "Observer ACL is not exact read-only" }
        require(rules(acl(session)) == mapOf("auth/token/lookup-self" to setOf("read"),
            "auth/token/revoke-self" to setOf("update"), "sys/capabilities-self" to setOf("update")))
        val kv = NativeBaoCandidate.KV
        require(rules(acl(policy)) == mapOf("$kv/data/*" to setOf("create", "read", "update"),
            "$kv/metadata" to setOf("list"), "$kv/metadata/*" to setOf("list", "read")))
        if (parity) require(acl(operator).filterNot(Char::isWhitespace) == ("""
            path "auth/token/lookup-self" { capabilities = ["read"] }
            path "$groupPath" { capabilities = ["update"] required_parameters = ["member_entity_ids"] allowed_parameters = { "member_entity_ids" = [] } }
            """).filterNot(Char::isWhitespace)) { "Membership writer ACL is not exact" }
        native.complete()
        consume(auditSource(auditRequests)) { correlate(it, auditRequests) }
        if (recovery != null) {
            val snapshot = recovery.snapshot
            val oracle = recovery.originalOracle
            require(snapshot.generation == setup.target.generation && snapshot.bundleSha256 == setup.target.bundleSha256 &&
                oracle["generationId"] == JsonPrimitive(snapshot.generation) && oracle["sourceBundleSha256"] == JsonPrimitive(snapshot.bundleSha256) &&
                oracle["clusterId"] == JsonPrimitive(capture.clusterId)) { "RESTORE is not the original captured Bao cluster" }
            val originalSlot = root.parent.resolve(snapshot.generation).resolve("qualification-native-bao").resolve(key)
            val old = consume(pinned(originalSlot.resolve("principal-admission.result.json"), requireNotNull(capture.originalAdmissionSha256), 8192)) {
                decode<Inputs.Admission>(it)
            }
            require(old.schemaVersion == 2 && old.recipe == NativeBaoPrincipalCandidate.RECIPE && old.evidenceKey == key && old.phase == "INSTALL" &&
                old.generation == snapshot.generation && old.bundleSha256 == snapshot.bundleSha256 && old.runtimeFingerprint == setup.target.runtimeFingerprint &&
                old.originalSetupObservedSha256 == setup.observedSha256 && old.groupId == groupId && old.oidc == primary.actor &&
                (if (parity) old.jwt == peer.actor && old.outsider == null && oracle["groupId"] == JsonPrimitive(groupId) &&
                    oracle["oidcEntityId"] == JsonPrimitive(primary.actor.entityId) && oracle["jwtEntityId"] == JsonPrimitive(peer.actor.entityId)
                 else old.outsider == peer.actor && old.jwt == null)) { "RESTORE original Bao actor linkage changed" }
            val oldAuth = consume(pinned(originalSlot.resolve("authentication.readback.json"), old.authenticationSha256, 65536)) {
                decode<Inputs.AuthenticationEvidence>(it)
            }
            val oldGrant = consume(pinned(originalSlot.resolve("role-grant.readback.json"), old.roleGrantSha256, 65536)) {
                decode<Inputs.GrantEvidence>(it)
            }
            require(oldAuth.logins.map { it.actor } == actors && oldAuth.logins.none { it.requestId in auditRequests } &&
                oldGrant.requestId !in auditRequests && oldGrant.groupId == groupId && oldGrant.policy == policy &&
                oldGrant.memberEntityIds.toSet() == members.toSet()) { "RESTORE native grant changed or original observations were replayed" }
        }
        fun sha(name: String) = files.getValue(name)
        fun caller(a: Actor, entity: String, stem: String) = Inputs.Caller(a.subject, entity, requireNotNull(a.username), sha("$stem.password"), sha("$stem.totp.json"))
        val custodyFile = if (parity) "parity-custody.result.json" else "caller-custody.result.json"
        val custody = if (parity) json.encodeToString(Inputs.ParityCustody(2, NativeBaoPrincipalCandidate.RECIPE, Inputs.parityProfile,
            owner.generation, owner.bundleSha256, owner.runtimeFingerprint, owner.phase, groupId,
            caller(capture.primary, primary.actor.entityId, "oidc"), Inputs.JwtCaller(capture.peer.subject, peer.actor.entityId, sha("jwt.client-secret")),
            sha("control.client-secret"), sha("observer.token"), files["assignment.token"], sha("keycloak-ca.pem"),
            requireNotNull(capture.keycloakLeafSha256), sha("chromium"))) else json.encodeToString(Inputs.Custody(2, NativeBaoPrincipalCandidate.RECIPE,
            owner.generation, owner.bundleSha256, owner.runtimeFingerprint, owner.phase, key, NativeBaoCandidate.ISSUER,
            NativeBaoCandidate.HUMAN_CLIENT, oidc, role, NativeBaoPrincipalCandidate.GROUP, groupId,
            caller(capture.primary, primary.actor.entityId, "member"), caller(capture.peer, peer.actor.entityId, "outsider"),
            sha("observer.token"), sha("chromium"), sha("bao")))
        val auth = Inputs.AuthenticationEvidence(NativeBaoCandidate.ISSUER, role, session, NativeBaoPrincipalCandidate.SESSION_SECONDS, listOf(primary,peer))
        // Create-new: a partial output is never adopted as an acknowledged observation.
        fun save(name: String, content: String): String {
            val bytes = content.encodeToByteArray()
            ReleasePrivateFiles.save(slot.resolve(name), bytes)
            return ReleaseLocks.sha256(bytes)
        }
        require(listOf(custodyFile,"authentication.readback.json","role-grant.readback.json","native-audit.readback.json",
            "principal-admission.result.json").all { Files.notExists(slot.resolve(it), NOFOLLOW_LINKS) }) { "Existing Bao custody output may not be overwritten" }
        save("custody.projection.intent.json", json.encodeToString(JsonPrimitive(capturePin)))
        val custodySha = save(custodyFile, custody)
        val authSha = save("authentication.readback.json", json.encodeToString(auth))
        val grantSha = save("role-grant.readback.json", json.encodeToString(Inputs.GrantEvidence(groupRequest, groupId, policy, members)))
        val auditSha = save("native-audit.readback.json", json.encodeToString(Inputs.AuditEvidence("private/", false, auth.logins, groupRequest)))
        val admissionSha = save("principal-admission.result.json", json.encodeToString(Inputs.Admission(2, NativeBaoPrincipalCandidate.RECIPE,
            owner.generation, owner.bundleSha256, owner.runtimeFingerprint, owner.phase, key, custodySha, setup.observedSha256, groupId,
            primary.actor, if (parity) peer.actor else null, if (parity) null else peer.actor, authSha, grantSha, auditSha)))
        return buildJsonObject {
            put(if (parity) Inputs.parityCustodyField else Inputs.custodyField, custodySha); put(Inputs.admissionField, admissionSha)
        }
    }
}
