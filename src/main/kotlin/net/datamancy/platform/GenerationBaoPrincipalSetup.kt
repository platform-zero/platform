package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Immutable INSTALL selection supplied by the reviewed owner. Enrollment and membership are
 * distinct: a listed issuer subject is not a grant unless explicitly selected in memberSubjects. */
@Serializable internal data class BaoPrincipalEnrollment(val subject: String, val authMount: String)
@Serializable internal data class BaoPrincipalMachineWitness(val issuer: String, val clientId: String,
    val subject: String, val serviceAccountClientId: String, val enabled: Boolean)
@Serializable internal data class BaoPrincipalSetupReview(val schemaVersion: Int = 1,
    val generation: String, val enrolled: List<BaoPrincipalEnrollment>, val memberSubjects: List<String>,
    val machine: BaoPrincipalMachineWitness? = null)
@Serializable internal data class BaoPrincipalSetupResult(val schemaVersion: Int = 1,
    val target: BaoInfraTarget, val reviewSha256: String, val observedSha256: String,
    val realmSha256: String, val issuerCaSha256: String, val appGroupId: String, val links: Int)

internal object GenerationBaoPrincipalSetup {
    private val json = GenerationBaoInfrastructure.json
    private val hash = Regex("[a-f0-9]{64}")
    private val uuid = Regex("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    fun reviewPath(generation: String): Path = GenerationRuntime.BASE.resolve(generation)
        .resolve("bao-custody/$generation-principal-setup.review.json")
    // Owned assembly must start with an absent generation directory. The reviewed
    // input belongs to the immutable source envelope, not the effect namespace.
    fun assemblyReviewPath(generation: String): Path =
        Path.of("/mnt/media/p0-v3/release-bootstrap-anchors/assembly",generation,"bao-principal-setup.review.json")
    fun portableReviewPath(context: PortableInstallContext) = context.sourceRoot.resolve("bao-principal-setup.review.json")
    fun readReview(operation: GenerationFreshBaoOperation, portable: PortableInstallContext? = null): BaoPrincipalSetupReview {
        operation.validate(operation.generation, portable)
        val review = requireNotNull(operation.principalSetup)
        return decodeReview(operation.generation,review.sha256,ReleasePrivateFiles.read(Path.of(review.path),8192))
    }
    fun resultPath(root: Path, generation: String) = root.resolve("bao-custody/$generation-principal-setup.result.json")

    class Prepared internal constructor(val review: BaoPrincipalSetupReview, val reviewSha256: String,
        val realmSha256: String, val issuerCaSha256: String, internal val steps: List<NativeBaoCandidate.SetupStep>,
        internal val routes: PortablePrivateRoutes? = null)

    fun preflight(bundle: GenerationBundle, pin: GenerationPin, routes: PortablePrivateRoutes? = null): Prepared {
        val context = routes?.context
        val op = requireNotNull(bundle.request.baoBootstrapOperation).also { it.validate(bundle.request.id, context) }
        if (routes != null) {
            require(context!!.candidateSha256 == bundle.request.candidateSha256 && context.member == pin.spec.name)
            val selected = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(pin.spec.fragmentBinding))
            routes.requireSelected(selected, pin.spec)
        }
        require(op.principalInfrastructure && pin == bundle.members.single())
        val review = requireNotNull(op.principalSetup)
        val raw = ReleasePrivateFiles.read(Path.of(review.path),8192)
        val runtime = context?.memberRoot ?: PrivateDeployment.BASE.resolve(pin.spec.name)
        val realm = ReleasePrivateFiles.read(runtime.resolve("identity-realm.json"),1048576)
        try {
            val ca = ReleasePrivateFiles.read(runtime.resolve("identity-ca.pem"),65536)
            require(ReleaseLocks.sha256(realm) == pin.inputHashes.getValue("identity-realm.json") &&
                ReleaseLocks.sha256(ca) == pin.inputHashes.getValue("identity-ca.pem"))
            if (routes != null) {
                val rawLeaf = ReleasePrivateFiles.read(runtime.resolve("identity-web.pem"),65536)
                require(ReleaseLocks.sha256(rawLeaf) == pin.inputHashes.getValue("identity-web.pem"))
                val certs = java.security.cert.CertificateFactory.getInstance("X.509")
                val issuer = certs.generateCertificate(ca.inputStream()) as java.security.cert.X509Certificate
                val leaf = certs.generateCertificate(rawLeaf.inputStream()) as java.security.cert.X509Certificate
                issuer.checkValidity(); leaf.checkValidity()
                require(issuer.basicConstraints >= 0 && issuer.keyUsage?.getOrNull(5) == true &&
                    leaf.basicConstraints < 0 && leaf.issuerX500Principal == issuer.subjectX500Principal &&
                    leaf.subjectAlternativeNames.orEmpty().any { it[0] == 2 && it[1] == routes.host("auth") })
                issuer.verify(issuer.publicKey); leaf.verify(issuer.publicKey)
            }
            return prepare(bundle.request.id,review.sha256,raw,realm,ca,routes)
        } finally { realm.fill(0) }
    }

    private fun decodeReview(generation: String, reviewSha: String, raw: ByteArray): BaoPrincipalSetupReview {
        require(hash.matches(reviewSha) && ReleaseLocks.sha256(raw) == reviewSha)
        val review = json.decodeFromString<BaoPrincipalSetupReview>(raw.decodeToString(throwOnInvalidSequence = true))
        require(raw.contentEquals(json.encodeToString(review).encodeToByteArray()) && review.schemaVersion == 1 &&
            review.generation == generation && generation.matches(Regex("q-[a-f0-9]{12}")) &&
            review.enrolled.size in 2..32 && review.enrolled.map { it.subject }.distinct().size == review.enrolled.size &&
            review.memberSubjects.distinct().size == review.memberSubjects.size &&
            review.enrolled.map { it.subject }.containsAll(review.memberSubjects) &&
            review.enrolled.all { it.authMount in setOf(NativeBaoCandidate.HUMAN_MOUNT,NativeBaoCandidate.MACHINE_MOUNT) })
        review.enrolled.forEach { NativeBaoPrincipalCandidate.Principal(NativeBaoCandidate.ISSUER,it.subject) }
        return review
    }

    internal fun prepare(generation: String, reviewSha: String, raw: ByteArray, realmRaw: ByteArray, ca: ByteArray,
        routes: PortablePrivateRoutes? = null): Prepared = try {
        require(routes == null || routes.context.generation == generation)
        val review = decodeReview(generation,reviewSha,raw)
        val realm = json.parseToJsonElement(realmRaw.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val interactive = review.enrolled.filter { it.authMount == NativeBaoCandidate.HUMAN_MOUNT }
        require(interactive.size >= 2 && interactive.all { row ->
            realm.getValue("users").jsonArray.single { it.jsonObject["id"] == JsonPrimitive(row.subject) }.jsonObject.let {
                it["enabled"] == JsonPrimitive(true) && it["serviceAccountClientId"] == null
            }
        })
        val agents = review.enrolled - interactive.toSet()
        require(agents.size <= 1)
        // The selected service-account subject comes from protected issuer enrollment review,
        // not clientId-derived identity or the generated realm JSON.
        require((review.machine == null) == agents.isEmpty())
        val machine = review.machine?.let {
            require(agents.single().subject == it.subject)
            NativeBaoCandidate.MachineReadback(it.issuer,it.clientId,it.subject,it.serviceAccountClientId,it.enabled).also {
                readback -> readback.validate(routes)
            }
        }
        Prepared(review,reviewSha,ReleaseLocks.sha256(realmRaw),ReleaseLocks.sha256(ca),NativeBaoPrincipalCandidate.authentication(FragmentPhase.INSTALL,realm,
            ca.decodeToString(throwOnInvalidSequence = true),machine,routes),routes)
    } catch (_: Exception) { error("Principal Bao reviewed setup preflight refused") }

    /** Only called in the original bounded issuer with in-memory initial root; never returns credentials. */
    fun apply(target: BaoInfraTarget, prepared: Prepared, api: GenerationBaoInfrastructure.Exchange,
        root: String, mark: (String) -> Unit): BaoPrincipalSetupResult {
        require(prepared.review.generation == target.generation)
        fun read(path: String) = api.call("GET",path,null,root).let {
            require(it.status == 200); it.objectBody().getValue("data").jsonObject
        }
        val observed = linkedMapOf<String,JsonElement>()
        val audit = read("sys/audit").getValue("private/").jsonObject
        val options = audit.getValue("options").jsonObject
        require(audit["type"] == JsonPrimitive("file") &&
            options["file_path"] == JsonPrimitive("/bao/data/audit.log") &&
            options["log_raw"] in setOf(null,JsonPrimitive("false"),JsonPrimitive(false))) {
            "Required private, non-raw Bao audit sink not observed"
        }
        observed["sys/audit/private"] = buildJsonObject {
            put("type",audit.getValue("type")); put("file_path",options.getValue("file_path")); put("log_raw",false)
        }
        var stepIndex = 0
        fun write(step: NativeBaoCandidate.SetupStep): GenerationBaoInfrastructure.Reply {
            mark("principal-${++stepIndex}")
            return api.call("POST",step.path,step.payload,root).also { require(it.status in setOf(200,204)) }
        }
        fun keys(obj: JsonObject, expected: JsonObject, except: Set<String> = emptySet()) =
            expected.filterKeys { it !in except }.all { (k,v) -> obj[k] == v }
        fun ttl(value: JsonElement?) = value == JsonPrimitive(NativeBaoPrincipalCandidate.SESSION_SECONDS) ||
            value == JsonPrimitive("${NativeBaoPrincipalCandidate.SESSION_SECONDS}s")
        val mounts = mutableMapOf<String,NativeBaoPrincipalCandidate.Mount>()
        for (step in prepared.steps) {
            write(step)
            val native = if (step.path.startsWith("sys/auth/")) {
                val mount = step.path.removePrefix("sys/auth/")
                read("sys/auth").getValue("$mount/").jsonObject.also {
                    require(it["type"] == step.payload["type"])
                    mounts[mount] = NativeBaoPrincipalCandidate.Mount(mount,it.getValue("type").jsonPrimitive.content,
                        it.getValue("accessor").jsonPrimitive.content)
                }
            } else read(step.path).also {
                val isConfig = step.path.startsWith("auth/") && step.path.endsWith("/config")
                val isRole = step.path.contains("/role/")
                if (isRole) {
                    require(keys(it,step.payload,setOf("token_ttl","token_explicit_max_ttl")) &&
                        ttl(it["token_ttl"]) && ttl(it["token_explicit_max_ttl"]) &&
                        it["groups_claim"]?.jsonPrimitive?.content.orEmpty().isEmpty())
                } else if (step.path.startsWith("sys/mounts/")) {
                    require(it["type"] == step.payload["type"] && it.getValue("options").jsonObject["version"] == JsonPrimitive("2"))
                } else require(keys(it,step.payload,if (isConfig) setOf("oidc_client_secret") else emptySet()))
            }
            // Compare required fields, but journal only their non-secret projection; never hash or export a secret response field.
            observed[step.path] = JsonObject(native.filterKeys { it in step.payload.keys && it != "oidc_client_secret" } +
                mounts[step.path.removePrefix("sys/auth/")]?.let { mapOf("accessor" to JsonPrimitive(it.accessorId)) }.orEmpty())
        }
        fun strings(native: JsonObject, key: String): List<String> = when (val value = native[key]) {
            null, JsonNull -> emptyList()
            else -> value.jsonArray.map { it.jsonPrimitive.content }
        }
        fun text(native: JsonObject, key: String) = native.getValue(key).jsonPrimitive.content
        val links = prepared.review.enrolled.map { row ->
            val principal = prepared.routes?.let { NativeBaoPrincipalCandidate.Principal(it.issuer,row.subject,it) }
                ?: NativeBaoPrincipalCandidate.Principal(NativeBaoCandidate.ISSUER,row.subject)
            val entityStep = NativeBaoPrincipalCandidate.entity(FragmentPhase.INSTALL,principal)
            write(entityStep)
            val e = read(entityStep.path)
            val entity = NativeBaoPrincipalCandidate.EntityReadback(text(e,"id"),text(e,"name"),
                e.getValue("metadata").jsonObject,strings(e,"policies").toSet(),e.getValue("disabled").jsonPrimitive.boolean)
            val mount = mounts.getValue(row.authMount)
            val aliasStep = NativeBaoPrincipalCandidate.alias(FragmentPhase.INSTALL,principal,entity,mount)
            val aliasId = text(write(aliasStep).objectBody().getValue("data").jsonObject,"id")
            require(uuid.matches(aliasId))
            val a = read("identity/entity-alias/id/$aliasId")
            val alias = NativeBaoPrincipalCandidate.AliasReadback(text(a,"id"),text(a,"canonical_id"),text(a,"name"),text(a,"mount_accessor"))
            require(alias.id == aliasId)
            observed[entityStep.path] = buildJsonObject {
                put("id",entity.id); put("alias",alias.id); put("subject",principal.subject); put("accessor",mount.accessorId)
            }
            NativeBaoPrincipalCandidate.LinkedPrincipal(principal,entity,mount,alias)
        }
        val members = links.filter { it.principal.subject in prepared.review.memberSubjects }.map { it.principal }.toSet()
        val assignment = NativeBaoPrincipalCandidate.assignment(FragmentPhase.INSTALL,links,members)
        write(assignment)
        val group = read(assignment.path)
        val expectedMembers = assignment.payload.getValue("member_entity_ids").jsonArray.map { it.jsonPrimitive.content }
        val id = text(group,"id")
        require(uuid.matches(id) && group["name"] == assignment.payload["name"] && group["type"] == JsonPrimitive("internal") &&
            strings(group,"policies") == listOf(NativeBaoPrincipalCandidate.POLICY) &&
            strings(group,"member_entity_ids").sorted() == expectedMembers && strings(group,"member_group_ids").isEmpty())
        observed[assignment.path] = buildJsonObject { put("id",id); put("members",JsonArray(expectedMembers.map(::JsonPrimitive))) }
        return BaoPrincipalSetupResult(target=target,reviewSha256=prepared.reviewSha256,appGroupId=id,
            observedSha256=ReleaseLocks.sha256(JsonObject(observed).toString().encodeToByteArray()),
            realmSha256=prepared.realmSha256,issuerCaSha256=prepared.issuerCaSha256,links=links.size)
    }

    fun validate(result: BaoPrincipalSetupResult, target: BaoInfraTarget, review: ActivationInput, pin: GenerationPin) {
        require(result.schemaVersion == 1 && result.target == target && result.reviewSha256 == review.sha256 &&
            hash.matches(result.observedSha256) && result.realmSha256 == pin.inputHashes.getValue("identity-realm.json") &&
            result.issuerCaSha256 == pin.inputHashes.getValue("identity-ca.pem") &&
            uuid.matches(result.appGroupId) && result.links in 2..32)
    }
}
