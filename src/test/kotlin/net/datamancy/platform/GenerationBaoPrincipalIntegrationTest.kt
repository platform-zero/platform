package net.datamancy.platform

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*

/** Uses actual packaged graph compiler and typed Bao producers against offline fixtures only. */
class GenerationBaoPrincipalIntegrationTest {
    private val source = "q-111111111111"
    private val target = "q-222222222222"
    private val oldController = "a".repeat(64)
    private val newController = "b".repeat(64)
    private val json = GenerationBaoInfrastructure.json
    private val infra = GenerationBaoInfrastructure
    private val member = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val outsider = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val ca = "-----BEGIN CERTIFICATE-----\nfixture-only\n-----END CERTIFICATE-----\n".encodeToByteArray()
    private val baseRealm = buildJsonObject {
        put("realm","p0v3"); put("groups",JsonArray(emptyList())); put("clients",JsonArray(emptyList()))
        put("users",JsonArray(listOf(member,outsider).map { id -> buildJsonObject {
            put("id",id); put("enabled",true); put("requiredActions",buildJsonArray { add("CONFIGURE_TOTP") })
        } }))
    }
    private val realm = NativeBaoPrincipalCandidate.realmSource(baseRealm,
        NativeBaoPrincipalCandidate.AuthenticationSelection(),"a".repeat(64)).toString().encodeToByteArray()
    private val review = BaoPrincipalSetupReview(generation=source,enrolled=listOf(member,outsider).map {
        BaoPrincipalEnrollment(it,NativeBaoCandidate.HUMAN_MOUNT)
    },memberSubjects=listOf(member))
    private fun verifyReview(review: BaoPrincipalSetupReview = this.review, id: String = source, rawRealm: ByteArray = realm): GenerationBaoPrincipalSetup.Prepared {
        val bytes = json.encodeToString(review).encodeToByteArray()
        return GenerationBaoPrincipalSetup.prepare(id,ReleaseLocks.sha256(bytes),bytes,rawRealm,ca)
    }
    private fun inventory(includeLegacy: Boolean = false): AcquiredInventory {
        val selection = PackagedGraphFragment.pendingV3R10().first
        val products = (FragmentRecipes.fragments(5) + selection.fragments.drop(2).map {
            PackagedGraphFragment.loadPendingV3(it.id,it.revision,10)
        }).flatMap { it.definition.artifacts }.toSet() + "kopia"
        val fixture = AcquiredInventory(1,"offline-synthetic", products.map { product ->
            val hash = ReleaseLocks.sha256(product.encodeToByteArray()); val digest = "sha256:$hash"
            val image = "localhost/$product@$digest"
            AcquiredImage(product,"offline",image,image,hash,listOf(image),digest,"amd64","linux")
        })
        return if (includeLegacy) fixture else NativeBaoCandidate.inventory(fixture)
    }

    @Test fun realSelectedManifestAndFoundationPhaseCompilerRoundtrip() {
        val inventory = inventory()
        val install = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory,"$source-v2",
            FragmentPhase.INSTALL,oldController,1000,1000)
        val binding = requireNotNull(install.fragmentBinding)
        assertEquals(NativeBaoPrincipalCandidate.RECIPE,binding.recipe)
        assertEquals(binding.resources,CanonicalSharedYamlGraph.principalBaoResources(binding).mapValues {
            ReleaseLocks.sha256(it.value)
        })
        assertEquals(install,FoundationRestore.principalBaoSpec(inventory,install.name,FragmentPhase.INSTALL,binding))
        val sealedSource = json.decodeFromString<PrivateDeploymentSpec>(json.encodeToString(install))
        assertEquals(install,sealedSource)
        val restored = FoundationRestore.principalBaoSpec(inventory,"$target-v2",FragmentPhase.RESTORE,
            binding.copy(controllerSha256=newController))
        assertEquals(restored,FoundationRestore.principalBaoSpec(inventory,restored.name,FragmentPhase.RESTORE,
            requireNotNull(restored.fragmentBinding)))
        assertTrue(restored.processes.none { it.oneShot || it.id == "keeper" })
        assertEquals(install.volumes,restored.volumes)
        assertTrue(restored.volumes.any { it.id == "bao-data" })
        assertTrue(restored.processes.any { it.id == "keycloak" })
        assertFalse("identity-realm.json" in PrivateDeployment.inputNames(restored))
        assertEquals("openbao",CanonicalSharedYamlGraph.processOwnersFor(restored)["bao"])
        assertEquals("openbao",CanonicalSharedYamlGraph.inputOwnersFor(restored)["bao.hcl"])
        assertEquals(QualificationPrivateTls.selectedManifest(binding),
            QualificationPrivateTls.selectedManifest(requireNotNull(restored.fragmentBinding)))
        assertEquals(newController,restored.fragmentBinding.controllerSha256)
        assertNull(restored.ingress)
        assertEquals(NativeBaoCandidate.RECIPE,CanonicalSharedYamlGraph.pendingNativeBaoSpec(inventory,"$source-v2").fragmentBinding?.recipe)
    }

    @Test fun selectedInstallMaterializerAddsAuthenticationOnlyAndRestoreCannotReuseIt() {
        val inv = inventory()
        val spec = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inv,"$source-v2")
        val binding = requireNotNull(spec.fragmentBinding)
        val selection = NativeBaoPrincipalCandidate.AuthenticationSelection()
        val clientSecret = "a".repeat(64)
        val actual = CanonicalSharedYamlGraph.principalBaoRealmInput(binding,baseRealm.toString(),selection,clientSecret)
        val projected = json.parseToJsonElement(actual).jsonObject
        assertEquals(baseRealm["users"],projected["users"])
        assertEquals(baseRealm["groups"],projected["groups"])
        assertEquals(listOf(NativeBaoCandidate.HUMAN_CLIENT),projected.getValue("clients").jsonArray.map {
            it.jsonObject.getValue("clientId").jsonPrimitive.content
        })
        assertNull(projected.getValue("clients").jsonArray.single().jsonObject["protocolMappers"])
        for (bad in listOf(binding.copy(phase=FragmentPhase.RESTORE.name),binding.copy(recipe=NativeBaoCandidate.RECIPE))) {
            assertFailsWith<IllegalArgumentException> {
                CanonicalSharedYamlGraph.principalBaoRealmInput(bad,baseRealm.toString(),selection,clientSecret)
            }
        }
    }

    @Test fun selectorsRefuseForeignClosureLegacyInventoryAndUnpinnedOriginal() {
        val inventory = inventory()
        val selected = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory,"$source-v2",
            controllerSha256=oldController,controllerUid=1000,controllerGid=1000)
        val binding = requireNotNull(selected.fragmentBinding)
        for (bad in listOf(binding.copy(recipe=NativeBaoCandidate.RECIPE),binding.copy(resources=emptyMap()),
            binding.copy(controllerSha256=null),binding.copy(phase="bogus"))) {
            assertFails { FoundationRestore.principalBaoSpec(inventory,"$target-v2",FragmentPhase.RESTORE,bad) }
        }
        val generationMember = GenerationMember(selected.name)
        val pins = PrivateDeployment.inputNames(selected).associateWith { "c".repeat(64) }
        val draft = GenerationBundle(GenerationRequest(id=source,candidateSha256=oldController,
            members=listOf(generationMember),diskReservationMiB=1024,store=RuntimeStore.CANONICAL_V2,
            baoBootstrapOperation=GenerationFreshBaoOperation.principals(source,
                ActivationInput(GenerationBaoPrincipalSetup.reviewPath(source).toString(),oldController))),
            listOf(GenerationPin(generationMember,oldController,pins,PrivateDeployment.expectedFingerprint(selected,pins),selected)),
            selected.processes.sumOf { it.memoryMiB.toLong() })
        assertFailsWith<IllegalArgumentException> { FoundationRestore.bundle(draft,inventory,target,oldController,
            ColdRestoreCohort.WHOLE_RELEASE,RuntimeStore.CANONICAL_V2,targetControllerSha256=newController) }
        assertFails { CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory(true),selected.name) }
        assertFails { CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory,selected.name,controllerUid=1000) }
        assertFails { GenerationFreshBaoOperation.principals(source,ActivationInput("/foreign/review.json",oldController)) }
        assertFails { verifyReview(id=target) }
        assertFails { verifyReview(review.copy(memberSubjects=listOf("unreviewed"))) }
        assertFails { verifyReview(review.copy(enrolled=review.enrolled + review.enrolled.first())) }
        assertFails { verifyReview(rawRealm=baseRealm.toString().encodeToByteArray()) }
        assertFails { verifyReview(review.copy(enrolled=listOf(BaoPrincipalEnrollment(member,NativeBaoCandidate.MACHINE_MOUNT),
            BaoPrincipalEnrollment(outsider,NativeBaoCandidate.HUMAN_MOUNT),BaoPrincipalEnrollment("cccccccc-cccc-4ccc-8ccc-cccccccccccc",NativeBaoCandidate.HUMAN_MOUNT)))) }
    }

    @Test fun historicalColdCompilerRemainsOnR10AndDoesNotAcquirePrincipalAuthority() {
        val legacy = inventory(true)
        val spec = CanonicalSharedYamlGraph.pendingR10Spec(legacy,"$source-v2",controllerSha256=oldController,
            controllerUid=1000,controllerGid=1000)
        val member = GenerationMember(spec.name)
        val inputs = PrivateDeployment.inputNames(spec).associateWith { "d".repeat(64) }
        val bundle = GenerationBundle(GenerationRequest(id=source,candidateSha256=oldController,members=listOf(member),
            diskReservationMiB=1024,store=RuntimeStore.CANONICAL_V2), listOf(GenerationPin(member,oldController,
            inputs,PrivateDeployment.expectedFingerprint(spec,inputs),spec)),spec.processes.sumOf { it.memoryMiB.toLong() })
        val cold = FoundationRestore.bundle(bundle,legacy,target,newController,ColdRestoreCohort.WHOLE_RELEASE,
            RuntimeStore.CANONICAL_V2,targetControllerSha256=newController)
        assertEquals(CanonicalSharedYamlGraph.RECIPE,cold.members.single().spec.fragmentBinding?.recipe)
        assertTrue(cold.members.single().spec.processes.any { it.id == "keeper" })
        assertNull(cold.request.baoBootstrapOperation)
        val oldAuthority = GenerationFreshBaoOperation.infrastructure(source)
        assertFalse(json.encodeToString(oldAuthority).contains("principalSetup"))
        val v2 = GenerationFreshBaoOperation.principals(source,ActivationInput(
            GenerationBaoPrincipalSetup.reviewPath(source).toString(),oldController))
        assertFailsWith<IllegalArgumentException> { FoundationRestore.bundle(bundle.copy(request=bundle.request.copy(baoBootstrapOperation=v2)),
            legacy,target,newController,ColdRestoreCohort.WHOLE_RELEASE,RuntimeStore.CANONICAL_V2,targetControllerSha256=newController) }
    }

    private class BaoFixture(private val wrongGroup: Boolean = false, private val rawAudit: Boolean = false) : GenerationBaoInfrastructure.Exchange {
        val root = "offline-root-fixture-only"
        val reader = "offline-reader-fixture-only"
        val marks = mutableListOf<String>()
        val calls = mutableListOf<String>()
        private var initialized = false
        private var unseal = 0
        private var revoked = false
        private val writes = mutableMapOf<String,JsonObject>()
        private var entities = 0
        private var aliases = 0
        private fun id(i: Int) = "11111111-1111-4111-8111-${i.toString().padStart(12,'0')}"
        override fun call(method: String, path: String, payload: JsonObject?, token: String?): GenerationBaoInfrastructure.Reply {
            calls += "$method $path"
            fun reply(status: Int, body: JsonObject = JsonObject(emptyMap())) = GenerationBaoInfrastructure.Reply(status,body.toString().encodeToByteArray())
            fun data(content: JsonObject) = reply(200,buildJsonObject { put("data",content) })
            fun seal() = buildJsonObject {
                put("initialized",initialized); put("sealed",unseal < 2); put("progress",if (unseal == 1) 1 else 0)
                put("t",if (initialized) 2 else 0); put("n",if (initialized) 3 else 0); put("cluster_id",id(90))
                put("type","shamir"); put("storage_type","raft")
            }
            if (path == "sys/init") {
                if (method == "GET") return reply(200,seal())
                check(!initialized); initialized = true
                return reply(200,buildJsonObject {
                    put("root_token",root); put("keys_base64",buildJsonArray { listOf("A","B","C").forEach { add(it.repeat(24)) } }) })
            }
            if (path == "sys/unseal") { unseal++; return reply(200,seal()) }
            if (path == "sys/seal-status") return reply(200,seal())
            if (path == "auth/token/lookup-self") {
                if (token == root && revoked) return reply(403)
                check(token in setOf(root,reader))
                return data(buildJsonObject {
                    put("id",token); put("accessor",if (token == root) "offline-root-accessor" else "offline-reader-accessor")
                    put("orphan",true); put("renewable",false); put("type","service"); put("ttl",86000)
                    put("policies",buildJsonArray { add(if (token == root) "root" else GenerationBaoInfrastructure.POLICY) })
                })
            }
            if (path == "sys/mounts") { check(token == reader); return reply(403) }
            if (path == "auth/token/revoke-self") { check(token == root && !revoked); revoked = true; return reply(204) }
            if (path == "auth/token/create-orphan") return reply(200,buildJsonObject { put("auth",buildJsonObject { put("client_token",reader) }) })
            if (path == GenerationBaoInfrastructure.ENTRY && method == "GET") {
                check(token == reader)
                return data(buildJsonObject { put("data",writes.getValue(path).getValue("data")); put("metadata",buildJsonObject { put("version",1) }) })
            }
            check(token == root && !revoked)
            if (path == "sys/audit") return data(buildJsonObject { put("private/",buildJsonObject {
                put("type","file"); put("options",buildJsonObject {
                    put("file_path","/bao/data/audit.log"); put("log_raw",rawAudit.toString())
                })
            }) })
            if (method == "POST") {
                val body = requireNotNull(payload)
                if (path == "identity/entity-alias") {
                    val alias = id(50 + ++aliases)
                    writes["identity/entity-alias/id/$alias"] = JsonObject(body + ("id" to JsonPrimitive(alias)))
                    return data(buildJsonObject { put("id",alias) })
                }
                writes[path] = when {
                    path.startsWith("identity/entity/name/") -> JsonObject(body + mapOf("id" to JsonPrimitive(id(++entities)),"disabled" to JsonPrimitive(false)))
                    path.startsWith("identity/group/name/") -> JsonObject(body + ("id" to JsonPrimitive(id(80))))
                    else -> body
                }
                return reply(if (path == GenerationBaoInfrastructure.ENTRY) 200 else 204)
            }
            if (path == "sys/auth") return data(buildJsonObject {
                writes.filterKeys { it.startsWith("sys/auth/") }.forEach { (key,body) ->
                    put(key.removePrefix("sys/auth/") + "/",JsonObject(body + ("accessor" to JsonPrimitive("auth_fixture_accessor"))))
                }
            })
            val native = writes.getValue(path)
            if (wrongGroup && path.startsWith("identity/group/name/"))
                return data(JsonObject(native + ("member_entity_ids" to JsonArray(emptyList()))))
            if (path.endsWith("/config") && path.startsWith("auth/")) return data(JsonObject(native - "oidc_client_secret"))
            return data(native)
        }
    }

    @Test fun originalIssuerDoesNotRetireRootBeforeVerifiedDurableSetup() {
        val t = BaoInfraTarget(source,"1".repeat(64),"$source-v2","2".repeat(64),"3".repeat(64),"4".repeat(64),
            "10.90.0.2","5".repeat(64),"6".repeat(64))
        fun execute(api: BaoFixture, persist: (BaoPrincipalSetupResult) -> Unit) = infra.install(t,api,
            { slot -> check(slot !in api.marks); api.marks += slot },{}, {},verifyReview(),persist)
        val good = BaoFixture()
        val proof = execute(good) { result ->
            assertEquals(t,result.target)
            assertEquals(2,result.links)
            assertFalse("retire-root" in good.marks)
            assertEquals("GET identity/group/name/${NativeBaoPrincipalCandidate.GROUP}",good.calls.last())
            assertFalse(json.encodeToString(result).contains(good.root))
        }
        assertEquals(204,proof.rootRevokeStatus)
        assertEquals("retire-root",good.marks.last())
        val wrong = BaoFixture(wrongGroup=true)
        assertFails { execute(wrong) { fail("invalid assignment must not generate a result") } }
        assertFalse("retire-root" in wrong.marks)
        val lost = BaoFixture()
        assertFails { execute(lost) { error("fixture-only lost setup receipt") } }
        assertFalse("retire-root" in lost.marks)
        val raw = BaoFixture(rawAudit=true)
        assertFails { execute(raw) { fail("raw audit must preclude completion") } }
        assertFalse(raw.marks.any { it == "retire-root" || it.startsWith("principal-") })
    }
}
