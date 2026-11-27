package net.datamancy.platform

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*

/** No native client, disk custody, real tokens, network, processes or live fixtures. */
class GenerationBaoInfrastructureTest {
    private val infra = GenerationBaoInfrastructure
    private val source = BaoInfraTarget("q-111111111111","a".repeat(64),"q-111111111111-v2",
        "b".repeat(64),"c".repeat(64),"d".repeat(64),"10.35.0.2","e".repeat(64),"f".repeat(64))
    private val target = source.copy(generation="q-222222222222",bundleSha256="0".repeat(64),
        member="q-222222222222-v2",cid="1".repeat(64),webIPv4="10.36.0.2")

    private class Fixture(var initialized: Boolean = false, var value: String? = null,
        var revoked: Boolean = false) : GenerationBaoInfrastructure.Exchange {
        val marks = mutableSetOf<String>()
        val writes = mutableListOf<String>()
        var firstProgress = 1
        var step = 0
        var clusterId = "12345678-1234-1234-1234-123456789abc"
        var deny = 403
        var renewable = false
        val root = "fixture-root-credential"
        val reader = "fixture-read-credential"
        val original = buildJsonObject {
            put("root_token",root)
            put("keys_base64",buildJsonArray {
                listOf("A","B","C").forEach { add(it.repeat(24)) }
            })
        }
        lateinit var initFile: ByteArray
        lateinit var scopeFile: ByteArray
        lateinit var policy: String
        fun mark(slot: String) { check(marks.add(slot)) }
        fun seal() = buildJsonObject {
            put("initialized",initialized); put("sealed",step != 2); put("progress",if (step == 1) firstProgress else 0)
            put("type","shamir"); put("storage_type","raft"); put("cluster_id",clusterId)
            put("t",if (initialized) 2 else 0); put("n",if (initialized) 3 else 0)
        }
        override fun call(method: String, path: String, payload: JsonObject?, token: String?): GenerationBaoInfrastructure.Reply {
            fun reply(status: Int, obj: JsonObject = JsonObject(emptyMap())) =
                GenerationBaoInfrastructure.Reply(status,obj.toString().encodeToByteArray())
            fun data(block: JsonObjectBuilder.() -> Unit) = reply(200,buildJsonObject { put("data",buildJsonObject(block)) })
            fun checkMark(name: String) = check(name in marks)
            if (method != "GET") writes += "$method $path"
            return when (path) {
                "sys/init" -> if (method == "GET") reply(200, buildJsonObject { put("initialized",initialized) }) else {
                    checkMark("initialize"); check(!initialized && token == null)
                    check(payload == buildJsonObject { put("secret_shares",3); put("secret_threshold",2) })
                    initialized = true
                    reply(200,original)
                }
                "sys/seal-status" -> reply(200,seal())
                "sys/unseal" -> {
                    checkMark("threshold-unseal"); check(step < 2 && initialized && token == null)
                    check(payload?.get("key") == original.getValue("keys_base64").jsonArray[step++])
                    reply(200,seal())
                }
                "sys/mounts/p0-infra" -> {
                    check(token == root && !revoked)
                    if (method != "GET") { checkMark("mount"); reply(204) } else data {
                        put("type","kv"); put("options",buildJsonObject { put("version","2") })
                    }
                }
                "p0-infra/config" -> if (method == "GET") data { put("cas_required",true) } else {
                    checkMark("cas-config"); reply(204)
                }
                "sys/policies/acl/p0v3-bao-infra" -> if (method == "GET") data { put("policy",policy) } else {
                    checkMark("policy"); policy = payload!!.getValue("policy").jsonPrimitive.content; reply(204)
                }
                "auth/token/create-orphan" -> {
                    checkMark("scoped-lease"); check(token == root && !revoked)
                    check(payload!!["policies"] == buildJsonArray { add("p0v3-bao-infra") } &&
                        payload["type"] == JsonPrimitive("service") && payload["renewable"] == JsonPrimitive(false))
                    reply(200,buildJsonObject { put("auth",buildJsonObject { put("client_token",reader) }) })
                }
                "auth/token/lookup-self" -> when (token) {
                    root -> if (revoked) reply(403) else data {
                        put("id",root); put("policies",buildJsonArray { add("root") }); put("accessor","fixture-root-accessor")
                    }
                    reader -> data {
                        put("policies",buildJsonArray { add("p0v3-bao-infra") }); put("accessor","fixture-reader-accessor")
                        put("id",reader); put("type","service"); put("renewable",renewable)
                        put("orphan",true); put("ttl",18000)
                    }
                    else -> error("Unknown test caller")
                }
                "sys/mounts" -> { check(token == reader && method == "GET"); reply(deny) }
                "p0-infra/data/original" -> if (method != "GET") {
                    checkMark("original-kv-cas-zero"); check(token == root && !revoked && value == null)
                    check(payload!!.getValue("options").jsonObject["cas"] == JsonPrimitive(0))
                    value = payload.getValue("data").jsonObject.getValue("value").jsonPrimitive.content
                    reply(200)
                } else data {
                    check(token == reader)
                    put("metadata",buildJsonObject { put("version",1) }); put("data",buildJsonObject { put("value",value!!) })
                }
                "auth/token/revoke-self" -> {
                    checkMark("retire-root"); check(token == root && !revoked)
                    revoked = true
                    reply(204)
                }
                else -> error("Unexpected test endpoint")
            }
        }
    }
    private fun install(api: Fixture) = infra.install(source,api,api::mark,
        { api.initFile = it.copyOf() },{ api.scopeFile = it.copyOf() })
    private fun recovery(proof: BaoInfraProof) = BaoInfraRecovery(
        ReleaseLocks.sha256(infra.json.encodeToString(proof).encodeToByteArray()),"a".repeat(64),
        "b".repeat(64),"c".repeat(64),"d".repeat(64),"e".repeat(64),"f".repeat(64))
    private fun restore(sourceApi: Fixture, api: Fixture, proof: BaoInfraProof, selected: BaoInfraTarget = target) =
        infra.restore(selected,api,proof,recovery(proof),api::mark,{ sourceApi.initFile.copyOf() }, { sourceApi.scopeFile.copyOf() })

    @Test fun sealedInstallThenIsolatedOriginalReadback() {
        val a = Fixture()
        val p = install(a)
        assertTrue(a.revoked)
        assertEquals(listOf(1),p.sealedProgress)
        assertEquals(204,p.rootRevokeStatus)
        assertEquals(403,p.rootLookupDeniedStatus)
        assertEquals("POST auth/token/revoke-self",a.writes.last())
        assertFalse(infra.json.encodeToString(p).contains(a.reader))
        val b = Fixture(true,a.value,true)
        val restored = restore(a,b,p)
        assertEquals(p.valueSha256,restored.valueSha256)
        assertEquals(p.clusterId,restored.clusterId)
        assertEquals(recovery(p),restored.recovery)
        assertNull(restored.rootRevokeStatus)
        assertEquals(listOf("PUT sys/unseal","PUT sys/unseal"),b.writes)
    }
    @Test fun refusesInitReplayAndPriorUncertainTargetIntent() {
        val a = Fixture()
        val p = install(a)
        val previous = a.writes.toList()
        assertFailsWith<IllegalStateException> { install(a) }
        assertEquals(previous,a.writes)
        val b = Fixture(true,a.value,true)
        b.mark("threshold-unseal")
        assertFailsWith<IllegalStateException> { restore(a,b,p) }
        assertTrue(b.writes.isEmpty())
    }
    @Test fun refusesWrongCustodyAndWrongPhysicalTargetBeforeUnseal() {
        val a = Fixture()
        val p = install(a)
        val b = Fixture(true,a.value,true)
        for (bad in listOf(source, target.copy(cid=source.cid), target.copy(webIPv4=source.webIPv4)))
            assertFailsWith<IllegalStateException> { restore(a,b,p,bad) }
        val good = a.initFile
        a.initFile = byteArrayOf(0x21)
        assertFailsWith<IllegalStateException> { restore(a,b,p) }
        a.initFile = good
        a.scopeFile = byteArrayOf(0x21)
        assertFailsWith<IllegalStateException> { restore(a,b,p) }
        assertTrue(b.writes.isEmpty())
    }
    @Test fun noSecondShareWithoutMeasuredProgressAndNoRestoreIfRootStillWorks() {
        val bad = Fixture().apply { firstProgress = 0 }
        assertFailsWith<IllegalStateException> { install(bad) }
        assertEquals(listOf("PUT sys/init","PUT sys/unseal"),bad.writes)
        val a = Fixture()
        val p = install(a)
        val b = Fixture(true,a.value,false)
        assertFailsWith<IllegalStateException> { restore(a,b,p) }
        assertEquals(listOf("PUT sys/unseal","PUT sys/unseal"),b.writes)
    }
    @Test fun scopedCustodyOnlyReadsTheSyntheticEntryAndCannotBeRenewed() {
        val a = Fixture()
        val proof = install(a)
        assertEquals("""path "p0-infra/data/original" { capabilities = ["read"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
""",a.policy)
        val renewable = Fixture(true,a.value,true).apply { this.renewable = true }
        assertFailsWith<IllegalStateException> { restore(a,renewable,proof) }
        assertEquals(listOf("PUT sys/unseal","PUT sys/unseal"),renewable.writes)
    }
    @Test fun acceptsOnlyCurrentTypedAuthorityOrUnchangedLegacyDeclaration() {
        val op = GenerationFreshBaoOperation.infrastructure(source.generation)
        op.validate(source.generation)
        assertTrue(op.nativeInfrastructure)
        assertFalse(GenerationFreshBaoOperation(source.generation).also { it.validate(source.generation) }.nativeInfrastructure)
        assertFails { op.copy(derivedPolicy="p0v3-keykeeper").validate(source.generation) }
        assertFails { op.copy(phase="RESTORE").validate(source.generation) }
    }
}
