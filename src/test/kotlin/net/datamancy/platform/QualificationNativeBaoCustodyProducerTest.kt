package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*
import net.datamancy.platform.QualificationNativeBaoCaseInputs as Inputs
import net.datamancy.platform.QualificationNativeBaoCustodyProducer as Producer

class QualificationNativeBaoCustodyProducerTest {
    private val json = Json { encodeDefaults = true }
    private val dirMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private fun id(n: Int) = "10000000-1000-1000-1000-${n.toString().padStart(12,'0')}"
    private fun arr(vararg items: String) = JsonArray(items.map(::JsonPrimitive))
    private val role = NativeBaoPrincipalCandidate.LOGIN_ROLE
    private val session = NativeBaoPrincipalCandidate.SESSION
    private val policy = NativeBaoPrincipalCandidate.POLICY
    private val human = NativeBaoCandidate.HUMAN_MOUNT
    private val jwt = NativeBaoCandidate.MACHINE_MOUNT
    private val assign = "qualification-bao-membership-operator"
    private val kv = NativeBaoCandidate.KV

    private inner class Fixture(val parity: Boolean, val fault: String? = null) {
        val temp = Files.createTempDirectory("bao-owner-producer-test-", dirMode).toRealPath()
        val generation = "q-123456789abc"
        val root = Files.createDirectory(temp.resolve(generation), dirMode)
        val key = if (parity) Inputs.parityKey else "keykeeper--workflow--headless--native"
        val dir = Files.createDirectory(temp.resolve(key), dirMode)
        val slot = Files.createDirectory(Files.createDirectory(root.resolve("qualification-native-bao"), dirMode).resolve(key), dirMode)
        val browser = temp.resolve("chromium")
        val h = "a".repeat(64)
        val phaseBinding = "b".repeat(64)
        val group = id(1)
        val groupPath = "identity/group/id/$group"
        val observer = if (parity) "qualification-bao-authorization-observer" else "qualification-bao-keykeeper-observer"
        val hostCa = "offline-not-ca".encodeToByteArray()
        val cluster = "offline-cluster"
        val responses = mutableListOf<Producer.Exchange>()
        val audit = mutableListOf<JsonObject>()
        fun file(path: Path, data: String): String = data.encodeToByteArray().let { bytes ->
            ReleasePrivateFiles.save(path, bytes); ReleaseLocks.sha256(bytes)
        }
        fun executable(path: Path): String = file(path, "offline-inert-tool-${path.fileName}").also {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
        }
        fun exchange(path: String, data: JsonObject, credential: String? = "observer", request: String? = null) {
            responses += Producer.Exchange("GET", path, credential, 200, buildJsonObject {
                if (request != null) put("request_id", request); put("data", data)
            })
        }
        fun auditPair(request: String, path: String, operation: String, entity: String? = null) {
            for (row in listOf("request", "response")) audit += buildJsonObject {
                put("type", row)
                put("time", if (fault == "old-audit") "2026-01-01T00:00:00Z" else "2026-01-02T00:00:00.123456789Z")
                putJsonObject("request") {
                    put("id", request); put("path", path); put("operation", operation)
                    putJsonObject("namespace") { put("id", if (fault == "namespace") "foreign" else "root") }
                    putJsonObject("data") { put("code", "synthetic-never-export") }
                }
                if (row == "response" && entity != null) {
                    putJsonObject("auth") { put("entity_id", entity) }
                    putJsonObject("response") {
                        putJsonObject("auth") {
                            put("entity_id", if (fault == "audit-actor") id(99) else entity)
                            put("client_token", "synthetic-never-export")
                        }
                    }
                }
            }
        }
        fun lease(credential: String, expected: String) = exchange("auth/token/lookup-self", buildJsonObject {
            put("policies", arr(expected)); put("token_policies", arr(expected)); put("type", "service"); put("ttl", 240)
            put("renewable", false); put("orphan", true)
        }, credential)
        fun role(mount: String, machine: Boolean) {
            val audience = if (machine) NativeBaoCandidate.MACHINE_CLIENT else NativeBaoCandidate.HUMAN_CLIENT
            exchange("auth/$mount/config", buildJsonObject {
                put("bound_issuer", NativeBaoCandidate.ISSUER); put("oidc_discovery_url", NativeBaoCandidate.ISSUER)
                put("jwt_supported_algs", arr("RS256")); put("oidc_client_id", if (machine) "" else audience)
                if (!machine) { put("oidc_response_types", arr("code")); put("oidc_response_mode", "query") }
            })
            exchange("auth/$mount/role/$role", buildJsonObject {
                put("role_type", if (machine) "jwt" else "oidc"); put("user_claim", "sub"); put("bound_audiences", arr(audience))
                put("bound_claims_type", "string"); putJsonObject("bound_claims") { put("azp", audience); if (machine) put("typ", "Bearer") }
                put("token_policies", arr(session)); put("token_type", "service"); put("token_no_default_policy", true)
                put("token_ttl", 300); put("token_explicit_max_ttl", 300)
                if (machine) {
                    put("bound_subject", id(13)); for (k in listOf("clock_skew_leeway", "expiration_leeway", "not_before_leeway")) put(k, -1)
                } else put("allowed_redirect_uris", arr(NativeBaoCandidate.CLI_CALLBACK, NativeBaoCandidate.UI_CALLBACK))
            })
        }
        fun login(index: Int, machine: Boolean, assigned: Boolean) {
            val entity = id(index); val subject = id(10+index); val request = id(40+index)
            val path = if (machine) "auth/$jwt/login" else "auth/$human/oidc/callback"
            responses += Producer.Exchange(if (machine) "POST" else "GET", path, if(index == 2) "primary" else "peer", 200, buildJsonObject {
                put("request_id", request); putJsonObject("auth") {
                    put("entity_id", entity); putJsonObject("metadata") { put("role", role) }; put("token_policies", arr(session))
                    put("identity_policies", if (assigned) arr(policy) else arr()); put("lease_duration", 300)
                }
            })
            if (fault != "audit" || index != 3) auditPair(request, path, if (machine) "update" else "read", entity)
            val principal = NativeBaoPrincipalCandidate.Principal(NativeBaoCandidate.ISSUER,subject)
            exchange("identity/entity/id/$entity", buildJsonObject {
                put("name", principal.entityName); put("id", entity); put("metadata", principal.metadata); put("disabled", false)
                put("group_ids", if (assigned) arr(group) else arr()); put("direct_group_ids", if (assigned) arr(group) else arr())
                putJsonArray("aliases") { add(buildJsonObject {
                    put("id", id(20+if (fault == "alias") 1 else index)); put("name", subject); put("canonical_id", entity)
                    put("mount_accessor", if (machine) "auth_jwt_123" else "auth_oidc_123")
                }) }
            })
        }
        fun acl(name: String, rules: Map<String,List<String>>) = exchange("sys/policies/acl/$name", buildJsonObject {
            put("policy", rules.entries.joinToString("\n") { (path, caps) ->
                "path \"$path\" { capabilities = ${JsonArray(caps.map(::JsonPrimitive))} }"
            })
        })
        val owner: Inputs.OwnerInput
        val setup: BaoPrincipalSetupResult
        val original: JsonObject
        init {
            val bundle = file(root.resolve("bundle.json"), buildJsonObject {
                putJsonObject("request") { put("id", generation) }
                putJsonArray("members") { add(buildJsonObject {
                    put("runtimeFingerprint", h); putJsonObject("spec") {
                        put("name", "$generation-v2"); putJsonArray("networks") { add("bao-web") }
                        putJsonArray("processes") { listOf("bao", "keycloak").forEach { id -> add(buildJsonObject { put("id", id) }) } }
                        putJsonObject("fragmentBinding") { put("phase", "INSTALL"); put("recipe", NativeBaoPrincipalCandidate.RECIPE) }
                    }
                }) }
            }.toString())
            owner = Inputs.OwnerInput(generation,bundle,h,"INSTALL",hostCa,h)
            val files = linkedMapOf("chromium" to executable(browser))
            val names = if (parity) setOf("oidc.password", "oidc.totp.json", "jwt.client-secret", "control.client-secret", "keycloak-ca.pem")
                else setOf("member.password","member.totp.json","outsider.password","outsider.totp.json")
            for (name in names + "observer.token" + if(parity && fault != "operator-file") setOf("assignment.token") else emptySet()) {
                files[name] = file(slot.resolve(name), "synthetic-never-include-$name")
            }
            if (!parity) files["bao"] = executable(slot.resolve("bao"))
            setup = BaoPrincipalSetupResult(target = BaoInfraTarget(generation,bundle,"$generation-v2",h,h,h,"192.0.2.1",h,h),
                reviewSha256 = h, observedSha256 = h, realmSha256 = h, issuerCaSha256 = files["keycloak-ca.pem"] ?: h,
                appGroupId = group, links = 2)
            responses += Producer.Exchange("GET", "sys/seal-status",null,200, buildJsonObject {
                put("initialized",true); put("sealed",false); put("type","shamir"); put("cluster_id",cluster)
            })
            lease("observer",observer)
            if (parity && fault != "operator-lease") lease("operator",assign)
            exchange("sys/auth", buildJsonObject {
                putJsonObject("$human/") { put("type","oidc"); put("accessor","auth_oidc_123") }
                if(parity) putJsonObject("$jwt/") { put("type","jwt"); put("accessor","auth_jwt_123") }
            })
            role(human,false); if(parity) role(jwt,true)
            val request = id(30)
            exchange(groupPath, buildJsonObject {
                put("type","internal"); put("id",group); put("name",NativeBaoPrincipalCandidate.GROUP); put("policies",arr(policy))
                put("member_entity_ids",if(parity) arr(id(2),id(3)) else arr(id(2)))
            }, request = request)
            auditPair(request,groupPath,"read")
            // Group and entity IDs are distinct; fixture login index starts at 2.
            login(2,false,true); login(3,parity,parity)
            val reads = listOf("auth/token/lookup-self","sys/auth",groupPath,"auth/$human/config","auth/$human/role/$role",
                "identity/entity/id/${id(2)}","identity/entity/id/${id(3)}") +
                (listOf(observer,session,policy) + if(parity) listOf(assign) else emptyList()).map { "sys/policies/acl/$it" } +
                if(parity) listOf("auth/$jwt/config","auth/$jwt/role/$role") else emptyList()
            acl(observer, reads.associateWith { listOf("read") })
            acl(session,mapOf("auth/token/lookup-self" to listOf("read"),"auth/token/revoke-self" to listOf("update"),"sys/capabilities-self" to listOf("update")))
            acl(policy,mapOf("$kv/data/*" to listOf("create","read","update"),"$kv/metadata" to listOf("list"),"$kv/metadata/*" to listOf("list","read")))
            if(parity) exchange("sys/policies/acl/$assign",buildJsonObject {
                put("policy", """path "auth/token/lookup-self" { capabilities = ["read"] }
                    path "$groupPath" { capabilities = ["update"] required_parameters = ["member_entity_ids"] allowed_parameters = { "member_entity_ids" = [] } }""")
            })
            val capture = Producer.Capture(generation = generation, bundleSha256 = bundle, runtimeFingerprint = h, phase = "INSTALL",
                caseKey = key, bindingSha256 = phaseBinding, baoStartSha256 = h, baoLeafSha256 = h, setupObservedSha256 = h,
                clusterId = cluster, primary = Producer.Actor(id(12),"test.member"), peer = Producer.Actor(id(13),if(parity) null else "test.outsider"),
                keycloakLeafSha256 = if(parity) h else null, files = files,
                responsesSha256 = file(slot.resolve("custody.responses.json"),json.encodeToString(responses)))
            val auditRows = if (fault == "duplicate") audit + audit.last() else audit
            file(slot.resolve("audit.log"),auditRows.joinToString("\n",postfix = "\n"))
            if (fault == "hardlink") Files.createLink(slot.resolve("other.log"), slot.resolve("audit.log"))
            if (fault == "symlink") {
                Files.move(slot.resolve("audit.log"), slot.resolve("other.log"))
                Files.createSymbolicLink(slot.resolve("audit.log"), Path.of("other.log"))
            }
            original = buildJsonObject { put(Producer.captureField,file(slot.resolve("custody.capture.json"),json.encodeToString(capture))) }
        }
        fun prepare(): JsonObject = Producer.prepareCase(owner,root,dir,key,
            if(parity) null else Inputs.Selection("HEADLESS","NATIVE",NativeBaoCandidate.ORIGIN,QualificationExecutionMode.HOST_NATIVE),
            original,original,phaseBinding,h,setup,null,browser) { requests ->
            QualificationNativeBaoAuditCollector.invokeSource(slot, com.sun.security.auth.module.UnixSystem().uid.toInt(), requests,
                java.time.Instant.parse("2026-01-02T00:00:00Z").toEpochMilli())
                .also { rows ->
                    assertFalse(rows.decodeToString().contains("synthetic-never-export"))
                    assertFalse(rows.decodeToString().contains("client_token"))
                }
        }

        fun realReader(context: JsonObject) {
            val contextSha = file(dir.resolve("context.json"),context.toString())
            val partial = buildJsonObject {
                put("invocationId", "case-offline-producer"); put("serviceId", key.substringBefore("--")); put("surface","HEADLESS")
                put("variant","NATIVE"); put("journey","workflow"); put("contextSha256",contextSha)
                putJsonObject("binding") { put("phase","INSTALL"); put("generationId",generation) }
            }
            file(dir.resolve("reader-fixture.json"),buildJsonObject {
                put("schemaVersion",1); put("artifactDirectory",dir.toString()); put("invocation",partial)
                put("url", NativeBaoCandidate.ORIGIN); put("context",context); put("sourceOracle",JsonNull)
            }.toString())
            val script = """
                import hashlib, json, os, sys
                from pathlib import Path
                sys.path.insert(0, sys.argv[1])
                import human_agent_bao as parity, keykeeper_bao as keeper
                root = Path(sys.argv[2]); request = json.loads((root / 'reader-fixture.json').read_bytes())
                inv = request['invocation']; is_parity = inv['serviceId'] == 'human-agent-authorization'
                inv['requiredAssertions'] = sorted(parity.authorization_set(False) if is_parity else keeper.assertions('HEADLESS', False))
                def save(name, data):
                    raw = json.dumps(data).encode()
                    with os.fdopen(os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as file:
                        file.write(raw)
                    return hashlib.sha256(raw).hexdigest()
                digest = save('intent.json', inv)
                save('qualification-case-gate.json', {'schemaVersion': 2, 'invocationId': inv['invocationId'],
                     'caseIntentSha256': digest, 'contextSha256': inv['contextSha256'], 'mode': 'HOST_NATIVE',
                     'sourceStopped': None, 'privateReadiness': None})
                if is_parity: parity.admission(request)
                else: keeper.admission(request, 'HEADLESS')
            """.trimIndent()
            val process = ProcessBuilder("/usr/bin/python3", "-IB", "-c", script,
                Path.of("../acceptance/runners").toRealPath().toString(),dir.toString())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
            try {
                assertTrue(process.waitFor(15, TimeUnit.SECONDS)); assertEquals(0, process.exitValue(),"Actual reader refused produced context")
            } finally { if(process.isAlive) process.destroyForcibly().waitFor() }
        }
    }

    @Test fun parityAndCliProduceOnlyReferenceScopedContexts() {
        for (parity in listOf(true,false)) Fixture(parity).apply {
            val context = prepare()
            assertEquals(if (parity) setOf("fixture","bundle","endpoint","browserTool") else
                setOf("bundle","endpoint","member","outsider","principalGroupId","observerToken","browserTool","baoTool"),context.keys)
            val admission = Files.readString(slot.resolve("principal-admission.result.json"))
            assertFalse(admission.contains("synthetic-never"))
            assertFalse(context.toString().contains(Producer.captureField))
            realReader(context)
            assertFails { prepare() }
        }
    }
    @Test fun noOperatorFileOrActualLeaseRefuses() = refused("operator-file", "operator-lease")
    @Test fun uncorrelatedAuditRefuses() = refused("audit", "audit-actor", "duplicate", "namespace", "old-audit")
    @Test fun aliasedAuditFileRefuses() = refused("symlink", "hardlink")
    @Test fun aliasedActorsRefuse() = refused("alias")
    private fun refused(vararg faults: String) {
        for (fault in faults) Fixture(true,fault).apply {
            assertFails(fault) { prepare() }
            assertFalse(Files.exists(slot.resolve("principal-admission.result.json")))
            assertFalse(Files.exists(dir.resolve("native-bao-inputs")))
        }
    }
}
