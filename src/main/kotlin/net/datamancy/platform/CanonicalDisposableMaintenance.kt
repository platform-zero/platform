package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

/** Narrow canonical experiment: one internal network, optionally one inert container
 * using an existing immutable image with no declared volumes. No production service,
 * installed unit, persistent storage, arbitrary command, or retained-generation adoption. */
internal object CanonicalDisposableMaintenance {
    val workspace: Path = Path.of("/mnt/media/p0-v3/image-acquisition-receipts/private-generation-canonical-test-workspace")
    private val json = Json { encodeDefaults = true }
    private val q = Regex("q-[a-f0-9]{12}")
    private val id = Regex("[a-f0-9]{64}")
    private val image = Regex("sha256:[a-f0-9]{64}")
    private const val ownerLabel = "io.p0v3.disposable-test-run"
    private const val digestLabel = "io.p0v3.disposable-test-enrollment"
    private val bootFile = Path.of("/proc/sys/kernel/random/boot_id")

    @Serializable internal data class Report(val status: String, val generation: String? = null,
        val enrollmentSha256: String? = null, val clearanceSha256: String? = null, val blocker: String? = null,
        val networkId: String? = null, val containerId: String? = null, val reused: Boolean = false,
        val outcome: String? = null)
    @Serializable private data class Plan(val enrollmentSha256: String, val network: String, val subnet: String,
        val container: String?, val imageId: String?)
    @Serializable private data class Attempt(val planSha256: String, val kind: String, val name: String, val id: String? = null)
    @Serializable private data class Ack(val intentSha256: String, val nativeId: String, val configSha256: String? = null)
    @Serializable private data class Reuse(val networkAckSha256: String, val containerAckSha256: String?)
    @Serializable private data class Retirement(val enrollmentSha256: String, val outcome: String, val reused: Boolean)
    @Serializable private data class Removal(val intentSha256: String, val evidence: String)
    @Serializable private data class Clean(val enrollmentSha256: String, val outcome: String, val reused: Boolean,
        val networkId: String?, val containerId: String?)

    /** Call under the fixed production generation mutation exclusion. The Python runner
     * is the immediate parent and holds its stable workspace lock across this call. */
    fun run(workspace: Path, generation: String, operation: String, commands: RuntimeCommands,
        enrollmentSha256: String? = null, imageId: String? = null): Report {
        require(workspace == this.workspace) { "Unexpected canonical test workspace" }
        val parent = ProcessHandle.current().parent().orElseThrow().pid()
        fun held() {
            require(QuadletNativeLockProof.heldBy(workspace.resolve("workspace.lock"), parent)) {
                "Canonical test runner workspace lock not held by original parent"
            }
        }
        val capacity = { CanonicalNetworkAllocator.read(null, commands) }
        held()
        if (operation == "check") {
            require(generation == "-" && enrollmentSha256 == null && imageId == null)
            requireFloors(workspace)
            val snapshot = capacity()
            CanonicalNetworkAllocator.plan(listOf(CanonicalNetworkAllocator.Demand("p0v3-disposable-preflight", 1)), snapshot)
            return Report("READY")
        }
        require(q.matches(generation) && enrollmentSha256 != null && id.matches(enrollmentSha256))
        require(operation in setOf("open","reuse","reconcile") && (imageId == null || image.matches(imageId)) &&
            (operation !in setOf("reuse", "reconcile") || imageId == null))
        val root = workspace.resolve(generation)
        val disposition = ReleasePrivateFiles.read(root.resolve("disposition.json"), 16384)
        require(hash(disposition) == enrollmentSha256)
        val record = objectOf(disposition)
        val owner = record.getValue("owner").jsonObject
        val originalPid = owner.getValue("pid").jsonPrimitive.long
        val originalTicks = owner.getValue("startTicks").jsonPrimitive.long
        fun verifyRecord() {
            held()
            require(ReleasePrivateFiles.read(root.resolve("disposition.json"), 16384).contentEquals(disposition) &&
                record["schemaVersion"] == JsonPrimitive(1) && record.text("scope") == "private-generation-test/v1" &&
                record.text("workspace") == workspace.toString() && record.text("store") == RuntimeStore.CANONICAL_V2.name &&
                record["workspaceIdentity"] == identity(workspace) && record.text("generation") == generation &&
                record.text("disposition") == "DISPOSABLE" && id.matches(record.text("definitionSha256")) &&
                record.text("artifact") == workspace.resolveSibling("p0v3-generation-${generation.removePrefix("q-")}").toString() &&
                owner.text("bootId") == Files.readString(bootFile).trim() &&
                owner["pidNamespace"] == identity(Path.of("/proc/self/ns/pid"), follow = true) && originalPid > 1 && originalTicks > 0) {
                "Foreign canonical disposition or unobservable original owner namespace"
            }
        }
        verifyRecord()
        val request = root.resolve("retirement-request.json")
        val definitionFile = root.resolve("smoke-definition.json")
        val definition = if (operation != "reconcile" || !absent(root.resolve("plan.json"))) {
            ReleasePrivateFiles.read(definitionFile, 16384).also { raw ->
                require(hash(raw) == record.text("definitionSha256")) { "Canonical smoke definition changed" }
                val selected = objectOf(raw)
                require(selected.keys == setOf("scope","operation","borrowedImageId") &&
                    selected.text("scope") == "canonical-network-lifecycle-smoke/v1" &&
                    selected.text("operation") in setOf("open-reuse","fail-after-open"))
                val borrowed = selected["borrowedImageId"].let { if (it == JsonNull) null else selected.text("borrowedImageId") }
                require((borrowed == null || image.matches(borrowed)) && (operation != "open" || borrowed == imageId)) {
                    "Borrowed image differs from sealed smoke definition"
                }
            }
        } else null
        var retirementOutcome: String? = null
        if (operation == "reconcile") {
            if (!absent(request)) {
                val r = objectOf(ReleasePrivateFiles.read(request,16384))
                require(r["schemaVersion"] == JsonPrimitive(1) && r.text("generation") == generation &&
                    r.text("enrollmentSha256") == enrollmentSha256 && r.text("outcome") in setOf("PASS","FAIL","CANCEL"))
                retirementOutcome = r.text("outcome")
            }
            if (originalPid == parent && QuadletNativeLockProof.startTicks(parent) == originalTicks) {
                require(retirementOutcome != null) { "Active owner has not requested canonical retirement" }
            } else {
                // An inaccessible/reused PID is not assumed dead: namespace and boot joined above,
                // and a visible reused PID has different kernel start ticks.
                val proc = Path.of("/proc/$originalPid")
                require(absent(proc) || QuadletNativeLockProof.startTicks(originalPid) != originalTicks) {
                    "Original canonical test owner still present"
                }
            }
        } else {
            require(parent == originalPid && QuadletNativeLockProof.startTicks(parent) == originalTicks && absent(request)) {
                "Canonical exercise does not own the original enrollment"
            }
        }
        return ReleasePrivateFiles.locked(root) {
            Episode(root, generation, enrollmentSha256, commands, capacity) {
                verifyRecord()
                if (definition != null) require(ReleasePrivateFiles.read(definitionFile, 16384).contentEquals(definition))
                requireFloors(workspace)
            }.execute(operation, imageId, retirementOutcome)
        }
    }

    private fun identity(path: Path, follow: Boolean = false): JsonArray {
        val options = if (follow) emptyArray() else arrayOf(NOFOLLOW_LINKS)
        val attrs = Files.readAttributes(path, "unix:dev,ino", *options)
        return JsonArray(listOf("dev","ino").map { JsonPrimitive((attrs.getValue(it) as Number).toLong()) })
    }
    private fun requireFloors(root: Path) {
        val mem = Files.readAllLines(Path.of("/proc/meminfo")).single { it.startsWith("MemAvailable:") }
            .trim().split(Regex("\\s+"))[1].toLong()
        require(mem >= 16384L * 1024 && Files.getFileStore(root).usableSpace >= 10240L * 1024 * 1024 &&
            Files.getFileStore(Path.of(RuntimeStore.CANONICAL_V2.graph)).usableSpace >= 10240L * 1024 * 1024) {
            "Canonical disposable test resource floors not met"
        }
    }
    private fun absent(path: Path): Boolean = try {
        Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS); false
    } catch (_: NoSuchFileException) { true }
    internal fun canonicalImageId(observed: String): String {
        val hex = observed.removePrefix("sha256:")
        require(id.matches(hex)) { "Unsupported native image identity" }
        return "sha256:$hex"
    }
    private fun hash(raw: ByteArray) = ReleaseLocks.sha256(raw)
    private fun objectOf(raw: ByteArray) = json.parseToJsonElement(raw.decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.also { require(it.isString) }.content
    private inline fun <reified T> bytes(record: T) = json.encodeToString(record).encodeToByteArray()

    internal fun exerciseFixture(root: Path, generation: String, enrollmentSha256: String, operation: String,
        commands: RuntimeCommands, capacity: () -> CanonicalNetworkAllocator.Snapshot, imageId: String? = null,
        retirementOutcome: String? = null): Report = ReleasePrivateFiles.locked(root) {
        Episode(root,generation,enrollmentSha256,commands,capacity) {}.execute(operation,imageId,retirementOutcome)
    }

    private class Episode(val root: Path, val generation: String, val enrollment: String,
        val commands: RuntimeCommands, val capacity: () -> CanonicalNetworkAllocator.Snapshot, val held: () -> Unit) {
        private val netName = "p0v3-disposable-$generation-network"
        private val ctrName = "p0v3-disposable-$generation-consumer"
        private val labels = mapOf(ownerLabel to generation,digestLabel to enrollment)
        private val labelArgs = labels.map { "--label=${it.key}=${it.value}" }
        private fun reply(kind: String, query: String, name: String): JsonObject {
            val result = commands.run(listOf(kind,query,name))
            require(result.exitCode == 0 && result.output.length <= 65536) { "Exact disposable $kind observation failed" }
            return json.parseToJsonElement(result.output).jsonArray.single().jsonObject
        }
        private inline fun <reified T> read(file: String): T? = root.resolve(file).let {
            if (absent(it)) null else ReleasePrivateFiles.read(it,16384).let { raw ->
                json.decodeFromString<T>(raw.decodeToString(throwOnInvalidSequence = true)).also { x -> require(bytes(x).contentEquals(raw)) }
            }
        }
        private inline fun <reified T> save(file: String, value: T) = ReleasePrivateFiles.save(root.resolve(file),bytes(value))
        private fun requireLabels(observed: JsonObject) {
            require(labels.all { (k,v) -> observed[k] == JsonPrimitive(v) }) { "Foreign disposable resource labels" }
        }
        private fun containerExists(name: String): Boolean = when(commands.run(listOf("container","exists",name)).exitCode) {
            0 -> true; 1 -> false; else -> error("Disposable container existence uncertain")
        }
        private fun checkImage(imageId: String) {
            require(image.matches(imageId))
            val obj = reply("image","inspect",imageId)
            require(canonicalImageId(obj.text("Id")) == imageId)
            val declared = obj.getValue("Config").jsonObject["Volumes"]
            require(declared == null || declared == JsonNull || declared.jsonObject.isEmpty()) { "Borrowed image declares volumes" }
        }
        private fun netAck(plan: Plan, attempt: Attempt, now: CanonicalNetworkAllocator.Snapshot): Ack {
            val row = requireNotNull(now.configured[plan.network])
            val obj = reply("network","inspect",row.id)
            require(id.matches(row.id) && now.configured.values.count { it.id == row.id } == 1 &&
                row.subnets == listOf(CanonicalNetworkAllocator.cidr(plan.subnet)) && obj.text("id") == row.id &&
                obj.text("name") == plan.network && obj.text("driver") == "bridge" && obj["internal"] == JsonPrimitive(true))
            requireLabels(obj.getValue("labels").jsonObject)
            return Ack(hash(bytes(attempt)),row.id,InstallationNetworkLedger.configSha(row))
        }
        private fun containerAck(plan: Plan, attempt: Attempt): Ack {
            val obj = reply("container","inspect",requireNotNull(plan.container))
            val native = obj.text("Id")
            require(id.matches(native) && obj.text("Name").removePrefix("/") == plan.container && canonicalImageId(obj.text("Image")) == plan.imageId &&
                obj.getValue("State").jsonObject["Running"] == JsonPrimitive(false) &&
                obj.getValue("NetworkSettings").jsonObject.getValue("Networks").jsonObject.keys == setOf(plan.network) &&
                obj["Mounts"].let { it == null || it == JsonNull || it.jsonArray.isEmpty() }) { "Disposable consumer differs from its exact contract" }
            requireLabels(obj.getValue("Config").jsonObject.getValue("Labels").jsonObject)
            return Ack(hash(bytes(attempt)),native)
        }
        private fun report(clean: Clean) = Report("CLEARED",generation,enrollment,hash(bytes(clean)),
            networkId=clean.networkId,containerId=clean.containerId,reused=clean.reused,outcome=clean.outcome)
        fun execute(operation: String, imageId: String?, retirementOutcome: String?): Report = try {
            executeChecked(operation,imageId,retirementOutcome)
        } catch (e: Exception) {
            if (e is InterruptedException) Thread.currentThread().interrupt()
            Report("BLOCKED",generation,enrollment,blocker=when(e) {
                is Blocked -> e.reason
                else -> "canonical-disposable-${if (absent(root.resolve("plan.json"))) "preflight" else "reconciliation"}-refused"
            })
        }
        private fun executeChecked(operation: String, imageId: String?, retirementOutcome: String?): Report {
            require(q.matches(generation) && id.matches(enrollment))
            held()
            read<Clean>("clean.json")?.let {
                require(operation == "reconcile" && it.enrollmentSha256 == enrollment)
                return report(it)
            }
            if (operation == "reconcile") return reclaim(retirementOutcome)
            if (operation == "reuse") return reuse()
            require(operation in setOf("open","exercise","fail") && absent(root.resolve("plan.json")) &&
                absent(root.resolve("retired.json")))
            val initial = capacity()
            require(netName !in initial.configured)
            if (imageId != null) { checkImage(imageId); require(!containerExists(ctrName)) }
            val block = CanonicalNetworkAllocator.plan(listOf(CanonicalNetworkAllocator.Demand(netName,1)),initial)
            val guard = CanonicalNetworkAllocator.Guard(initial,block)
            val plan = Plan(enrollment,netName,block.assigned.getValue(netName).cidr(), imageId?.let { ctrName },imageId)
            save("plan.json",plan)
            val n = Attempt(hash(bytes(plan)),"network",netName)
            val c = if (imageId == null) null else Attempt(hash(bytes(plan)),"container",ctrName)
            var outcome = "FAIL"
            var opened = false
            try {
                held(); guard.check(capacity()); save("network.create.intent.json",n)
                val create = commands.run(listOf("network","create","--internal","--subnet",plan.subnet)+labelArgs+netName)
                if (create.exitCode != 0) throw Blocked("original-network-create-uncertain")
                val now = capacity()
                val network = netAck(plan,n,now)
                guard.accept(netName,network.nativeId,now)
                save("network.create.ack.json",network)
                if (c != null) {
                    held(); guard.check(capacity()); require(!containerExists(ctrName)); save("container.create.intent.json",c)
                    val make = commands.run(listOf("container","create","--pull=never","--name",ctrName,"--network",netName)+
                        labelArgs+listOf("--entrypoint","/bin/true",checkNotNull(imageId)))
                    if (make.exitCode != 0) throw Blocked("original-container-create-uncertain")
                    val actual = containerAck(plan,c)
                    require(make.output.trim() == actual.nativeId)
                    save("container.create.ack.json",actual)
                }
                if (operation == "open") {
                    opened = true
                    return Report("OPEN",generation,enrollment,networkId=network.nativeId,
                        containerId=read<Ack>("container.create.ack.json")?.nativeId)
                }
                outcome = if (operation == "exercise") "PASS" else "FAIL"
            } catch (e: Exception) {
                if (e is InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw e // The next owner reconciles after loss of the direct wait.
                }
                // A known workload failure still requests cleanup. Missing or ambiguous
                // create ACKs are detected by reclaim before the first removal.
            } finally {
                if (!opened) save("retired.json",Retirement(enrollment,outcome,false))
            }
            return reclaim(null)
        }
        private fun reuse(): Report {
            require(absent(root.resolve("retired.json"))) { "A retired run cannot reopen" }
            val plan = requireNotNull(read<Plan>("plan.json"))
            require(plan.enrollmentSha256 == enrollment && plan.network == netName &&
                (plan.container == null && plan.imageId == null || plan.container == ctrName && image.matches(plan.imageId.orEmpty())))
            val network = requireNotNull(read<Ack>("network.create.ack.json"))
            val n = Attempt(hash(bytes(plan)),"network",netName)
            require(read<Attempt>("network.create.intent.json") == n && netAck(plan,n,capacity()) == network)
            val consumer = if (plan.container != null) {
                val c = Attempt(hash(bytes(plan)),"container",ctrName)
                require(read<Attempt>("container.create.intent.json") == c)
                requireNotNull(read<Ack>("container.create.ack.json")).also { require(containerAck(plan,c) == it) }
            } else null
            held()
            val observed = Reuse(hash(bytes(network)),consumer?.let { hash(bytes(it)) })
            val existing = read<Reuse>("reuse.json")
            if (existing == null) save("reuse.json",observed) else require(existing == observed)
            return Report("OPEN",generation,enrollment,networkId=network.nativeId,containerId=consumer?.nativeId,reused=true)
        }
        private fun reclaim(retirementOutcome: String?): Report {
            held()
            require(retirementOutcome == null || retirementOutcome in setOf("PASS","FAIL","CANCEL"))
            val terminal = read<Retirement>("retired.json") ?: Retirement(enrollment,retirementOutcome ?: "ABANDONED",
                read<Reuse>("reuse.json") != null).also { save("retired.json",it) }
            require(terminal.enrollmentSha256 == enrollment)
            val plan = read<Plan>("plan.json")
            val clean = if (plan == null) {
                require(listOf("network","container").all { absent(root.resolve("$it.create.intent.json")) })
                Clean(enrollment,terminal.outcome,terminal.reused,null,null)
            } else {
                require(plan.enrollmentSha256 == enrollment && plan.network == netName &&
                    (plan.container == null && plan.imageId == null || plan.container == ctrName && image.matches(plan.imageId.orEmpty())))
                fun original(kind: String, name: String): Pair<Attempt,Ack>? {
                    val intent = read<Attempt>("$kind.create.intent.json")
                    val ack = read<Ack>("$kind.create.ack.json")
                    if (intent == null && ack == null) return null
                    if (intent == null || ack == null) throw Blocked("original-$kind-create-uncertain")
                    require(intent == Attempt(hash(bytes(plan)),kind,name) && ack.intentSha256 == hash(bytes(intent)) && id.matches(ack.nativeId))
                    return intent to ack
                }
                val net = original("network",netName)
                val ctr = original("container",ctrName)
                require(net != null || ctr == null)
                // Both original-create states checked before effect. Unknown is never replayed.
                val finalBefore = capacity()
                if (net == null) require(netName !in finalBefore.configured)
                if (ctr == null && plan.container != null) require(!containerExists(ctrName))
                fun remove(kind: String, owned: Pair<Attempt,Ack>, observe: () -> Ack?, isAbsent: () -> Boolean) {
                    held()
                    val act = Attempt(hash(bytes(plan)),kind,owned.first.name,owned.second.nativeId)
                    val intent = read<Attempt>("$kind.remove.intent.json")
                    val result = read<Removal>("$kind.remove.result.json")
                    if (intent != null || result != null) {
                        require(intent == act && (result == null || result.intentSha256 == hash(bytes(act)) &&
                            result.evidence in setOf("direct-zero-and-absent","reconciled-absence")))
                        if (!isAbsent()) throw Blocked("original-$kind-remove-uncertain")
                        if (result == null) save("$kind.remove.result.json",Removal(hash(bytes(act)),"reconciled-absence"))
                        return
                    }
                    require(observe() == owned.second) { "Owned $kind changed before cleanup" }
                    save("$kind.remove.intent.json",act)
                    held()
                    if (commands.run(listOf(kind,"rm",owned.second.nativeId)).exitCode != 0 || !isAbsent()) {
                        throw Blocked("original-$kind-remove-uncertain")
                    }
                    save("$kind.remove.result.json",Removal(hash(bytes(act)),"direct-zero-and-absent"))
                }
                if (ctr != null) remove("container",ctr,{ containerAck(plan,ctr.first) },
                    { !containerExists(ctrName) && !containerExists(ctr.second.nativeId) })
                if (net != null) remove("network",net,{ netAck(plan,net.first,capacity()) },{
                    val now = capacity()
                    netName !in now.configured && now.configured.values.none { it.id == net.second.nativeId }
                })
                // One final owner-scoped set readback; original receipts are retained.
                val final = capacity()
                require(netName !in final.configured && final.configured.values.none { it.id == net?.second?.nativeId } &&
                    (plan.container == null || !containerExists(ctrName) && (ctr == null || !containerExists(ctr.second.nativeId))))
                Clean(enrollment,terminal.outcome,terminal.reused,net?.second?.nativeId,ctr?.second?.nativeId)
            }
            save("clean.json",clean)
            return report(clean)
        }
    }
    private class Blocked(val reason: String) : IllegalStateException(reason)
}
