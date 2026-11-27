package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

/** Reclaims only the disposable rows of the normal 5/7-test owner ledger. The caller
 * authenticates the sealed bundle, retirement request/abandonment, complete member
 * isolation, and existing RSS/generation/member lock cohort before entering. */
internal object LegacyDisposableResourceReclaimer {
    private val json = Json { encodeDefaults = true }
    private val mode = listOf(DisposableTestResourceLedger.Kind.CONTAINER,
        DisposableTestResourceLedger.Kind.SECRET,DisposableTestResourceLedger.Kind.NETWORK)
    @Serializable internal data class Result(val status: String, val clearanceSha256: String? = null, val blocker: String? = null)
    @Serializable private data class Target(val name: String, val id: String, val readbackSha256: String)
    @Serializable private data class Batch(val schemaVersion: Int = 1, val planSha256: String, val kind: String, val targets: List<Target>)
    @Serializable private data class BatchResult(val schemaVersion: Int = 1, val intentSha256: String,
        val evidence: String, val stdoutSha256: String? = null)
    @Serializable private data class Clearance(val schemaVersion: Int = 1, val generation: String, val enrollmentSha256: String,
        val planSha256: String, val batches: List<String>, val disposableAbsent: List<Target>)
    private class Blocked(val reason: String) : IllegalStateException(reason)
    private inline fun <reified T> bytes(record: T) = json.encodeToString(record).encodeToByteArray()
    private fun hash(raw: ByteArray) = ReleaseLocks.sha256(raw)
    private fun JsonObject.text(k: String) = getValue(k).jsonPrimitive.also { require(it.isString) }.content

    fun reclaim(ledger: DisposableTestResourceLedger, commands: RuntimeCommands, recheck: () -> Unit): Result =
        reclaimAt(DisposableTestAdmission.workspace.resolve(ledger.plan.generation),ledger,commands,recheck)

    internal fun reclaimAt(root: Path, ledger: DisposableTestResourceLedger, commands: RuntimeCommands, recheck: () -> Unit): Result = try {
        run(root,ledger,commands,recheck)
    } catch (e: Exception) {
        if (e is InterruptedException) Thread.currentThread().interrupt()
        Result("BLOCKED", blocker=if (e is Blocked) e.reason else "legacy-exact-cleanup-proof-refused")
    }

    /** Immutable identity projection shared with the real create ACK writer. Mutable
     * network endpoint and container runtime state must not change an ownership receipt. */
    private fun canonical(node: JsonElement): JsonElement = when(node) {
        is JsonObject -> JsonObject(node.toSortedMap().mapValues { canonical(it.value) })
        is JsonArray -> JsonArray(node.map(::canonical))
        else -> node
    }
    internal fun identityProjection(kind: DisposableTestResourceLedger.Kind, observed: JsonObject): JsonObject = canonical(when (kind) {
        DisposableTestResourceLedger.Kind.CONTAINER -> JsonObject(observed.filterKeys { it in setOf("Id","Name","Image","Config","HostConfig") })
        DisposableTestResourceLedger.Kind.NETWORK -> JsonObject(observed.filterKeys { it in setOf("name","id","driver","network_interface",
            "created","subnets","ipv6_enabled","internal","dns_enabled","ipam_options","options","labels","network_dns_servers") })
        else -> observed
    }).jsonObject

    /** No command has been issued if the held controller authenticates this separate
     * early-failure premise. Never use it for an incomplete prepare or stage attempt. */
    fun clearNoAttempt(generation: String, enrollmentSha256: String, evidenceSha256: String,
        recheck: () -> Unit): Result {
        require(generation.matches(Regex("q-[0-9a-f]{12}")) && listOf(enrollmentSha256,evidenceSha256).all {
            it.matches(Regex("[0-9a-f]{64}")) })
        val root = DisposableTestAdmission.workspace.resolve(generation)
        recheck()
        val file = root.resolve("legacy-cleanup-clearance.json")
        require(InstallationNetworkLedger.absent(root.resolve("resource-plan.json")))
        val record = bytes(Clearance(generation=generation,enrollmentSha256=enrollmentSha256,
            planSha256=evidenceSha256,batches=emptyList(),disposableAbsent=emptyList()))
        if (InstallationNetworkLedger.absent(file)) ReleasePrivateFiles.save(file,record)
        else require(ReleasePrivateFiles.read(file).contentEquals(record))
        return Result("CLEARED",hash(record))
    }

    private fun run(root: Path, ledger: DisposableTestResourceLedger, commands: RuntimeCommands, recheck: () -> Unit): Result {
        recheck()
        require(ledger.plan.store == RuntimeStore.LEGACY && root.fileName.toString() == ledger.plan.generation)
        ReleasePrivateFiles.directory(root)
        val planHash = hash(bytes(ledger.plan))
        val records = ledger.read()
        val disposable = records.filter { it.resource.disposition == DisposableTestResourceLedger.Disposition.DISPOSABLE }
        if (disposable.any { it.resource.kind !in mode }) throw Blocked("unsupported-disposable-resource-kind")
        if (records.any { it.state == DisposableTestResourceLedger.State.UNCERTAIN }) throw Blocked("original-legacy-create-outcome-uncertain")
        val selected = disposable.filter { it.ack != null }
        require(disposable.all { r -> r.resource.selector.matches(Regex("[a-z0-9-]{1,220}")) &&
            r.resource.selector.startsWith("p0v3-live-${r.resource.member}-") })
        require(selected.groupBy { it.resource.kind }.values.all { rows -> rows.map { it.ack!!.exactId }.distinct().size == rows.size })
        val batches = mode.flatMap { kind -> selected.filter { it.resource.kind == kind }.chunked(32).map { rows ->
            kind to rows
        } }
        val memberNames = records.map { it.resource.member }.distinct()
        require(memberNames.size in 1..7)
        fun observedOwnedContainers(): Set<String> = memberNames.flatMap { name ->
            val result = commands.run(listOf("ps","--all","--no-trunc","--filter",
                "label=io.p0v3.private-deployment=$name","--format","{{.ID}}"))
            require(result.exitCode == 0 && result.output.length <= 65536) { "Legacy owner-filtered all-state view incomplete" }
            result.output.lineSequence().filter { it.isNotBlank() }.onEach {
                require(it.matches(Regex("[a-f0-9]{64}"))) { "Owner-filtered container ID is not exact" }
            }.toList()
        }.also { require(it.distinct().size == it.size) }.toSet()
        val plannedContainerIds = selected.filter { it.resource.kind == DisposableTestResourceLedger.Kind.CONTAINER }
            .map { it.ack!!.exactId }.toSet()
        if (!plannedContainerIds.containsAll(observedOwnedContainers())) throw Blocked("unacknowledged-legacy-container-present")
        fun present(kind: DisposableTestResourceLedger.Kind, selector: String): Boolean =
            when(commands.run(listOf(kind.name.lowercase(),"exists",selector)).exitCode) {
                0 -> true
                1 -> false
                else -> throw Blocked("legacy-${kind.name.lowercase()}-existence-unobservable")
            }
        fun absent(row: DisposableTestResourceLedger.Record) = !present(row.resource.kind,row.resource.selector) &&
            (row.ack == null || !present(row.resource.kind,row.ack.exactId))
        fun readback(row: DisposableTestResourceLedger.Record, actual: JsonObject) {
            val r = row.resource; val kind = r.kind; val ack = checkNotNull(row.ack)
            val (name,nativeId,labels) = when(kind) {
                DisposableTestResourceLedger.Kind.CONTAINER -> Triple(actual.text("Name").removePrefix("/"),actual.text("Id"),
                    actual.getValue("Config").jsonObject.getValue("Labels").jsonObject)
                DisposableTestResourceLedger.Kind.NETWORK -> Triple(actual.text("name"),actual.text("id"),actual.getValue("labels").jsonObject)
                DisposableTestResourceLedger.Kind.SECRET -> Triple(actual.getValue("Spec").jsonObject.text("Name"),actual.text("ID"),
                    actual.getValue("Spec").jsonObject.getValue("Labels").jsonObject)
                else -> error("Unsupported disposable kind")
            }
            require(name == r.selector && nativeId == ack.exactId && labels.text("io.p0v3.private-deployment") == r.member &&
                labels.text("io.p0v3.runtime-fingerprint") == r.expectedContractSha256 &&
                hash(identityProjection(kind,actual).toString().encodeToByteArray()) == ack.readbackSha256) {
                "Original legacy exact identity or immutable configuration drifted"
            }
            if (kind == DisposableTestResourceLedger.Kind.CONTAINER) {
                val state = actual.getValue("State").jsonObject
                require(state["Running"] == JsonPrimitive(false) && state.text("Status") in setOf("configured","created","exited","stopped")) {
                    "Original disposable consumer not quiescent"
                }
            }
        }
        fun targets(rows: List<DisposableTestResourceLedger.Record>) = rows.map {
            val ack = checkNotNull(it.ack); Target(it.resource.selector,ack.exactId,ack.readbackSha256)
        }
        val pending = mutableSetOf<Int>()
        val allTargets = targets(selected)
        val completed = mutableListOf<String>()
        // Authenticate the entire effect plan and existing journals before any removal.
        for ((index,pair) in batches.withIndex()) {
            recheck()
            val (kind,rows) = pair
            val batch = Batch(planSha256=planHash,kind=kind.name,targets=targets(rows))
            val intent = root.resolve("legacy-cleanup-$index.intent.json")
            val wait = root.resolve("legacy-cleanup-$index.result.json")
            if (!InstallationNetworkLedger.absent(intent)) {
                require(ReleasePrivateFiles.read(intent).contentEquals(bytes(batch)))
                if (!rows.all(::absent)) throw Blocked("original-legacy-${kind.name.lowercase()}-remove-uncertain")
                val expected = hash(bytes(batch))
                if (InstallationNetworkLedger.absent(wait))
                    ReleasePrivateFiles.save(wait,bytes(BatchResult(intentSha256=expected,evidence="reconciled-absence")))
                val raw = ReleasePrivateFiles.read(wait)
                val result = json.decodeFromString<BatchResult>(raw.decodeToString(throwOnInvalidSequence=true))
                require(raw.contentEquals(bytes(result)) && result.schemaVersion == 1 && result.intentSha256 == expected &&
                    (result.evidence == "reconciled-absence" && result.stdoutSha256 == null ||
                        result.evidence == "original-direct-zero" && result.stdoutSha256?.matches(Regex("[a-f0-9]{64}")) == true))
                completed += hash(raw)
            } else {
                require(InstallationNetworkLedger.absent(wait))
                val observation = commands.run(listOf(kind.name.lowercase(),"inspect")+rows.map { it.ack!!.exactId })
                require(observation.exitCode == 0 && observation.output.length <= 2_000_000)
                val actuals = json.parseToJsonElement(observation.output).jsonArray.map { it.jsonObject }
                require(actuals.size == rows.size)
                val idKey = when(kind) {
                    DisposableTestResourceLedger.Kind.CONTAINER -> "Id"
                    DisposableTestResourceLedger.Kind.NETWORK -> "id"
                    else -> "ID"
                }
                val byId = actuals.associateBy { it.text(idKey) }
                require(byId.size == rows.size)
                rows.forEach { readback(it,byId.getValue(it.ack!!.exactId)) }
                pending += index
            }
        }
        if (disposable.filter { it.ack == null }.any { !absent(it) }) throw Blocked("unacknowledged-legacy-object-present")
        require(pending.isEmpty() || pending == (pending.first()..batches.lastIndex).toSet()) { "Legacy batch journal is not a completed prefix" }
        for (index in pending.sorted()) {
            recheck()
            require(ledger.read() == records) { "Original legacy resource ledger changed" }
            val (kind,rows) = batches[index]
            val batch = Batch(planSha256=planHash, kind=kind.name, targets=targets(rows))
            val intent = root.resolve("legacy-cleanup-$index.intent.json")
            val result = root.resolve("legacy-cleanup-$index.result.json")
            ReleasePrivateFiles.save(intent,bytes(batch))
            recheck()
            val direct = commands.run(listOf(kind.name.lowercase(),"rm")+batch.targets.map { it.id })
            if (direct.exitCode != 0) throw Blocked("original-legacy-${kind.name.lowercase()}-remove-uncertain")
            val raw = bytes(BatchResult(intentSha256=hash(bytes(batch)),evidence="original-direct-zero",
                stdoutSha256=hash(direct.output.encodeToByteArray())))
            ReleasePrivateFiles.save(result,raw)
            completed += hash(raw)
        }
        // Final exact scope comparison, no inventory-wide scans. Retained/borrowed rows are untouched.
        recheck()
        require(ledger.read() == records && disposable.all(::absent) && observedOwnedContainers().isEmpty()) {
            "Legacy cleanup final set contains a disposable object"
        }
        val clearance = bytes(Clearance(generation=ledger.plan.generation,enrollmentSha256=ledger.plan.enrollmentSha256,
            planSha256=planHash,batches=completed,disposableAbsent=allTargets))
        val file = root.resolve("legacy-cleanup-clearance.json")
        if (InstallationNetworkLedger.absent(file)) ReleasePrivateFiles.save(file,clearance)
        else require(ReleasePrivateFiles.read(file).contentEquals(clearance))
        return Result("CLEARED",hash(clearance))
    }
}
