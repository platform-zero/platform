package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Append-only original effect custody for a specifically enrolled test run. The creator
 * writes intent before the effect and ACK only after the direct result and identity readback.
 * No maintenance or deletion in this type; caller holds the original owner locks. */
internal class DisposableTestResourceLedger private constructor(private val root: Path, val plan: Plan) {
    @Serializable enum class Kind { NETWORK, CONTAINER, VOLUME, SECRET, UNIT, RUNTIME_DIRECTORY, STORAGE, IMAGE, BACKUP, EVIDENCE }
    @Serializable enum class Disposition { DISPOSABLE, BORROWED, RETAINED_DATA, EVIDENCE }
    @Serializable data class Resource(val kind: Kind, val member: String, val logical: String, val selector: String,
        val disposition: Disposition, val expectedContractSha256: String)
    @Serializable data class Plan(val schemaVersion: Int = 1, val generation: String, val store: RuntimeStore,
        val enrollmentSha256: String, val bundleSha256: String?, val resources: List<Resource>)
    @Serializable data class Intent(val schemaVersion: Int = 1, val planSha256: String, val resource: Resource)
    @Serializable data class Ack(val schemaVersion: Int = 1, val intentSha256: String, val exactId: String,
        val readbackSha256: String)
    enum class State { NOT_ATTEMPTED, UNCERTAIN, ACKNOWLEDGED }
    data class Record(val resource: Resource, val state: State, val ack: Ack?)

    companion object {
        private const val FILE = "resource-plan.json"
        private const val MAX_BYTES = 2_000_000
        private val json = Json { encodeDefaults = true }
        private val sha = Regex("[a-f0-9]{64}")
        private val generation = Regex("q-[a-f0-9]{12}")
        private val role = Regex("[a-z][a-z0-9-]{0,99}")
        private inline fun <reified T> encode(value: T) = json.encodeToString(value).encodeToByteArray()
        private inline fun <reified T> decode(raw: ByteArray): T =
            json.decodeFromString<T>(raw.decodeToString(throwOnInvalidSequence = true)).also {
                require(encode(it).contentEquals(raw)) { "Test resource custody not canonical" }
            }
        fun declare(root: Path, plan: Plan): DisposableTestResourceLedger {
            validate(root, plan)
            ReleasePrivateFiles.save(root.resolve(FILE), encode(plan))
            return open(root, plan.enrollmentSha256)
        }
        fun open(root: Path, enrollmentSha256: String): DisposableTestResourceLedger {
            ReleasePrivateFiles.directory(root)
            val plan = decode<Plan>(ReleasePrivateFiles.read(root.resolve(FILE), MAX_BYTES))
            validate(root, plan)
            require(plan.enrollmentSha256 == enrollmentSha256) { "Test resource plan belongs to a different enrollment" }
            return DisposableTestResourceLedger(root, plan)
        }
        private fun validate(root: Path, plan: Plan) {
            require(plan.schemaVersion == 1 && plan.store == RuntimeStore.LEGACY && generation.matches(plan.generation) &&
                root.fileName.toString() == plan.generation && sha.matches(plan.enrollmentSha256) &&
                (plan.bundleSha256 == null || sha.matches(plan.bundleSha256)))
            require(plan.resources.size in 1..4096 && plan.resources.map { Triple(it.member, it.kind, it.logical) }.toSet().size == plan.resources.size)
            val owned = plan.resources.filter { it.disposition != Disposition.BORROWED }
            require(owned.map { it.kind to it.selector }.toSet().size == owned.size)
            plan.resources.forEach { row ->
                require((row.member == plan.generation || row.member.startsWith("${plan.generation}-")) &&
                    role.matches(row.member) && role.matches(row.logical) && row.selector.length in 1..1024 &&
                    row.selector.none(Char::isISOControl) && sha.matches(row.expectedContractSha256))
                when (row.kind) {
                    Kind.VOLUME, Kind.BACKUP, Kind.STORAGE -> require(row.disposition != Disposition.DISPOSABLE)
                    Kind.IMAGE -> require(row.disposition == Disposition.BORROWED)
                    Kind.EVIDENCE -> require(row.disposition == Disposition.EVIDENCE)
                    else -> Unit
                }
            }
        }
        private fun validAck(ack: Ack, row: Resource, intent: ByteArray): Boolean {
            if (ack.schemaVersion != 1 || ack.intentSha256 != ReleaseLocks.sha256(intent) || !sha.matches(ack.readbackSha256)) return false
            return when (row.kind) {
                Kind.NETWORK, Kind.CONTAINER, Kind.IMAGE -> sha.matches(ack.exactId)
                Kind.SECRET -> ack.exactId.matches(Regex("[a-f0-9]{25,64}"))
                else -> ack.exactId.length in 1..1024 && ack.exactId.none(Char::isISOControl)
            }
        }
    }

    private val planRaw = encode(plan)
    private fun requirePlan() {
        require(ReleasePrivateFiles.read(root.resolve(FILE), MAX_BYTES).contentEquals(planRaw)) { "Test resource plan drifted" }
    }
    private fun paths(row: Resource): Pair<Path, Path> {
        val index = plan.resources.indexOf(row)
        require(index >= 0) { "Undeclared test resource" }
        return root.resolve("resource-$index.intent.json") to root.resolve("resource-$index.ack.json")
    }
    private fun expected(row: Resource) = encode(Intent(planSha256 = ReleaseLocks.sha256(planRaw), resource = row))

    fun reserve(row: Resource): String {
        requirePlan()
        val (intent, ack) = paths(row)
        require(InstallationNetworkLedger.absent(intent) && InstallationNetworkLedger.absent(ack)) {
            "Original test resource attempt already exists; do not replay"
        }
        val exact = expected(row)
        ReleasePrivateFiles.save(intent, exact)
        return ReleaseLocks.sha256(exact)
    }

    fun acknowledge(row: Resource, originalIntentSha256: String, exactId: String, readbackSha256: String): Ack {
        requirePlan()
        val (intent, ack) = paths(row)
        val raw = ReleasePrivateFiles.read(intent, 8192)
        require(raw.contentEquals(expected(row))) { "Original test resource intent changed" }
        val result = Ack(intentSha256 = originalIntentSha256, exactId = exactId, readbackSha256 = readbackSha256)
        require(validAck(result, row, raw)) { "Test resource ACK not joined to exact native identity" }
        ReleasePrivateFiles.save(ack, encode(result))
        return result
    }

    fun read(): List<Record> {
        requirePlan()
        return plan.resources.map { row ->
            val (intent, ack) = paths(row)
            if (InstallationNetworkLedger.absent(intent)) {
                require(InstallationNetworkLedger.absent(ack)) { "Test resource ACK has no original intent" }
                Record(row, State.NOT_ATTEMPTED, null)
            } else {
                val raw = ReleasePrivateFiles.read(intent, 8192)
                require(raw.contentEquals(expected(row))) { "Original test resource intent changed" }
                if (InstallationNetworkLedger.absent(ack)) Record(row, State.UNCERTAIN, null)
                else {
                    val observed = decode<Ack>(ReleasePrivateFiles.read(ack, 8192))
                    require(validAck(observed, row, raw)) { "Changed original test resource ACK" }
                    Record(row, State.ACKNOWLEDGED, observed)
                }
            }
        }
    }
}
