package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

/** Fixed legacy test runner dispatch. Only the selected production workspace can reach
 * the normal runtime's held maintenance scope; request records do not authorize effects. */
internal object LegacyDisposableMaintenance {
    private val json = Json { encodeDefaults = true }
    private val digest = Regex("[a-f0-9]{64}")
    private val generation = Regex("q-[a-f0-9]{12}")
    private val outcomes = setOf("PASS", "FAIL", "CANCEL")
    private const val scope = "private-generation-test/v1"
    internal const val NO_CAPABILITY = "no-authorized-legacy-disposable-reclaimer"
    internal const val UNKNOWN_OWNER = "abandoned-owner-and-children-not-established"

    @Serializable internal data class Blocked(val workspace: String, val reason: String,
        val generation: String? = null, val enrollmentSha256: String? = null,
        val requestSha256: String? = null, val status: String = "BLOCKED", val schemaVersion: Int = 1)

    @Serializable private data class Cleared(val workspace: String, val generation: String, val enrollmentSha256: String,
        val requestSha256: String?, val clearanceSha256: String, val status: String = "CLEARED", val schemaVersion: Int = 1)

    private fun absent(path: Path): Boolean = try {
        Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        false
    } catch (_: NoSuchFileException) { true }

    private fun workspace(raw: String): Path {
        val path = Path.of(raw)
        require(path.toString() == raw && raw.length in 2..4096) { "Noncanonical legacy test workspace" }
        ReleasePrivateFiles.directory(path)
        return path
    }

    private fun records(raw: ByteArray) = json.parseToJsonElement(raw.decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun JsonObject.string(key: String) = getValue(key).jsonPrimitive.also { require(it.isString) }.content
    private fun JsonObject.isVersionOne() = this["schemaVersion"] == JsonPrimitive(1)

    internal data class RuntimeHooks(val check: () -> Unit,
        val reclaim: (String, String, String) -> LegacyDisposableResourceReclaimer.Result)

    internal fun dispatch(args: List<String>, out: (String) -> Unit) = dispatch(args,out,null)

    internal fun dispatch(args: List<String>, out: (String) -> Unit, live: RuntimeHooks?) {
        when {
            args.size == 2 && args[0] == "check" -> {
                val root = workspace(args[1])
                val reply = if (root == DisposableTestAdmission.workspace && live != null) {
                    live.check()
                    Blocked(root.toString(), "legacy-disposable-scope-admitted", status="ADMITTED")
                } else Blocked(root.toString(), NO_CAPABILITY)
                out(json.encodeToString(reply))
            }
            args.size == 5 && args[0] == "reconcile" -> {
                val root = workspace(args[1])
                val envelope = reconcile(root,args[2],args[3],args[4])
                if (root != DisposableTestAdmission.workspace || live == null) out(json.encodeToString(envelope))
                else {
                    val decision = live.reclaim(args[2],args[3],args[4])
                    if (decision.status == "CLEARED") {
                        val clearance = requireNotNull(decision.clearanceSha256)
                        val file = root.resolve(args[2]).resolve("legacy-cleanup-clearance.json")
                        require(digest.matches(clearance) && ReleaseLocks.sha256(ReleasePrivateFiles.read(file)) == clearance)
                        out(json.encodeToString(Cleared(root.toString(),args[2],args[3],envelope.requestSha256,clearance)))
                    } else {
                        require(decision.status == "BLOCKED" && decision.clearanceSha256 == null)
                        out(json.encodeToString(envelope.copy(reason=requireNotNull(decision.blocker))))
                    }
                }
            }
            else -> error("Invalid legacy disposable maintenance command")
        }
    }

    private fun reconcile(root: Path, name: String, enrollmentSha: String, cause: String): Blocked {
        require(generation.matches(name) && digest.matches(enrollmentSha) && (cause in outcomes || cause == "ABANDONED")) {
            "Invalid legacy test reconciliation identity"
        }
        val dir = root.resolve(name)
        val disposition = ReleasePrivateFiles.read(dir.resolve("disposition.json"), 16384)
        require(ReleaseLocks.sha256(disposition) == enrollmentSha) { "Changed legacy test enrollment" }
        val enrollment = records(disposition)
        val identity = Files.readAttributes(root, "unix:dev,ino", NOFOLLOW_LINKS)
        val expectedIdentity = JsonArray(listOf("dev", "ino").map { JsonPrimitive((identity.getValue(it) as Number).toLong()) })
        require(enrollment.keys == setOf("schemaVersion", "scope", "disposition", "generation", "artifact", "workspace",
            "workspaceIdentity", "definitionSha256", "store", "owner") && enrollment.isVersionOne() &&
            enrollment.string("scope") == scope && enrollment.string("disposition") == "DISPOSABLE" &&
            enrollment.string("generation") == name && enrollment.string("workspace") == root.toString() &&
            enrollment["workspaceIdentity"] == expectedIdentity && enrollment.string("store") == RuntimeStore.LEGACY.name &&
            enrollment.string("artifact") == root.resolveSibling("p0v3-generation-${name.removePrefix("q-")}").toString() &&
            digest.matches(enrollment.string("definitionSha256"))) { "Foreign legacy test enrollment" }
        val original = enrollment.getValue("owner").jsonObject
        require(original.keys == setOf("bootId", "pid", "startTicks", "pidNamespace") &&
            original.string("bootId").matches(Regex("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}")) &&
            original.getValue("pid").jsonPrimitive.long > 1 && original.getValue("startTicks").jsonPrimitive.long > 0 &&
            original.getValue("pidNamespace").jsonArray.let { ns -> ns.size == 2 && ns.all { it.jsonPrimitive.long >= 0 } }) {
            "Invalid legacy test owner binding"
        }
        val requestFile = dir.resolve("retirement-request.json")
        if (cause == "ABANDONED") {
            require(absent(requestFile)) { "Completed legacy test cannot be treated as abandoned" }
            return Blocked(root.toString(), UNKNOWN_OWNER, name, enrollmentSha)
        }
        val requestBytes = ReleasePrivateFiles.read(requestFile, 16384)
        val request = records(requestBytes)
        require(request.keys == setOf("schemaVersion", "generation", "enrollmentSha256", "outcome", "bundleSha256") &&
            request.isVersionOne() && request.string("generation") == name && request.string("enrollmentSha256") == enrollmentSha &&
            request.string("outcome") == cause && (request["bundleSha256"] == JsonNull ||
            digest.matches(request.string("bundleSha256")))) { "Foreign legacy test retirement request" }
        return Blocked(root.toString(), NO_CAPABILITY, name, enrollmentSha, ReleaseLocks.sha256(requestBytes))
    }
}
