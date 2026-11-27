package net.datamancy.platform

import java.nio.channels.Channels
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.READ
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

@Serializable internal data class PortableSitePolicy(
    val schemaVersion: Int = 1, val siteId: String, val profile: String,
    val privateDomain: String, val publicActivation: Boolean = false,
    val rssPublication: Boolean = false)

@Serializable internal data class PortablePathDigest(val path: String, val sha256: String)

@Serializable internal data class PortableHostBootstrap(
    val schemaVersion: Int = 1, val siteId: String, val sitePolicySha256: String,
    val releaseManifestSha256: String, val ownerUid: Long, val ownerGid: Long,
    val dataRoot: String, val runtimeRoot: String, val releaseRoot: String,
    val tools: Map<String, PortablePathDigest>)

/** Serialized discriminator: not an authority. A consumer must reopen the named site
 * and compare every field before using the portable branch. */
@Serializable data class PortableRunBinding(val siteId: String, val generation: String,
    val sitePolicySha256: String, val releaseManifestSha256: String, val candidateSha256: String)

/** Derived run paths; not a replacement for opening trusted authority at a process boundary. */
internal data class PortableInstallContext internal constructor(
    val policy: PortableSitePolicy, val bootstrap: PortableHostBootstrap,
    val candidateSha256: String, val generation: String, internal val detachedFixture: Boolean = false) {
    val binding: PortableRunBinding get() = PortableRunBinding(policy.siteId,generation,
        bootstrap.sitePolicySha256,bootstrap.releaseManifestSha256,candidateSha256)
    val dataRoot: Path get() = Path.of(bootstrap.dataRoot)
    val runRoot: Path get() = Path.of(bootstrap.runtimeRoot)
    val releaseRoot: Path get() = Path.of(bootstrap.releaseRoot)
    val generationBase: Path get() = dataRoot.resolve("releases")
    val generationRoot: Path get() = generationBase.resolve(generation)
    val memberBase: Path get() = dataRoot.resolve("members")
    val member: String get() = "$generation-v2"
    val memberRoot: Path get() = memberBase.resolve(member)
    val sourceRoot: Path get() = dataRoot.resolve("sources").resolve(generation)
    val custodyRoot: Path get() = dataRoot.resolve("custody")
}

/** Compact on-disk authority is canonical; this also rejects duplicate JSON keys,
 * explicit null substitutes, alternate type encodings and ambiguous escape forms. */
internal object PortableInstallContract {
    const val PROFILE = "private-native-bao-principals-v2"
    private val site = Regex("[a-z](?:[a-z0-9-]{0,10}[a-z0-9])?")
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    internal val digest = Regex("[a-f0-9]{64}")
    internal val runId = Regex("q-[a-f0-9]{12}")
    private val toolRole = Regex("[a-z][a-z0-9-]{0,31}")
    private val reserved = listOf(Path.of("/etc"), Path.of("/proc"), Path.of("/sys"), Path.of("/dev"))
    private val authorityBase = Path.of("/etc/p0-v3/sites")
    internal val json = Json { encodeDefaults = true; ignoreUnknownKeys = false }

    private fun ordered(value: JsonElement): JsonElement = when (value) {
        is JsonObject -> JsonObject(value.toSortedMap().mapValues { ordered(it.value) })
        is JsonArray -> JsonArray(value.map(::ordered))
        else -> value
    }
    fun canonical(value: JsonElement): ByteArray = ordered(value).toString().encodeToByteArray()
    fun policyBytes(policy: PortableSitePolicy): ByteArray {
        validate(policy)
        return canonical(json.encodeToJsonElement(policy))
    }
    fun policySha256(policy: PortableSitePolicy): String = ReleaseLocks.sha256(policyBytes(policy))
    fun candidateSha256(policy: PortableSitePolicy, releaseManifestSha256: String): String {
        require(digest.matches(releaseManifestSha256))
        return ReleaseLocks.sha256(canonical(buildJsonObject {
            put("schemaVersion",1); put("profile",policy.profile)
            put("releaseManifestSha256",releaseManifestSha256)
            put("sitePolicySha256",policySha256(policy))
        }))
    }
    fun validate(policy: PortableSitePolicy) {
        require(policy.schemaVersion == 1 && site.matches(policy.siteId) && policy.profile == PROFILE &&
            !policy.publicActivation && !policy.rssPublication) { "Invalid portable private site policy" }
        val labels = policy.privateDomain.split('.')
        require(policy.privateDomain.length <= 240 && labels.size >= 2 && labels.all(label::matches) &&
            labels.last().any { it in 'a'..'z' }) { "Portable site needs a canonical private DNS domain" }
    }
    fun absolute(raw: String): Path {
        val p = Path.of(raw)
        require(p.isAbsolute && p.nameCount > 0 && p.normalize() == p && p.toString() == raw &&
            raw.none { it.isISOControl() } && p.none { it.toString().startsWith(".") }) { "Noncanonical portable path" }
        return p
    }
    fun socket(raw: String): Path = absolute(raw).also {
        require(raw.encodeToByteArray().size <= 107) { "Portable Unix socket path exceeds AF_UNIX pathname limit" }
    }
    /** Pure producer validation; this never grants access to on-host authority. */
    internal fun project(policy: PortableSitePolicy, bootstrap: PortableHostBootstrap, generation: String): PortableInstallContext {
        require(runId.matches(generation) && bootstrap.schemaVersion == 1 && bootstrap.siteId == policy.siteId &&
            bootstrap.sitePolicySha256 == policySha256(policy) && digest.matches(bootstrap.releaseManifestSha256) &&
            bootstrap.ownerUid in 1..2147483647 && bootstrap.ownerGid in 1..2147483647) { "Portable bootstrap/site/run mismatch" }
        val roots = listOf(bootstrap.dataRoot,bootstrap.runtimeRoot,bootstrap.releaseRoot).map(::absolute)
        for (a in roots.indices) {
            require(roots.indices.none { a != it && roots[a].startsWith(roots[it]) }) { "Overlapping portable root roles" }
            require(reserved.none { roots[a].startsWith(it) || it.startsWith(roots[a]) }) { "Reserved portable root" }
        }
        bootstrap.tools.forEach { (role,input) ->
            require(toolRole.matches(role) && digest.matches(input.sha256))
            val path = absolute(input.path)
            if (role == "ci-account") require(path == authorityBase.resolve(policy.siteId).resolve("ci-account.json")) {
                "CI account descriptor must use its fixed site authority path"
            } else require(roots.take(2).none(path::startsWith) && reserved.none(path::startsWith)) {
                "Tool inside mutable or reserved root"
            }
        }
        return PortableInstallContext(policy,bootstrap,candidateSha256(policy,bootstrap.releaseManifestSha256),generation)
    }
    private fun metadata(path: Path): Map<String, Any> = Files.readAttributes(path,"unix:mode,uid,gid,nlink,dev,ino,size",NOFOLLOW_LINKS)
    private fun attr(m: Map<String, Any>, key: String) = (m.getValue(key) as Number).toLong()
    private fun rootedChain(path: Path, uid: Long) {
        require(path.toRealPath() == path) { "Aliased bootstrap directory" }
        for (part in generateSequence(path) { it.parent }) {
            val m = metadata(part)
            require(Files.isDirectory(part,NOFOLLOW_LINKS) && attr(m,"uid") == uid && attr(m,"mode") and 0x12L == 0L) {
                "Unsafe trusted bootstrap ancestor"
            }
        }
    }
    private fun readAuthority(path: Path, uid: Long): ByteArray {
        require(path.toRealPath() == path)
        val before = metadata(path)
        require(Files.isRegularFile(path,NOFOLLOW_LINKS) && attr(before,"uid") == uid && attr(before,"nlink") == 1L &&
            attr(before,"mode") and 0xE12L == 0L && attr(before,"size") in 1..65536) { "Unsafe bootstrap authority file" }
        val bytes = Files.newByteChannel(path,setOf(READ,NOFOLLOW_LINKS)).use {
            Channels.newInputStream(it).readNBytes(65537)
        }
        require(metadata(path) == before && bytes.size.toLong() == attr(before,"size")) { "Bootstrap authority changed during read" }
        return bytes
    }
    internal inline fun <reified T> decodeCanonical(data: ByteArray): T {
        val doc = json.decodeFromString<T>(data.decodeToString(throwOnInvalidSequence = true))
        require(canonical(json.encodeToJsonElement(doc)).contentEquals(data)) { "Noncanonical portable authority encoding" }
        return doc
    }
    /** Only production entry: no authority path, UID, root or environment override. */
    fun open(siteId: String, generation: String): PortableInstallContext {
        require(site.matches(siteId) && runId.matches(generation))
        val base = authorityBase.resolve(siteId)
        rootedChain(base,0)
        val bootstrap = decodeCanonical<PortableHostBootstrap>(readAuthority(base.resolve("bootstrap.json"),0))
        val policy = decodeCanonical<PortableSitePolicy>(readAuthority(base.resolve("policy.json"),0))
        require(policy.siteId == siteId)
        val selected = project(policy,bootstrap,generation)
        rootedChain(selected.releaseRoot,0)
        require(selected.dataRoot.toRealPath() == selected.dataRoot && selected.runRoot.toRealPath() == selected.runRoot)
        for (root in listOf(selected.dataRoot, selected.runRoot)) {
            val m = metadata(root)
            require(Files.isDirectory(root,NOFOLLOW_LINKS) && attr(m,"uid") == bootstrap.ownerUid &&
                attr(m,"gid") == bootstrap.ownerGid && attr(m,"mode") and 0xFFFL == 0x1C0L) { "Unsafe portable owner root" }
            rootedChain(requireNotNull(root.parent),0)
        }
        return selected
    }
    fun reopen(binding: PortableRunBinding): PortableInstallContext = open(binding.siteId,binding.generation).also {
        require(it.binding == binding) { "Foreign or stale portable run binding" }
    }
    /** Pure fixture reader. No production caller can use this to choose host authority. */
    internal fun detached(policyBytes: ByteArray, bootstrapBytes: ByteArray, generation: String, fixture: Path): PortableInstallContext {
        require(absolute(fixture.toString()) == fixture)
        val selected = project(decodeCanonical(policyBytes),decodeCanonical(bootstrapBytes),generation)
        require(listOf(selected.dataRoot,selected.runRoot,selected.releaseRoot).all { it != fixture && it.startsWith(fixture) })
        require(selected.bootstrap.tools.values.all { absolute(it.path).startsWith(fixture) })
        return selected.copy(detachedFixture = true)
    }
}
