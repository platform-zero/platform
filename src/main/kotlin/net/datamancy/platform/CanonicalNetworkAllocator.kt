package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import kotlinx.serialization.json.*

/** Explicit allocation for a fresh batch only. The supplement is an operator-approved
 * pool list, not something derived from current occupancy. Observations detect drift;
 * they do not confer exclusion against DHCP or nonparticipating writers. */
internal object CanonicalNetworkAllocator {
    private const val spare = 8
    private val json = Json
    private val digest = Regex("[a-f0-9]{64}")
    private val nativeName = Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
    private val v4 = Regex("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")
    private val prefix = Regex("0|[1-9][0-9]?")
    internal data class Block(val base: Long, val bits: Int) {
        val size: Long get() = 1L shl (32-bits)
        val last: Long get() = base+size-1
        init { require(bits in 0..32 && base in 0..0xffffffffL && base % size == 0L) }
        fun contains(other: Block) = base<=other.base && last>=other.last
        fun overlaps(other: Block) = base<=other.last && other.base<=last
        fun cidr() = (3 downTo 0).joinToString(".") { ((base shr (it*8)) and 255).toString() }+"/$bits"
    }
    internal data class Pool(val base: Block,val bits: Int)
    private val original=Pool(cidr("10.203.0.0/16"),24)
    private val defaultNetwork=cidr("10.204.0.0/24")
    private val privateBases=listOf(cidr("10.0.0.0/8"),cidr("172.16.0.0/12"),cidr("192.168.0.0/16"))
    internal data class Policy(val pools: List<Pool>,val observation: String)
    internal data class Network(val id: String,val subnets: List<Block>,val observation: String)
    internal data class Snapshot(val policy: Policy,val configured: Map<String,Network>,val hostClaims: Set<Block>)
    internal data class Demand(val name: String,val endpoints: Int)
    internal data class Plan(val assigned: Map<String,Block>,val reserve: List<Block>)
    internal class Fixture(val read: () -> Snapshot,val requireOwner: () -> Unit = {})

    private fun ip(text: String): Long {
        require(v4.matches(text)) { "Noncanonical IPv4 address" }
        return text.split('.').fold(0L) { total,part -> total*256+part.toInt().also { require(it<=255) } }
    }
    internal fun cidr(text: String, networkOnly: Boolean = true): Block {
        val parts=text.split('/')
        require(parts.size==2 && prefix.matches(parts[1])) { "Invalid IPv4 CIDR" }
        val address=ip(parts[0]); val bits=parts[1].toInt()
        require(bits in 0..32)
        val mask=1L shl (32-bits)
        val base=address/mask*mask
        require(!networkOnly || base==address) { "IPv4 CIDR has host bits set" }
        return Block(base,bits)
    }
    private fun JsonObject.string(key: String) = getValue(key).jsonPrimitive.also { require(it.isString) }.content
    private fun JsonObject.number(key: String) = getValue(key).jsonPrimitive.also {
        require(!it.isString && prefix.matches(it.content))
    }.content.toInt()
    internal fun policy(raw: ByteArray?, identity: String = "absent"): Policy {
        if (raw==null) return Policy(listOf(original),identity)
        require(raw.size in 1..16384)
        val text=raw.decodeToString(throwOnInvalidSequence=true)
        val obj=json.parseToJsonElement(text).jsonObject
        require(obj.keys==setOf("schemaVersion","pools") && obj.number("schemaVersion")==1)
        val items=obj.getValue("pools").jsonArray
        // The schema has no escapable string values. Reject escaped keys and duplicate
        // members even though JsonObject itself would discard duplicates.
        require('\\' !in text && Regex("\"[^\"]*\"\\s*:").findAll(text).count()==2+2*items.size && items.size<=16)
        val supplement=items.map { item ->
            val pool=item.jsonObject
            require(pool.keys==setOf("base","size"))
            val base=cidr(pool.string("base")); val bits=pool.number("size")
            require(bits in 24..28 && base.bits<=bits && privateBases.any { it.contains(base) } &&
                !base.overlaps(original.base) && !base.overlaps(defaultNetwork)) { "Invalid or protected supplemental IPv4 pool" }
            Pool(base,bits)
        }
        require(supplement.indices.none { i -> supplement.drop(i+1).any { it.base.overlaps(supplement[i].base) } } &&
            (supplement+original).sumOf { 1L shl (it.bits-it.base.bits) }<=65536) { "Overlapping or oversized supplemental capacity" }
        return Policy(listOf(original)+supplement.sortedBy { it.base.base },"$identity:${ReleaseLocks.sha256(raw)}")
    }

    internal fun plan(demand: List<Demand>, observed: Snapshot): Plan {
        require(demand.isNotEmpty() && demand.size<=128 && demand.map { it.name }.distinct().size==demand.size &&
            demand.all { nativeName.matches(it.name) && it.endpoints>=0 && it.name !in observed.configured }) {
            "Target network already exists or demand is not an exact fresh batch"
        }
        val occupied=(observed.configured.values.flatMap { it.subnets }+observed.hostClaims+defaultNetwork).sortedBy { it.base }
        // Coalesce claims first so overlap checks stay bounded even for a large inventory.
        val intervals=mutableListOf<Pair<Long,Long>>()
        for (block in occupied) {
            val last=intervals.lastOrNull()
            if (last!=null && block.base<=last.second+1) intervals[intervals.lastIndex]=last.first to maxOf(last.second,block.last)
            else intervals+=block.base to block.last
        }
        fun clear(block: Block): Boolean {
            var low=0; var high=intervals.size
            while (low<high) {
                val mid=(low+high) ushr 1
                if (intervals[mid].second<block.base) low=mid+1 else high=mid
            }
            return low==intervals.size || intervals[low].first>block.last
        }
        val available=observed.policy.pools.flatMap { pool ->
            val size=1L shl (32-pool.bits)
            (pool.base.base..pool.base.last step size).mapNotNull { start -> Block(start,pool.bits).takeIf(::clear) }
        }.sortedWith(compareByDescending<Block> { it.bits }.thenBy { it.base }).toMutableList()
        require(available.size>=demand.size+spare) { "Canonical IPv4 capacity short: ${available.size} free, ${demand.size} requested plus $spare spare" }
        val selected=mutableMapOf<String,Block>()
        for ((name,endpoints) in demand.sortedByDescending { it.endpoints }) {
            val slot=available.indexOfFirst { it.size-3>=endpoints } // network, gateway, broadcast
            require(slot>=0) { "No admitted free IPv4 block has sufficient endpoint room" }
            selected[name]=available.removeAt(slot)
        }
        return Plan(demand.associate { it.name to selected.getValue(it.name) },available.take(spare))
    }

    /** Baseline plus exactly our ACKed config rows. Never silently replan or accept changed IDs. */
    internal class Guard(private val initial: Snapshot,val plan: Plan) {
        private val added=linkedMapOf<String,Network>()
        private fun sameInputs(now: Snapshot) {
            require(initial.policy==now.policy && initial.hostClaims==now.hostClaims) { "Network policy or host route/address observations drifted" }
        }
        fun check(now: Snapshot) {
            sameInputs(now)
            require(now.configured==initial.configured+added) { "Canonical network configurations drifted; do not replay" }
        }
        fun accept(name: String,id: String,now: Snapshot) {
            sameInputs(now)
            val row=requireNotNull(now.configured[name]) { "Created network config absent; original wait is not an ACK" }
            require(name !in added && name !in initial.configured && row.id==id && row.subnets==listOf(plan.assigned.getValue(name)) &&
                now.configured==initial.configured+added+(name to row) && now.configured.values.count { it.id==id }==1) {
                "Created config does not join the planned subnet and original ACK"
            }
            added[name]=row
        }
    }

    private val sterile=mapOf("LANG" to "C.UTF-8","LC_ALL" to "C.UTF-8")
    private val info=listOf("info","--format","json")
    internal data class DirectoryPin(val directory: Boolean, val exactPath: Boolean, val uid: Long, val mode: Long,
        val device: Long, val inode: Long)

    /** Fixed non-portable arrangement: the controller owns the protected project root;
     * root owns every component below it. Portable continues to trust root to /. */
    private val projectRoot = Path.of("/mnt/media/p0-v3")
    internal fun fixedBoundary(paths: List<Path>, owner: Long, observe: (Path) -> DirectoryPin): List<DirectoryPin> {
        val expected = listOf(projectRoot,projectRoot.resolve("runtime-stores"),
            projectRoot.resolve("runtime-stores/canonical-v2"),projectRoot.resolve("runtime-stores/canonical-v2/networks"))
        require(paths == expected && owner >= 0) { "Unknown non-portable canonical store boundary" }
        return paths.mapIndexed { index,path -> observe(path).also {
            require(it.directory && it.exactPath && it.uid == (if (index==0) owner else 0L) &&
                it.mode and 0x12L == 0L && it.inode > 0L) { "Untrusted fixed canonical directory custody" }
        } }
    }
    private fun directoryPin(path: Path): DirectoryPin {
        val attrs = attributes(path)
        return DirectoryPin(Files.isDirectory(path,NOFOLLOW_LINKS),path.toRealPath()==path,
            number(attrs,"uid"),number(attrs,"mode"),number(attrs,"dev"),number(attrs,"ino"))
    }
    private inline fun <T> gate(nonPortable: Boolean, stage: String, action: () -> T): T {
        if (!nonPortable) return action()
        try { return action() } catch (error: Exception) {
            if (error is InterruptedException) Thread.currentThread().interrupt()
            // A fixed stage code is safe for the runner to surface; never emit engine payloads.
            throw IllegalStateException("canonical-allocator-$stage",error)
        }
    }
    internal fun read(host: PortableHostRuntime?, commands: RuntimeCommands): Snapshot {
        val store=RuntimeStore.CANONICAL_V2
        val fixed = host==null
        val module=if (host==null) store.module else store.module(host)
        val networkRoot=Path.of(if (host==null) store.network else store.network(host))
        fun boundary() = fixedBoundary(listOf(projectRoot,module.parent.parent,module.parent,networkRoot),
            com.sun.security.auth.module.UnixSystem().uid,::directoryPin)
        val anchors = if (fixed) gate(true,"fixed-boundary",::boundary) else null
        val ready = module.resolveSibling("ready")
        fun fixedFilePins(): List<Map<String,Any>> {
            require(module == projectRoot.resolve("runtime-stores/canonical-v2/containers.conf"))
            val before = listOf(attributes(module),attributes(ready))
            store.verifyConfiguration()
            require(before == listOf(attributes(module),attributes(ready))) { "Fixed store file changed during verification" }
            return before
        }
        val filePins = gate(fixed,"store-pins") {
            if (host==null) fixedFilePins()
            else {
                store.verifyConfiguration(host)
                null
            }
        }
        val policyPath=module.resolveSibling("network-pools.json")
        val plannedPolicy=gate(fixed,"policy") { readPolicy(policyPath,verifyRootAncestors=!fixed) }
        gate(fixed,"engine-info") {
            val details=successful(commands.run(info)).jsonObject
            require(details.getValue("host").jsonObject.string("networkBackend")=="netavark") { "Canonical network backend not verified" }
        }
        val configured=gate(fixed,"configured") { readConfigured(networkRoot,verifyRootAncestors=!fixed) }
        val claims=gate(fixed,"host-claims") {
            val tool=Path.of("/usr/sbin/ip").toRealPath()
            PortableHostRuntime.requireRootAncestors(tool.parent)
            val toolBefore=attributes(tool)
            require(Files.isRegularFile(tool,NOFOLLOW_LINKS) && number(toolBefore,"uid")==0L &&
                number(toolBefore,"mode") and 0x12L==0L && Files.isExecutable(tool))
            fun hostJson(args: List<String>)=successful(PortableHostCommand(listOf(tool.toString())+args,sterile).run(10,2_000_000)).jsonArray
            hostClaims(hostJson(listOf("-j","-4","route","show","table","all")),
                hostJson(listOf("-j","-4","address","show"))).also { require(toolBefore==attributes(tool)) }
        }
        gate(fixed,"stability") {
            require(readPolicy(policyPath,verifyRootAncestors=!fixed)==plannedPolicy &&
                readConfigured(networkRoot,verifyRootAncestors=!fixed)==configured) { "Network admission inputs changed during readback" }
            if (fixed) {
                require(filePins==fixedFilePins() && anchors==boundary()) {
                    "Fixed canonical store boundary or pinned configuration changed during readback"
                }
            }
        }
        return Snapshot(plannedPolicy,configured,claims)
    }
    private fun successful(result: RuntimeCommandResult): JsonElement {
        require(result.exitCode==0 && result.output.length in 1..2_000_000) { "Canonical inventory readback failed or exceeded its bound" }
        return json.parseToJsonElement(result.output)
    }
    internal fun hostClaims(routes: JsonArray,addresses: JsonArray): Set<Block> = buildSet {
        for (route in routes) {
            val row=route.jsonObject
            val dst=row.string("dst")
            if (dst !in setOf("default","0.0.0.0/0")) add(cidr(if ('/' in dst) dst else "$dst/32"))
        }
        require(addresses.isNotEmpty()) { "Empty host interface inventory is not a proof" }
        for (iface in addresses) for (addr in iface.jsonObject.getValue("addr_info").jsonArray) {
            val row=addr.jsonObject
            require(row.string("family")=="inet")
            add(cidr("${row.string("local")}/${row.number("prefixlen")}",networkOnly=false))
            row["peer"]?.let { peer ->
                require(peer.jsonPrimitive.isString)
                val value=peer.jsonPrimitive.content
                add(cidr(if ('/' in value) value else "$value/32",networkOnly=false))
            }
        }
    }
    private fun attributes(path: Path)=Files.readAttributes(path,"unix:dev,ino,uid,nlink,mode,size,lastModifiedTime,ctime",NOFOLLOW_LINKS)
    private fun number(attrs: Map<String,Any>,key: String)=(attrs.getValue(key) as Number).toLong()
    private fun identity(attrs: Map<String,Any>)="${attrs.getValue("dev")}:${attrs.getValue("ino")}:${attrs.getValue("lastModifiedTime")}:${attrs.getValue("ctime")}"
    private fun file(path: Path,attrs: Map<String,Any>,max: Int,policy: Boolean): ByteArray {
        val mode=number(attrs,"mode")
        require(Files.isRegularFile(path,NOFOLLOW_LINKS) && number(attrs,"uid")==0L && number(attrs,"nlink")==1L &&
            (if (policy) mode and 0xfffL==420L else mode and 0x12L==0L) && number(attrs,"size") in 1..max.toLong()) {
            "Untrusted canonical network input"
        }
        val raw=Files.newInputStream(path,NOFOLLOW_LINKS).use { it.readNBytes(max+1) }
        require(raw.size.toLong()==number(attrs,"size") && attrs==attributes(path)) { "Canonical network input changed during read" }
        return raw
    }
    private fun readPolicy(path: Path, verifyRootAncestors: Boolean): Policy {
        if (verifyRootAncestors) PortableHostRuntime.requireRootAncestors(path.parent)
        val attrs=try { attributes(path) } catch (_: NoSuchFileException) { return policy(null) }
        return policy(file(path,attrs,16384,true),identity(attrs))
    }
    private fun readConfigured(root: Path, verifyRootAncestors: Boolean): Map<String,Network> {
        if (verifyRootAncestors) PortableHostRuntime.requireRootAncestors(root)
        val entries=Files.newDirectoryStream(root,"*.json").use { it.take(65537).sorted() }
        require(entries.size<=65536)
        val result=linkedMapOf<String,Network>()
        val ids=mutableSetOf<String>()
        for (path in entries) {
            val attrs=attributes(path); val bytes=file(path,attrs,262144,false)
            val row=json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
            val name=row.string("name"); val id=row.string("id")
            require(nativeName.matches(name) && digest.matches(id) && ids.add(id) && name !in result)
            val subnets=subnets(row)
            require(subnets.isNotEmpty() || row["ipam_options"]?.jsonObject?.get("driver")?.jsonPrimitive?.content in setOf("none","dhcp") ||
                row["subnets"]?.jsonArray?.any { ':' in it.jsonObject.string("subnet") }==true) { "Configured network subnet inventory incomplete" }
            result[name]=Network(id,subnets,"${identity(attrs)}:${ReleaseLocks.sha256(bytes)}")
        }
        return result
    }
    internal fun subnets(row: JsonObject): List<Block> = row["subnets"]?.jsonArray.orEmpty().mapNotNull {
        val value=it.jsonObject.string("subnet")
        if (':' !in value) cidr(value) else {
            val parts=value.split('/')
            require(parts.size==2 && parts[0].matches(Regex("[a-fA-F0-9:]+")) && parts[1].toIntOrNull() in 0..128 &&
                java.net.InetAddress.getByName(parts[0]) is java.net.Inet6Address)
            null
        }
    }
}
