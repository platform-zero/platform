package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import kotlin.test.*

class CanonicalNetworkAllocatorTest {
    private val allocator=CanonicalNetworkAllocator
    private fun block(value: String)=allocator.cidr(value)
    private fun pool(vararg values: Pair<String,Int>)=allocator.policy(values.joinToString(",", "{\"schemaVersion\":1,\"pools\":[", "]}") {
        "{\"base\":\"${it.first}\",\"size\":${it.second}}"
    }.encodeToByteArray())
    private fun network(i:Int, cidr:String)=CanonicalNetworkAllocator.Network(i.toString(16).padStart(64,'0'),listOf(block(cidr)),"config-$i")
    private val filled=(0..255).associate { "protected-$it" to network(it,"10.203.$it.0/24") }
    private val demands=(0..36).map { CanonicalNetworkAllocator.Demand("batch-$it",if (it==0) 19 else 3) }

    @Test fun `fixed boundary admits controller-owned protected root and root-owned store descendants only`() {
        val base = Path.of("/mnt/media/p0-v3")
        val paths = listOf(base,base.resolve("runtime-stores"),base.resolve("runtime-stores/canonical-v2"),
            base.resolve("runtime-stores/canonical-v2/networks"))
        val entries = paths.mapIndexed { n,path -> path to CanonicalNetworkAllocator.DirectoryPin(true,true,
            if (n==0) 1000 else 0, 493,17,n+1L) }.toMap().toMutableMap()
        val pins = allocator.fixedBoundary(paths,1000,entries::getValue)
        assertEquals(listOf(1000L,0L,0L,0L),pins.map { it.uid })
        assertFailsWith<IllegalArgumentException> { allocator.fixedBoundary(paths,2000,entries::getValue) }
        assertFailsWith<IllegalArgumentException> { allocator.fixedBoundary(paths.dropLast(1)+base.resolve("foreign"),1000,entries::getValue) }
        for ((offset, invalid) in listOf(0 to pins[0].copy(mode=511),1 to pins[1].copy(uid=1000),
                2 to pins[2].copy(exactPath=false),3 to pins[3].copy(directory=false),3 to pins[3].copy(mode=509))) {
            entries[paths[offset]]=invalid
            assertFailsWith<IllegalArgumentException> { allocator.fixedBoundary(paths,1000,entries::getValue) }
            entries[paths[offset]]=pins[offset]
        }
        entries[paths.last()]=pins.last().copy(inode=99)
        assertNotEquals(pins,allocator.fixedBoundary(paths,1000,entries::getValue))
    }

    @Test fun `256 occupied originals refuse a new batch and 37 allocations retain exactly eight spare slots`() {
        val original=CanonicalNetworkAllocator.Snapshot(allocator.policy(null),filled,emptySet())
        assertFailsWith<IllegalArgumentException> { allocator.plan(demands,original) }
        val supplement=pool("172.28.0.0/27" to 27,"172.28.4.0/22" to 28)
        // 64 small slots minus 20 routed /28s leaves 44; one large slot makes 45 total.
        val routes=(0 until 20).map { block("172.28.${4+it/16}.${16*(it%16)}/28") }.toSet()
        val admitted=original.copy(policy=supplement,hostClaims=routes)
        val selected=allocator.plan(demands,admitted)
        assertEquals(demands.map { it.name },selected.assigned.keys.toList())
        assertEquals(block("172.28.0.0/27"),selected.assigned.getValue("batch-0"))
        assertEquals(8,selected.reserve.size)
        val blocks=selected.assigned.values+selected.reserve
        assertEquals(45,blocks.toSet().size)
        assertTrue(blocks.none { b -> routes.any(b::overlaps) || filled.values.any { b.overlaps(it.subnets.single()) } })
        assertFailsWith<IllegalArgumentException> { allocator.plan(demands,admitted.copy(hostClaims=routes+selected.reserve.first())) }
        assertFailsWith<IllegalArgumentException> { allocator.plan(demands,admitted.copy(policy=pool("172.28.4.0/22" to 28))) }
    }

    @Test fun `strict supplement schema and independent route address claims protect occupied space`() {
        for ((range,size) in listOf("10.203.0.0/16" to 24,"10.204.0.0/24" to 24,"8.0.0.0/8" to 28,
            "172.28.9.1/24" to 24,"172.28.0.0/16" to 23,"172.28.0.0/29" to 28,"10.0.0.0/9" to 28)) {
            assertFailsWith<IllegalArgumentException> { pool(range to size) }
        }
        assertFailsWith<IllegalArgumentException> { pool("172.25.0.0/16" to 24,"172.25.1.0/24" to 28) }
        assertFailsWith<IllegalArgumentException> { pool(*Array(17) { "172.26.$it.0/24" to 24 }) }
        val invalid=listOf("{\"pools\":[],\"schemaVersion\":1,\"schemaVersion\":1}",
            "{\"pools\":[],\"schemaVersion\":\"1\"}","{\"pools\":[],\"schemaVersion\":1,\"surprise\":true}","{}")
        invalid.forEach { raw -> assertFailsWith<IllegalArgumentException> { allocator.policy(raw.encodeToByteArray()) } }
        val routes=Json.parseToJsonElement("""[{"dst":"default"},{"dst":"10.203.0.128/25"},{"dst":"10.203.1.21"}]""").jsonArray
        val addresses=Json.parseToJsonElement("""[{"addr_info":[{"family":"inet","local":"10.203.2.22","prefixlen":24}]}]""").jsonArray
        val claims=allocator.hostClaims(routes,addresses)
        val plan=allocator.plan(listOf(CanonicalNetworkAllocator.Demand("new",1)),
            CanonicalNetworkAllocator.Snapshot(allocator.policy(null),emptyMap(),claims))
        assertEquals(block("10.203.3.0/24"),plan.assigned.getValue("new"))
        assertFailsWith<IllegalArgumentException> { allocator.hostClaims(routes,JsonArray(emptyList())) }
    }

    private fun fixture(body: (Path,Path,PrivateDeploymentSpec,String,Map<String,String>)->Unit) {
        val mode=PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val root=Files.createTempDirectory("canonical-allocation-test-",mode)
        try {
            val generation=Files.createDirectory(root.resolve("generation"),mode)
            val runtime=Files.createDirectory(root.resolve("runtime"),mode)
            val spec=FragmentAssemblyFixture.plan().specs.single()
            val member=Files.createDirectory(runtime.resolve(spec.name),mode)
            val inputs=PrivateDeployment.inputNames(spec).associateWith { name ->
                val raw="fixture:$name".encodeToByteArray()
                ReleasePrivateFiles.save(member.resolve(name),raw)
                ReleaseLocks.sha256(raw)
            }
            body(generation,runtime,spec,PrivateDeployment.expectedFingerprint(spec,inputs),inputs)
        } finally { FragmentAssemblyFixture.remove(root) }
    }

    @Test fun `capacity and any previous Huly intent stop before the first resource intent or command`() = fixture { generation,runtime,spec,fp,inputs ->
        val healthy=CanonicalNetworkAllocator.Snapshot(allocator.policy(null),filled,emptySet())
        val commands=RuntimeCommands { error("Preflight must precede any resource command") }
        val resources=RuntimeQuadletResources(generation,runtime,commands, allocationFixture=CanonicalNetworkAllocator.Fixture({healthy}))
        assertContains(assertFailsWith<IllegalArgumentException> { resources.provision(spec,fp,inputs) }.message.orEmpty(),"capacity short")
        assertTrue(Files.list(generation).use { it.findAny().isEmpty })
        val huly=generation.resolve("quadlet-resource-network-huly-data.intent.json")
        val prior="original Huly intent -- no acknowledgement".encodeToByteArray()
        ReleasePrivateFiles.save(huly,prior)
        val neverRead=RuntimeQuadletResources(generation,runtime,commands, allocationFixture=CanonicalNetworkAllocator.Fixture({error("Prior receipt must win")}))
        assertContains(assertFailsWith<IllegalArgumentException> { neverRead.provision(spec,fp,inputs) }.message.orEmpty(),"Prior Quadlet")
        assertContentEquals(prior,Files.readAllBytes(huly))
        assertEquals(1,Files.list(generation).use { it.count() })
    }

    @Test fun `created identity or host drift leaves original attempt unacknowledged with no second effect`() = fixture { generation,runtime,spec,fp,inputs ->
        val baseline=CanonicalNetworkAllocator.Snapshot(allocator.policy(null),emptyMap(),emptySet())
        var view=baseline
        var effects=0
        val first="p0v3-live-${spec.name}-${spec.networks.first()}"
        val native=network(400,"10.203.0.0/24")
        val commands=RuntimeCommands { args -> when (args[1]) {
            "exists" -> RuntimeCommandResult(1,"")
            "create" -> {
                effects++
                assertEquals(listOf("network","create","--internal","--subnet","10.203.0.0/24"),args.take(5))
                assertEquals(first,args.last())
                view=view.copy(configured=mapOf(first to native),hostClaims=setOf(block("10.203.1.128/25")))
                RuntimeCommandResult(0,first)
            }
            "inspect" -> RuntimeCommandResult(0,"""[{"name":"$first","id":"${native.id}","driver":"bridge","internal":true,"ipv6_enabled":false,"subnets":[{"subnet":"10.203.0.0/24"}],"labels":{"io.p0v3.private-deployment":"${spec.name}","io.p0v3.runtime-fingerprint":"$fp"}}]""")
            else -> error("Unexpected resource command")
        } }
        val fixture=CanonicalNetworkAllocator.Fixture({view})
        val resources=RuntimeQuadletResources(generation,runtime,commands, allocationFixture=fixture)
        assertContains(assertFailsWith<IllegalArgumentException> { resources.provision(spec,fp,inputs) }.message.orEmpty(),"drifted")
        assertEquals(1,effects)
        assertTrue(Files.exists(generation.resolve("quadlet-network-allocation.intent.json")))
        assertTrue(Files.exists(generation.resolve("quadlet-resource-network-${spec.networks.first()}.intent.json")))
        assertFalse(Files.exists(generation.resolve("quadlet-resource-network-${spec.networks.first()}.result.json")))
        assertFailsWith<IllegalArgumentException> { resources.provision(spec,fp,inputs) }
        assertEquals(1,effects)
    }

    @Test fun `guard admits only exact joined new config and retains protected IDs`() {
        val occupied=network(400,"10.203.100.0/24")
        val initial=CanonicalNetworkAllocator.Snapshot(allocator.policy(null),mapOf("protected" to occupied),emptySet())
        val plan=allocator.plan(listOf(CanonicalNetworkAllocator.Demand("new",2)),initial)
        val guard=CanonicalNetworkAllocator.Guard(initial,plan)
        val joined=network(401,plan.assigned.getValue("new").cidr())
        assertFailsWith<IllegalArgumentException> { guard.accept("new",joined.id,initial.copy(configured=mapOf("new" to joined))) }
        assertFailsWith<IllegalArgumentException> { guard.accept("new",occupied.id,initial.copy(configured=initial.configured+("new" to joined))) }
        val accepted=initial.copy(configured=initial.configured+("new" to joined))
        guard.accept("new",joined.id,accepted)
        guard.check(accepted)
        assertFailsWith<IllegalArgumentException> { guard.check(accepted.copy(configured=accepted.configured+("protected" to occupied.copy(observation="changed")))) }
    }
}
