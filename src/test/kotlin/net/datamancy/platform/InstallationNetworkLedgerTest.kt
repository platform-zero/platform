package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import kotlin.test.*

class InstallationNetworkLedgerTest {
    private val ledger=InstallationNetworkLedger
    private val allocator=CanonicalNetworkAllocator
    private val json=Json { encodeDefaults=true }
    private val mode=PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private fun block(text: String)=allocator.cidr(text)
    private inline fun <reified T> write(path: Path,value: T)=ReleasePrivateFiles.save(path,json.encodeToString(value).encodeToByteArray())

    private inner class Fixture(val root: Path) {
        val assembly=FragmentAssemblyFixture.plan()
        val spec=assembly.specs.single()
        val generation=Files.createDirectory(root.resolve(assembly.generation.id),mode)
        val runtime=Files.createDirectory(root.resolve("runtime"),mode)
        val member=Files.createDirectory(runtime.resolve(spec.name),mode)
        val inputs=PrivateDeployment.inputNames(spec).associateWith { file ->
            val raw="ledger:$file".encodeToByteArray(); ReleasePrivateFiles.save(member.resolve(file),raw); ledger.sha(raw)
        }
        val fp=PrivateDeployment.expectedFingerprint(spec,inputs)
        val pin=GenerationPin(assembly.generation.members.single(),"a".repeat(64),inputs,fp,spec)
        val bundle=GenerationBundle(assembly.generation,listOf(pin),0)
        val bundlePath=generation.resolve("bundle.json")
        val originalInstallIntent=generation.resolve("quadlet-install-${spec.name}.intent.json")
        val originalInstallResult=generation.resolve("quadlet-install-${spec.name}.result.json")
        val installation:Int get() = createCalls.count { it.first()=="network" }
        val net=linkedMapOf<String,CanonicalNetworkAllocator.Network>()
        val protected=linkedMapOf<String,CanonicalNetworkAllocator.Network>()
        val other=linkedMapOf<Pair<String,String>,String>()
        val createCalls=mutableListOf<List<String>>()
        var inventories=0
        var ownerAllowed=true
        var interruptBetween=false
        var loseWait=false
        var labelsWrong=false
        val firstRole=spec.networks.first()
        val firstResult=generation.resolve("quadlet-resource-network-$firstRole.result.json")
        val firstIntent=generation.resolve("quadlet-resource-network-$firstRole.intent.json")
        val generationSha: String
        init {
            write(bundlePath,bundle); generationSha=ledger.sha(Files.readAllBytes(bundlePath))
            val rendered=RuntimeQuadlets.render(spec)
            val destinations=rendered.files.mapKeys { ledger.installDestination(it.key).toString() }
            write(originalInstallIntent,QuadletInstallIntent(generation=assembly.generation.id,member=spec.name,bundleSha256=generationSha,
                specSha256=rendered.specSha256,filesSha256=destinations.mapValues { ledger.sha(it.value.encodeToByteArray()) },
                stagedDestinations=destinations.keys.toList()))
            write(originalInstallResult,QuadletInstallResult(intentSha256=ledger.sha(Files.readAllBytes(originalInstallIntent)),
                installedAuditSha256=spec.processes.associate { it.id to "e".repeat(64) }))
        }
        fun state(): CanonicalNetworkAllocator.Snapshot {
            inventories++
            return CanonicalNetworkAllocator.Snapshot(allocator.policy(null),protected+net,emptySet())
        }
        fun fillExcept(choices: Set<String>) {
            for (i in 0..255) {
                val cidr="10.203.$i.0/24"
                if (cidr in choices || net.values.any { it.subnets.single().cidr()==cidr }) continue
                protected["foreign-$i"]=CanonicalNetworkAllocator.Network((i+10000).toString(16).padStart(64,'0'),listOf(block(cidr)),
                    ledger.sha("foreign-$i".encodeToByteArray()))
            }
        }
        private val fake=RuntimeCommands { args ->
            assertTrue(ownerAllowed)
            val kind=args[0]
            check(kind in setOf("network","volume","secret"))
            when (args[1]) {
                "exists" -> RuntimeCommandResult(if (args[2] in net || kind to args[2] in other) 0 else 1,"")
                "create" -> {
                    createCalls+=args
                    val name=if(kind=="secret") args[args.lastIndex-1] else args.last()
                    if(kind=="network") {
                        assertEquals(listOf("network","create","--internal","--subnet"),args.take(4))
                        check(name !in net)
                        val subnet=block(args[4]); val id=(1000+net.size).toString(16).padStart(64,'0')
                        net[name]=CanonicalNetworkAllocator.Network(id,listOf(subnet),ledger.sha("cfg-$name-$id".encodeToByteArray()))
                        if(loseWait) throw IllegalStateException("Fixture direct wait lost after create")
                    } else other[kind to name]=if(kind=="secret") other.size.toString(16).padStart(25,'0') else name
                    RuntimeCommandResult(0,name)
                }
                "inspect" -> {
                    val name=args[2]
                    val labels=buildJsonObject {
                        put("io.p0v3.private-deployment",if(labelsWrong) "foreign" else spec.name)
                        put("io.p0v3.runtime-fingerprint",fp)
                    }
                    val row=buildJsonObject {
                        when (kind) {
                            "network" -> {
                                val observed=net.getValue(name)
                                put("name",name); put("id",observed.id); put("labels",labels)
                                put("driver","bridge"); put("internal",true); put("ipv6_enabled",false)
                                putJsonArray("subnets") { addJsonObject { put("subnet",observed.subnets.single().cidr()) } }
                            }
                            "secret" -> {
                                put("ID",other.getValue(kind to name)); putJsonObject("Spec") { put("Name",name); put("Labels",labels) }
                            }
                            else -> { other.getValue(kind to name); put("Name",name); put("Labels",labels) }
                        }
                    }
                    RuntimeCommandResult(0,JsonArray(listOf(row)).toString())
                }
                else -> error("Unselected inert resource command")
            }
        }
        fun resources()=RuntimeQuadletResources(generation,runtime,fake,allocationFixture=CanonicalNetworkAllocator.Fixture(::state) {
            require(ownerAllowed && !(interruptBetween && Files.exists(firstResult))) { "Fixture owner lost between original effects" }
        },fixtureLedger=true)
        fun manifest()=requireNotNull(ledger.read(generation))
        fun run()=resources().provision(spec,fp,inputs)
    }

    private fun test(body: (Fixture)->Unit) {
        val root=Files.createTempDirectory("installation-network-ledger-",mode)
        try { body(Fixture(root)) } finally { FragmentAssemblyFixture.remove(root) }
    }
    @Test fun `actual resource path reuses acknowledged networks on a new owner call even with no free slots`() = test { f ->
        val original=f.run()
        val manifest=f.manifest()
        val acks=ledger.requireAcknowledged(f.generation,manifest)
        val originalId=f.installation
        val createCount=f.createCalls.size
        assertEquals(f.spec.networks.size,originalId)
        assertEquals(f.spec.networks,acks.map { it.row.role })
        assertEquals(f.net.values.map { it.id },acks.map { it.id })
        val immutable=Files.readAllBytes(f.generation.resolve(ledger.manifestFile))
        val originalResult=Files.readAllBytes(f.firstResult)
        f.fillExcept(emptySet())
        assertEquals(256,f.net.size+f.protected.size)
        assertEquals(original,f.run())
        assertEquals(original,f.resources().auditProvisioned(f.spec,f.fp,f.inputs))
        assertEquals(createCount,f.createCalls.size)
        assertContentEquals(immutable,Files.readAllBytes(f.generation.resolve(ledger.manifestFile)))
        assertContentEquals(originalResult,Files.readAllBytes(f.firstResult))
        assertEquals(acks,ledger.requireAcknowledged(f.generation,f.manifest()))
        assertFailsWith<IllegalArgumentException> { f.resources().provision(f.spec,"0".repeat(64),f.inputs) }
    }

    @Test fun `rows with no intent alone consume capacity and retain the first original result`() = test { f ->
        f.interruptBetween=true
        assertFailsWith<IllegalArgumentException> { f.run() }
        assertEquals(1,f.installation)
        assertTrue(Files.exists(f.firstResult))
        val old=Files.readAllBytes(f.firstResult)
        val current=f.manifest()
        assertEquals(setOf(f.firstRole),ledger.readProgress(f.generation,current).keys)
        val missing=current.networks.filter { it.role!=f.firstRole }.map { it.subnet }.toSet()
        assertTrue(missing.isNotEmpty())
        val reserved=(0..255).map { "10.203.$it.0/24" }.filter { it !in current.networks.map { n -> n.subnet } }.take(8)
        f.fillExcept(missing+reserved)
        f.interruptBetween=false
        f.run()
        assertEquals(f.spec.networks.size,f.installation)
        assertContentEquals(old,Files.readAllBytes(f.firstResult))
        assertEquals(current, f.manifest())
        assertEquals(current.networks.size,ledger.requireAcknowledged(f.generation,current).size)
    }

    @Test fun `ID config or ownership drift refuses reuse and never falls through to another create`() = test { f ->
        f.run()
        val before=f.createCalls.size
        val name=f.manifest().networks.first().name
        val observed=f.net.getValue(name)
        for (changed in listOf(observed.copy(id="a".repeat(64)),observed.copy(observation="c".repeat(64)),
            observed.copy(subnets=listOf(block("10.203.255.0/24"))))) {
            f.net[name]=changed
            assertFailsWith<IllegalArgumentException> { f.run() }
        }
        f.net[name]=observed
        f.labelsWrong=true
        assertFailsWith<IllegalArgumentException> { f.run() }
        f.labelsWrong=false
        f.ownerAllowed=false
        assertFailsWith<IllegalArgumentException> { f.run() }
        f.ownerAllowed=true
        Files.writeString(f.originalInstallResult,"changed")
        assertFailsWith<IllegalArgumentException> { f.run() }
        assertEquals(before,f.createCalls.size)
    }

    @Test fun `native effect without an original ACK is never replayed`() = test { f ->
        f.loseWait=true
        assertFailsWith<IllegalStateException> { f.run() }
        assertTrue(Files.exists(f.firstIntent)); assertFalse(Files.exists(f.firstResult))
        val reads=f.inventories
        assertFailsWith<IllegalArgumentException> { f.run() }
        assertEquals(reads,f.inventories); assertEquals(1,f.installation)
        assertFailsWith<IllegalArgumentException> { ledger.requireAcknowledged(f.generation,f.manifest()) }
    }

    @Test fun `historical receipt and matching live name cannot be adopted into a ledger`() = test { f ->
        val name="p0v3-live-${f.spec.name}-${f.firstRole}"
        val bytes=ledger.resourceIntent(f.spec.name,f.fp,name)
        val id="a".repeat(64)
        ReleasePrivateFiles.save(f.firstIntent,bytes)
        write(f.firstResult,QuadletResourceResult(intentSha256=ledger.sha(bytes),observedId=id,observedLabelsSha256="b".repeat(64)))
        f.net[name]=CanonicalNetworkAllocator.Network(id,listOf(block("10.203.0.0/24")),"c".repeat(64))
        assertContains(assertFailsWith<IllegalArgumentException> { f.run() }.message.orEmpty(),"do not adopt")
        assertEquals(0,f.createCalls.size); assertEquals(0,f.inventories)
        assertContentEquals(bytes,Files.readAllBytes(f.firstIntent))
        assertNull(ledger.read(f.generation))
    }

    @Test fun `acknowledged installation joins permanent retirement and reclaims only exact IDs once`() = test { f ->
        val original=f.run()
        val count=f.createCalls.size
        val manifest=f.manifest()
        val acks=ledger.requireAcknowledged(f.generation,manifest)
        f.fillExcept(emptySet())
        val foreign=f.protected.toMap()
        assertEquals(original,f.resources().auditProvisioned(f.spec,f.fp,f.inputs))
        assertEquals(original,f.run())
        assertEquals(count,f.createCalls.size)
        assertEquals(acks,ledger.requireAcknowledged(f.generation,manifest))
        val originalPaths=manifest.networks.flatMap { row ->
            listOf("intent","result").map { suffix -> f.generation.resolve("quadlet-resource-network-${row.role}.$suffix.json") }
        }
        val originalRecords=originalPaths.associateWith(Files::readAllBytes)
        val episode=PrivateNetworkMaintenance.acknowledgedEpisode(f.generation,manifest)
        assertEquals(acks.map { it.id },episode.networks.map { it.id })
        val journal=Files.createDirectory(f.root.resolve("maintenance"),mode)
        val declaration=ledger.sha("fixture permanent retirement".encodeToByteArray())
        val removed=mutableListOf<String>()
        val references=PrivateNetworkRetirement.Domain.entries.associateWith { emptyList<String>() }
        val held=object : PrivateNetworkRetirement.HeldMaintenance {
            override fun recheck() { check(f.ownerAllowed) }
            override fun observe(network: PrivateNetworkRetirement.Network): PrivateNetworkRetirement.Observation {
                val live=f.net[network.name]
                if (live==null) {
                    check((f.net+f.protected).values.none { it.id==network.id })
                    return PrivateNetworkRetirement.Observation(null,references,true)
                }
                check(live.id==network.id && ledger.configSha(live)==network.configSha256)
                return PrivateNetworkRetirement.Observation(network,references,false)
            }
            override fun removeOnceByFullId(id: String): Int {
                val name=f.net.entries.single { it.value.id==id }.key
                assertTrue(id !in removed)
                removed+=id
                check(f.net.remove(name)?.id==id)
                return 0
            }
        }
        PrivateNetworkRetirement.declare(f.generation,journal,episode,declaration,held)
        assertTrue(removed.isEmpty())
        val inventories=f.inventories
        assertContains(assertFailsWith<IllegalArgumentException> { f.run() }.message.orEmpty(),"retired")
        assertContains(assertFailsWith<IllegalArgumentException> {
            f.resources().auditProvisioned(f.spec,f.fp,f.inputs)
        }.message.orEmpty(),"retired")
        assertEquals(inventories,f.inventories)
        assertEquals(count,f.createCalls.size)
        assertEquals(episode.networks.associate { it.role to PrivateNetworkRetirement.Outcome.REMOVED },
            PrivateNetworkRetirement.reclaim(f.generation,journal,episode,declaration,held))
        assertEquals(episode.networks.associate { it.role to PrivateNetworkRetirement.Outcome.ALREADY_REMOVED },
            PrivateNetworkRetirement.reclaim(f.generation,journal,episode,declaration,held))
        assertEquals(episode.networks.map { it.id },removed)
        assertTrue(f.net.isEmpty())
        assertEquals(foreign,f.protected)
        assertEquals(acks,ledger.requireAcknowledged(f.generation,manifest))
        originalRecords.forEach { (path,originalBytes) -> assertContentEquals(originalBytes,Files.readAllBytes(path)) }
        assertEquals(2*episode.networks.size,Files.list(journal.resolve(episode.installationSha256)).use { it.count() }.toInt())
    }

    @Test fun `permanent retirement marker denies both resource and real owner stage before any host call`() = test { f ->
        ReleasePrivateFiles.save(f.generation.resolve(PrivateNetworkRetirement.TOMBSTONE),"torn record".encodeToByteArray())
        assertContains(assertFailsWith<IllegalArgumentException> { f.run() }.message.orEmpty(),"retired")
        val owner=RuntimeQuadletOwnerStage(f.generation,f.runtime,generationBase=f.root,
            installed={ _,_ -> error("Must deny before installed readback") },
            manager=QuadletUnitManager { _,_ -> error("Must deny before systemd") },resources={ _,_,_ -> error("Must deny before resources") })
        assertContains(assertFailsWith<IllegalArgumentException> { owner.stage(f.bundle,f.generationSha,f.pin) }.message.orEmpty(),"retired")
        assertEquals(0,f.createCalls.size); assertEquals(0,f.inventories)
        assertNull(ledger.read(f.generation))
    }
}
