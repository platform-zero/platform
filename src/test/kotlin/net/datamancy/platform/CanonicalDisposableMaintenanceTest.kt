package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import kotlin.test.*

class CanonicalDisposableMaintenanceTest {
    private val alloc = CanonicalNetworkAllocator
    private val maintenance = CanonicalDisposableMaintenance
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val image = "sha256:${"f".repeat(64)}"
    private inner class Fixture {
        val workspace = Files.createTempDirectory("canonical-disposable-test-",mode).toRealPath()
        val records = mutableMapOf<String,CanonicalNetworkAllocator.Network>(
            "borrowed-control" to CanonicalNetworkAllocator.Network("d".repeat(64),listOf(alloc.cidr("10.203.30.0/24")),"a".repeat(64)))
        val baseline = records.toMap()
        val calls = mutableListOf<List<String>>()
        val containers = mutableMapOf<String,String>()
        val labels = mutableMapOf<String,JsonObject>()
        var lastNetwork = ""
        var loseCreate = false
        var loseRemoveAfterEffect = false
        var declineRemove = false
        var reportedImage = image.removePrefix("sha256:")
        private fun array(obj: JsonObject) = RuntimeCommandResult(0,JsonArray(listOf(obj)).toString())
        private fun requireLabels(argv: List<String>): JsonObject = buildJsonObject {
            argv.filter { it.startsWith("--label=") }.forEach { arg ->
                val pair = arg.removePrefix("--label=").split('=',limit=2)
                put(pair[0],pair[1])
            }
        }.also { assertEquals(2,it.size) }
        private val commands = RuntimeCommands { argv ->
            calls += argv
            val argument = argv.last()
            when(argv.take(2)) {
                listOf("network","create") -> {
                    assertTrue(argument !in records)
                    assertTrue("--internal" in argv)
                    labels[argument] = requireLabels(argv)
                    lastNetwork = argument
                    val slot = alloc.cidr(argv[argv.indexOf("--subnet")+1]); val id = "b".repeat(64)
                    records[argument] = CanonicalNetworkAllocator.Network(id,listOf(slot),"c".repeat(64))
                    if (loseCreate) throw IllegalStateException("lost original create wait")
                    RuntimeCommandResult(0,argument)
                }
                listOf("network","inspect") -> {
                    val actual = records.entries.single { it.value.id == argument }
                    array(buildJsonObject {
                        put("id",argument);put("name",actual.key);put("driver","bridge");put("internal",true)
                        put("labels",labels.getValue(actual.key))
                    })
                }
                listOf("image","inspect") -> array(buildJsonObject { put("Id",reportedImage); put("Config",JsonObject(emptyMap())) })
                listOf("container","create") -> {
                    val name = argv[argv.indexOf("--name")+1]
                    assertEquals(image,argument); assertTrue("--pull=never" in argv)
                    assertEquals(lastNetwork,argv[argv.indexOf("--network")+1]); labels[name] = requireLabels(argv)
                    containers[name] = "e".repeat(64)
                    RuntimeCommandResult(0,containers.getValue(name)+"\n")
                }
                listOf("container","exists") -> RuntimeCommandResult(if (argument in containers || argument in containers.values) 0 else 1,"")
                listOf("container","inspect") -> array(buildJsonObject {
                    put("Id",containers.getValue(argument));put("Name",argument);put("Image",reportedImage)
                    put("State",buildJsonObject { put("Running",false) })
                    put("NetworkSettings",buildJsonObject { put("Networks",buildJsonObject { put(lastNetwork,JsonObject(emptyMap())) }) })
                    put("Config",buildJsonObject { put("Labels",labels.getValue(argument)) })
                })
                listOf("container","rm") -> {
                    assertEquals(3,argv.size); containers.remove(containers.entries.single { it.value == argument }.key)
                    RuntimeCommandResult(0,argument)
                }
                listOf("network","rm") -> {
                    assertEquals(3,argv.size); assertTrue(containers.isEmpty())
                    if (declineRemove) RuntimeCommandResult(2,"") else {
                        val row = records.entries.single { it.value.id == argument }; assertNotEquals("borrowed-control",row.key)
                        records.remove(row.key)
                        if (loseRemoveAfterEffect) throw IllegalStateException("lost original removal wait")
                        RuntimeCommandResult(0,argument)
                    }
                }
                else -> error("Unselected native call: $argv")
            }
        }
        fun invoke(operation: String, generation: String = "q-aaaaaaaaaaaa", borrowed: Boolean = false,
            outcome: String? = null): CanonicalDisposableMaintenance.Report {
            val root = workspace.resolve(generation)
            if (!Files.exists(root)) Files.createDirectory(root,mode)
            return maintenance.exerciseFixture(root,generation,"a".repeat(64),operation,commands,
                { CanonicalNetworkAllocator.Snapshot(alloc.policy(null),records.toMap(),emptySet()) },if (borrowed) image else null,outcome)
        }
        fun effects() = calls.filter { it[1] in setOf("create","rm") }
    }
    private fun fixture(action: Fixture.() -> Unit) {
        val f = Fixture()
        try { f.action() } finally { f.workspace.toFile().deleteRecursively() }
    }
    @Test fun `success and failure both reuse and clear in two consecutive runs`() = fixture {
        val opened = invoke("open",borrowed=true)
        assertEquals("OPEN",opened.status); assertFalse(opened.reused)
        reportedImage = image // Both native spellings must resolve to the exact same digest.
        val reused = invoke("reuse")
        assertEquals("OPEN",reused.status); assertTrue(reused.reused)
        assertEquals(opened.networkId,reused.networkId); assertEquals(opened.containerId,reused.containerId)
        assertEquals("b".repeat(64),reused.networkId); assertEquals("e".repeat(64),reused.containerId)
        val passed = invoke("reconcile",outcome="PASS")
        assertEquals("CLEARED",passed.status); assertEquals("PASS",passed.outcome); assertTrue(passed.reused)
        assertEquals(listOf("network:create","container:create","container:rm","network:rm"),effects().map { it.take(2).joinToString(":") })
        assertEquals(baseline,records); assertTrue(containers.isEmpty())
        assertEquals(passed,invoke("reconcile")) // completed receipt, no effect
        assertEquals("OPEN",invoke("open","q-bbbbbbbbbbbb").status)
        assertTrue(invoke("reuse","q-bbbbbbbbbbbb").reused)
        val failed = invoke("reconcile","q-bbbbbbbbbbbb",outcome="FAIL")
        assertEquals("CLEARED",failed.status); assertEquals("FAIL",failed.outcome); assertTrue(failed.reused)
        assertEquals(baseline,records); assertEquals(6,effects().size)
    }
    @Test fun `rejects mismatched native image before first create`() = fixture {
        reportedImage = "c".repeat(64)
        assertEquals("BLOCKED",invoke("open",borrowed=true).status)
        assertTrue(effects().isEmpty()); assertEquals(baseline,records)
        assertFailsWith<IllegalArgumentException> { maintenance.canonicalImageId("sha512:${"f".repeat(64)}") }
    }
    @Test fun `unreopened original after owner loss is abandoned not reused`() = fixture {
        assertEquals("OPEN",invoke("open").status)
        val result = invoke("reconcile")
        assertEquals("CLEARED",result.status); assertEquals("ABANDONED",result.outcome); assertFalse(result.reused)
        assertEquals(baseline,records)
    }
    @Test fun `lost create wait is blocked without replay or inferred acknowledgement`() = fixture {
        loseCreate = true
        assertEquals("original-network-create-uncertain",invoke("exercise").blocker)
        assertEquals("original-network-create-uncertain",invoke("reconcile").blocker)
        assertEquals(listOf("create"),effects().map { it[1] }); assertEquals(2,records.size)
    }
    @Test fun `lost remove wait after effect is reconciled by absence only`() = fixture {
        loseRemoveAfterEffect = true
        assertEquals("BLOCKED",invoke("exercise").status)
        assertEquals("CLEARED",invoke("reconcile").status)
        assertEquals(listOf("create","rm"),effects().map { it[1] }); assertEquals(baseline,records)
        val raw = Files.readString(workspace.resolve("q-aaaaaaaaaaaa/network.remove.result.json"))
        assertContains(raw,"reconciled-absence")
    }
    @Test fun `in use network stays pending without repeating removal`() = fixture {
        declineRemove = true
        assertEquals("original-network-remove-uncertain",invoke("exercise").blocker)
        assertEquals("original-network-remove-uncertain",invoke("reconcile").blocker)
        assertEquals(listOf("create","rm"),effects().map { it[1] }); assertEquals(2,records.size)
    }
}
