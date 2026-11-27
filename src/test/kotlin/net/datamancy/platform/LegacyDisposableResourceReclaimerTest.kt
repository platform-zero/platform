package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import net.datamancy.platform.DisposableTestResourceLedger.*
import kotlin.test.*

class LegacyDisposableResourceReclaimerTest {
    private val gen = "q-aaaaaaaaaaaa"
    private val member = "$gen-core"
    private val sha = "7".repeat(64)
    private val fp = "8".repeat(64)
    private val reclaimer = LegacyDisposableResourceReclaimer
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

    private inner class Fixture(kinds: List<Kind> = listOf(Kind.NETWORK,Kind.CONTAINER,Kind.CONTAINER,Kind.SECRET,Kind.VOLUME,Kind.IMAGE)) {
        val outer = Files.createTempDirectory("legacy-cleanup-test-",mode).toRealPath()
        val root = Files.createDirectory(outer.resolve(gen),mode)
        val rows = kinds.mapIndexed { n,k -> Resource(k,member,"row-$n", "p0v3-live-$member-row-$n",when(k) {
            Kind.VOLUME -> Disposition.RETAINED_DATA
            Kind.IMAGE -> Disposition.BORROWED
            else -> Disposition.DISPOSABLE
        },fp) }
        val plan = Plan(generation=gen,store=RuntimeStore.LEGACY,enrollmentSha256=sha,bundleSha256=sha,resources=rows)
        val ledger = DisposableTestResourceLedger.declare(root,plan)
        val native = mutableMapOf<String,Pair<Resource,JsonObject>>()
        val effects = mutableListOf<List<String>>()
        var loseAfterKind: String? = null
        var admissionHeld = true

        fun observe(row: Resource, id: String): JsonObject = buildJsonObject {
            val labels = buildJsonObject {
                put("io.p0v3.private-deployment",row.member); put("io.p0v3.runtime-fingerprint",row.expectedContractSha256)
            }
            when(row.kind) {
                Kind.NETWORK -> { put("id",id); put("name",row.selector); put("labels",labels);put("driver","bridge") }
                Kind.CONTAINER -> {
                    put("Id",id); put("Name",row.selector);put("Image","a".repeat(64))
                    put("Config",buildJsonObject { put("Labels",labels) })
                    put("HostConfig",JsonObject(emptyMap()))
                    put("State",buildJsonObject { put("Status","exited");put("Running",false) })
                }
                Kind.SECRET -> {
                    put("ID",id);put("Spec",buildJsonObject { put("Name",row.selector);put("Labels",labels) })
                }
                else -> { put("Id",id); put("Name",row.selector) }
            }
        }
        fun seed(uncertain: Kind? = null) {
            rows.forEachIndexed { n,row ->
                val id = "%064x".format(n+100)
                val observed = observe(row,id)
                native[id] = row to observed
                val intent = ledger.reserve(row)
                if (row.kind != uncertain) ledger.acknowledge(row,intent,if (row.kind==Kind.VOLUME) row.selector else id,
                    ReleaseLocks.sha256(reclaimer.identityProjection(row.kind,observed).toString().encodeToByteArray()))
            }
        }
        private val commands = RuntimeCommands { argv ->
            assertTrue(admissionHeld)
            if (argv[0] == "ps") {
                assertTrue("label=io.p0v3.private-deployment=$member" in argv)
                RuntimeCommandResult(0,native.filterValues { it.first.kind==Kind.CONTAINER }.keys.joinToString("\n"))
            } else {
            val rows = native.filterValues { p -> p.first.kind.name.lowercase() == argv[0] }
            when(argv[1]) {
                "exists" -> RuntimeCommandResult(if (argv[2] in rows || rows.values.any { it.first.selector == argv[2] }) 0 else 1,"")
                "inspect" -> RuntimeCommandResult(0,JsonArray(argv.drop(2).map { rows.getValue(it).second }).toString())
                "rm" -> {
                    effects += argv
                    assertTrue(argv.drop(2).all { it in rows })
                    argv.drop(2).forEach { native.remove(it) }
                    if (argv[0] == loseAfterKind) throw IllegalStateException("lost original direct wait after effect")
                    RuntimeCommandResult(0,argv.drop(2).joinToString("\n"))
                }
                else -> error("Unselected test command")
            }
            }
        }
        fun retire() = reclaimer.reclaimAt(root,ledger,commands) { require(admissionHeld) }
    }
    private fun inFixture(kinds: List<Kind>? = null, action: Fixture.() -> Unit) {
        val f = if (kinds==null) Fixture() else Fixture(kinds)
        try { f.action() } finally { f.outer.toFile().deleteRecursively() }
    }
    @Test fun `normal owner removes batched stopped containers before secrets and networks and retains data`() = inFixture {
        seed()
        val cleared = retire()
        assertEquals("CLEARED",cleared.status)
        assertEquals(listOf("container","secret","network"),effects.map { it.first() })
        assertEquals(4,effects.first().size) // exactly two acknowledged consumers in one batch
        assertTrue(effects.all { it[1]=="rm" && it.drop(2).none { a -> a.startsWith("-") } })
        assertEquals(setOf(Kind.VOLUME,Kind.IMAGE),native.values.map { it.first.kind }.toSet())
        assertEquals(cleared,retire())
        assertEquals(3,effects.size)
    }
    @Test fun `lost direct wait reconciles exact absence without retry before remaining batches`() = inFixture {
        seed();loseAfterKind="container"
        assertEquals("BLOCKED",retire().status)
        assertEquals(listOf("container"),effects.map { it.first() })
        assertEquals("CLEARED",retire().status)
        assertEquals(listOf("container","secret","network"),effects.map { it.first() })
        assertContains(Files.readString(root.resolve("legacy-cleanup-0.result.json")),"reconciled-absence")
    }
    @Test fun `missing original acknowledgement or quiescence blocks before any batch`() = inFixture {
        seed(Kind.NETWORK)
        assertEquals("original-legacy-create-outcome-uncertain",retire().blocker)
        assertTrue(effects.isEmpty())
    }
    @Test fun `additional owner labelled native container is held and blocks all batches`() = inFixture {
        seed()
        val row = rows.first { it.kind == Kind.CONTAINER }.copy(selector="p0v3-live-$member-unplanned")
        native["2".repeat(64)] = row to observe(row,"2".repeat(64))
        assertEquals("unacknowledged-legacy-container-present",retire().blocker)
        assertTrue(effects.isEmpty())
    }
    @Test fun `unknown resource kind blocks before removing an otherwise acknowledged network`() = inFixture(listOf(Kind.NETWORK,Kind.UNIT)) {
        seed()
        assertEquals("unsupported-disposable-resource-kind",retire().blocker)
        assertTrue(effects.isEmpty())
    }
    @Test fun `running or drifted consumer cannot be removed using a valid historic create acknowledgement`() = inFixture {
        seed()
        val entry = native.entries.first { it.value.first.kind==Kind.CONTAINER }
        entry.setValue(entry.value.first to JsonObject(entry.value.second + ("State" to buildJsonObject {
            put("Status","running");put("Running",true)
        })))
        assertEquals("BLOCKED",retire().status)
        assertTrue(effects.isEmpty())
    }
}
