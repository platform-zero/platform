package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import kotlin.test.*

class LegacyDisposableMaintenanceTest {
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val maintenance = LegacyDisposableMaintenance
    private inner class Fixture {
        val outer = Files.createTempDirectory("legacy-test-maintenance-", mode).toRealPath()
        val root = Files.createDirectory(outer.resolve("workspace"), mode)
        val name = "q-aaaaaaaaaaaa"
        val episode = Files.createDirectory(root.resolve(name), mode)
        val request = episode.resolve("retirement-request.json")
        val attrs = Files.readAttributes(root,"unix:dev,ino",NOFOLLOW_LINKS)
        val enrollment = """{"schemaVersion":1,"scope":"private-generation-test/v1","disposition":"DISPOSABLE","generation":"$name","artifact":"${outer.resolve("p0v3-generation-aaaaaaaaaaaa")}","workspace":"$root","workspaceIdentity":[${attrs.getValue("dev")},${attrs.getValue("ino")}],"definitionSha256":"${"d".repeat(64)}","store":"LEGACY","owner":{"bootId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","pid":137,"startTicks":17,"pidNamespace":[1,2]}}""".encodeToByteArray()
        val enrollmentHash = ReleaseLocks.sha256(enrollment)
        init { ReleasePrivateFiles.save(episode.resolve("disposition.json"), enrollment) }
        fun reply(vararg args: String): LegacyDisposableMaintenance.Blocked {
            val lines = mutableListOf<String>()
            maintenance.dispatch(args.toList(), lines::add)
            return Json.decodeFromString(lines.single())
        }
        fun reconcile(cause: String, digest: String = enrollmentHash) = reply("reconcile",root.toString(),name,digest,cause)
        fun request(outcome: String): ByteArray = """{"schemaVersion":1,"generation":"$name","enrollmentSha256":"$enrollmentHash","outcome":"$outcome","bundleSha256":null}"""
            .encodeToByteArray().also { ReleasePrivateFiles.save(request,it) }
    }
    private fun fixture(block: Fixture.() -> Unit) {
        val f = Fixture()
        try { f.block() } finally { f.outer.toFile().deleteRecursively() }
    }
    @Test fun `check reports independent capability unavailable`() = fixture {
        assertEquals(LegacyDisposableMaintenance.Blocked(root.toString(),maintenance.NO_CAPABILITY), reply("check",root.toString()))
        assertEquals(listOf("disposition.json"), Files.list(episode).use { it.map { p -> p.fileName.toString() }.toList() })
    }
    @Test fun `existing release dispatch never says legacy maintenance is ready`() = fixture {
        val out = mutableListOf<String>()
        val errors = mutableListOf<String>()
        val args = arrayOf("release", "legacy-disposable-maintenance", "check", root.toString())
        assertEquals(0, runCommand(args, out::add, errors::add))
        assertTrue(errors.isEmpty())
        assertEquals(maintenance.NO_CAPABILITY, Json.decodeFromString<LegacyDisposableMaintenance.Blocked>(out.single()).reason)
    }
    @Test fun `validated completed request receives only a bound refusal`() = fixture {
        val raw = request("FAIL")
        assertEquals(LegacyDisposableMaintenance.Blocked(root.toString(),maintenance.NO_CAPABILITY,name,enrollmentHash,
            ReleaseLocks.sha256(raw)), reconcile("FAIL"))
        assertContentEquals(raw,ReleasePrivateFiles.read(request))
        assertFailsWith<IllegalArgumentException> { reconcile("PASS") }
        assertFailsWith<IllegalArgumentException> { reconcile("ABANDONED") }
        assertFailsWith<IllegalArgumentException> { reconcile("FAIL","b".repeat(64)) }
    }
    @Test fun `an abandoned record is never upgraded to dead owner or cleared`() = fixture {
        assertEquals(LegacyDisposableMaintenance.Blocked(root.toString(),maintenance.UNKNOWN_OWNER,name,enrollmentHash),
            reconcile("ABANDONED"))
        assertFalse(Files.exists(request,NOFOLLOW_LINKS))
    }
    @Test fun `rejects different scope and symlinked workspace`() = fixture {
        val alias = outer.resolve("alias")
        Files.createSymbolicLink(alias,root)
        assertFailsWith<IllegalArgumentException> { reply("check",alias.toString()) }
        assertFailsWith<IllegalArgumentException> { reply("reconcile",root.toString(),"../other",enrollmentHash,"ABANDONED") }
        assertFailsWith<IllegalStateException> { reply("apply",root.toString()) }
    }
}
