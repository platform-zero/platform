package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.Comparator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortableReleaseExportTest {
    @Test fun `export selects and reopens both launchers from the pinned suite`() {
        val suite = Files.createTempDirectory("portable-suite-modes-")
        try {
            val directory = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            Files.createDirectory(suite.resolve("cases"), directory)
            Files.createDirectory(suite.resolve("runners"), directory)
            fun put(name: String, bytes: ByteArray, mode: String): String {
                val path = Files.write(suite.resolve(name), bytes)
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(mode))
                return ReleaseLocks.sha256(bytes)
            }
            val uid = UnixSystem().uid
            val inventory = put("inventory.json", "{}".encodeToByteArray(), "r--r--r--")
            val manifestBytes = ("""{"schemaVersion":2,"cases":[""" +
                """{"runner":"cases/shared.py","adapter":"runners/adapter.py","runnerFiles":["runners/helper.py"]},""" +
                """{"runner":"cases/shared.py","adapter":null},{"runner":"cases/shared.py"}]}""").encodeToByteArray()
            val manifest = put("cases/manifest.json", manifestBytes, "r--r--r--")
            val runner = put("cases/shared.py", "# runner\n".encodeToByteArray(), "r-xr-xr-x")
            val adapter = put("runners/adapter.py", "# adapter\n".encodeToByteArray(), "r-xr-xr-x")
            val helper = put("runners/helper.py", "# helper\n".encodeToByteArray(), "r--r--r--")
            val preimage = ("""{"inventorySha256":"$inventory","manifestSha256":"$manifest","runnerHashes":{"cases/shared.py":"$runner","runners/adapter.py":"$adapter","runners/helper.py":"$helper"},"requirementsSha256":"${"0".repeat(64)}"}""").encodeToByteArray()
            val pin = put("preflight-definition-v2.json", preimage, "r--r--r--")
            val sources = PortableReleaseDistribution.readSuite(suite, pin, uid)
            assertEquals(setOf("cases/shared.py", "runners/adapter.py"), sources.executables)
            assertEquals(mapOf("cases/shared.py" to runner, "runners/adapter.py" to adapter, "runners/helper.py" to helper), sources.sources)
            assertContentEquals(preimage, sources.original)
            for (name in sources.executables) {
                val path = suite.resolve(name)
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("r--r--r--"))
                assertFailsWith<IllegalArgumentException> { PortableReleaseDistribution.readSuite(suite, pin, uid) }
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("r-xr-xr-x"))
            }
        } finally {
            Files.walk(suite).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }
}
