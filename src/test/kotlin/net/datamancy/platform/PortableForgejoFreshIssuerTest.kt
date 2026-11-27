package net.datamancy.platform

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Filesystem and wire fixtures only. No Git execution, credential access, sockets, or native services. */
class PortableForgejoFreshIssuerTest {
    @TempDir lateinit var scratch: Path
    private val commit = "1".repeat(40)
    private val authority = "2".repeat(64)
    private val runnerUuid = "a1234567-b123-4123-8123-123456789abc"
    private fun dir() = Files.createDirectory(scratch.resolve("issuer"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    private fun pkt(text: String) = (text.encodeToByteArray().size + 4).toString(16).padStart(4, '0') + text

    @Test fun `exact main is the only update and original native push result must name it`() {
        val pack = "PACKfixture".encodeToByteArray()
        val header = "# v3 git bundle\n@object-format=sha1\n$commit refs/heads/main\n$commit HEAD\n\n"
        val update = pkt("${"0".repeat(40)} $commit refs/heads/main\u0000 report-status\n") + "0000"
        assertContentEquals(update.encodeToByteArray() + pack, PortableForgejoFreshIssuer.receivePack(commit, header.encodeToByteArray() + pack))
        assertFails { PortableForgejoFreshIssuer.receivePack("3".repeat(40), header.encodeToByteArray() + pack) }
        assertFails { PortableForgejoFreshIssuer.receivePack(commit, header.replace("$commit HEAD", "$commit refs/heads/other").encodeToByteArray() + pack) }
        assertFails { PortableForgejoFreshIssuer.receivePack(commit, header.replace("@object-format=sha1", "-${"5".repeat(40)} parent").encodeToByteArray() + pack) }
        val capabilities = pkt("${"0".repeat(40)} capabilities^{}\u0000report-status delete-refs object-format=sha1\n")
        val advert = pkt("# service=git-receive-pack\n") + "0000" + capabilities + "0000"
        PortableForgejoFreshIssuer.requireEmptyAdvertisement(advert.encodeToByteArray())
        assertFails { PortableForgejoFreshIssuer.requireEmptyAdvertisement(advert.replace(capabilities, pkt("$commit refs/heads/main\n")).encodeToByteArray()) }
        PortableForgejoFreshIssuer.requirePushAck((pkt("unpack ok\n") + pkt("ok refs/heads/main\n") + "0000").encodeToByteArray())
        assertFails { PortableForgejoFreshIssuer.requirePushAck((pkt("unpack ok\n") + pkt("ng refs/heads/main stale\n") + "0000").encodeToByteArray()) }
    }

    @Test fun `ambiguous HTTP response or missing acknowledgement never retries a mint`() {
        val root = dir()
        var attempts = 0
        fun issue() = PortableForgejoFreshIssuer.commitStep(root, authority, "issue-repo-seed", byteArrayOf(), 200) {
            assertTrue(Files.isRegularFile(root.resolve("issue-repo-seed.intent.json")))
            attempts++
            throw IOException("fixture drops the original response")
        }
        assertFailsWith<IOException> { issue() }
        assertFails { issue() }
        assertEquals(1, attempts)
        assertFalse(Files.exists(root.resolve("issue-repo-seed.ack.json")))
        assertFails { PortableForgejoFreshIssuer.readResponse(
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n".byteInputStream()) }
        val response = PortableForgejoFreshIssuer.readResponse(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".byteInputStream())
        assertEquals(200, response.status)
        assertEquals("application/json", response.contentType)
        assertContentEquals("{}".encodeToByteArray(), response.body)
    }

    @Test fun `private native repo identity and runner UUID must bind without an owner rewrite`() {
        val repo = """{"id":27,"name":"workflow","full_name":"reviewed/workflow","private":true,"empty":false,"default_branch":"main","owner":{"id":19,"login":"reviewed"}}"""
        fun parse(row: String) = Json.parseToJsonElement(row).jsonObject
        assertEquals(27L, PortableForgejoFreshIssuer.requireRepository(parse(repo), "reviewed/workflow", 19, empty = false))
        assertFails { PortableForgejoFreshIssuer.requireRepository(parse(repo), "p0v3-bootstrap/workflow", 19, empty = false) }
        assertFails { PortableForgejoFreshIssuer.requireRepository(parse(repo.replace("true", "false")), "reviewed/workflow", 19, empty = false) }
        val registered = PortableForgejoFreshRegistration(27, 8, runnerUuid)
        PortableForgejoFreshIssuer.requireRegistration(27, registered)
        assertFails { PortableForgejoFreshIssuer.requireRegistration(28, registered) }
        assertFails { PortableForgejoFreshIssuer.requireRegistration(27, registered.copy(runnerUuid = runnerUuid.uppercase())) }
    }
}
