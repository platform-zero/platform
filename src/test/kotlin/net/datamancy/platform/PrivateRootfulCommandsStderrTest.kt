package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class PrivateRootfulCommandsStderrTest {
    @Test fun `owner build retains exact stderr privately including empty output`() {
        val root=Files.createTempDirectory("p0v3-build-stderr-")
        val command=PrivateRootfulCommands()
        for (bytes in listOf("native build failed on a real ELF\n".encodeToByteArray(),byteArrayOf())) {
            val source=Files.createTempFile(root,"original-",".stderr")
            Files.write(source,bytes)
            val target=root.resolve("stderr-${bytes.size}")
            command.retainNativeBuildStderr(source,target)
            assertContentEquals(bytes,Files.readAllBytes(target))
            assertEquals(384,Files.getAttribute(target,"unix:mode",NOFOLLOW_LINKS) as Int and 511)
            val observation=Json.parseToJsonElement(Files.readString(root.resolve("stderr-${bytes.size}.observation.json"))).jsonObject
            assertEquals(bytes.size.toString(),observation.getValue("actualStderrBytes").jsonPrimitive.content)
            assertEquals(bytes.size.toString(),observation.getValue("capturedStderrBytes").jsonPrimitive.content)
            assertEquals(ReleaseLocks.sha256(bytes),observation.getValue("capturedStderrSha256").jsonPrimitive.content)
            assertFalse(observation.getValue("truncated").jsonPrimitive.content.toBoolean())
            assertFailsWith<IllegalArgumentException> { command.retainNativeBuildStderr(source,target) }
        }
    }
    @Test fun `large private stderr preserves bounded prefix and discloses truncation`() {
        val root=Files.createTempDirectory("p0v3-build-stderr-cap-")
        val bytes=ByteArray(2_000_009) { (it%251).toByte() }
        val source=root.resolve("original.stderr")
        Files.write(source,bytes)
        val target=root.resolve("base-build.stderr")
        PrivateRootfulCommands().retainNativeBuildStderr(source,target)
        assertContentEquals(bytes.copyOfRange(0,2_000_000),Files.readAllBytes(target))
        val observation=Json.parseToJsonElement(Files.readString(root.resolve("base-build.stderr.observation.json"))).jsonObject
        assertEquals("2000009",observation.getValue("actualStderrBytes").jsonPrimitive.content)
        assertEquals("2000000",observation.getValue("capturedStderrBytes").jsonPrimitive.content)
        assertTrue(observation.getValue("truncated").jsonPrimitive.content.toBoolean())
        assertEquals(2_000_009L,Files.size(source))
    }
}
