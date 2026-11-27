package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceSignature
import net.datamancy.appliance.contracts.sha256

class SliceCompilerTest {
    @Test fun signsExactlyTheTwoServiceProfile() = fixture {
        compileSlice(args(), ::materialize)
        val bytes = Files.readAllBytes(out.resolve("bundle.json"))
        SliceSignature.verify(bytes, Files.readAllBytes(out.resolve("bundle.sig")), publicKey)
        val bundle = SliceBundle.decode(bytes)
        assertEquals(SliceBundle.MEMBERS, Files.list(out).use { it.map { p -> p.fileName.toString() }.toList().toSet() })
        assertEquals(1L, bundle.sequence)
        assertEquals(sha256(out.resolve("caddy.oci")), bundle.images.getValue("caddy").archiveSha256)
        assertTrue("respond / \"Slice fixture\" 200" in bundle.files.getValue("Caddyfile"))
        val caddyUnit = bundle.files.getValue("p0-slice-caddy.container")
        val valkeyUnit = bundle.files.getValue("p0-slice-valkey.container")
        assertTrue("PublishPort=127.0.0.1:8080:8080" in caddyUnit)
        assertEquals(listOf("AddCapability=NET_BIND_SERVICE"), caddyUnit.lines().filter { it.startsWith("AddCapability=") })
        assertTrue("DropCapability=all" in caddyUnit && "NoNewPrivileges=true" in caddyUnit)
        assertFalse("AddCapability=" in valkeyUnit)
        assertTrue("Network=none" in valkeyUnit)
        assertTrue("Volume=/var/lib/p0/state/valkey:/data:rw" in bundle.files.getValue("p0-slice-valkey.container"))
        assertTrue("appendonly yes" in bundle.files.getValue("valkey.conf"))
        assertTrue(bundle.files.filterKeys { it.endsWith(".container") }.values.all { "Pull=never" in it && "[Install]" !in it })
    }

    @Test fun rejectsMismatchedManifestAndBlobBeforePublishing() = fixture {
        assertFailsWith<IllegalArgumentException> {
            compileSlice(args()) { archive, dir ->
                materialize(archive, dir)
                Files.writeString(dir.resolve("manifest.json"), "tampered manifest")
            }
        }
        assertFalse(Files.exists(out))
        assertFailsWith<IllegalArgumentException> {
            compileSlice(args()) { archive, dir ->
                materialize(archive, dir)
                Files.writeString(dir.resolve(layerId), "misplaced layer")
            }
        }
        assertFalse(Files.exists(out))
    }

    @Test fun rejectsEvenAnExactlyPinnedWrongPlatform() = fixture(architecture = "arm64") {
        assertFailsWith<IllegalArgumentException> { compileSlice(args(), ::materialize) }
        assertFalse(Files.exists(out))
    }

    private fun fixture(architecture: String = "amd64", action: Fixture.() -> Unit) {
        val root = Files.createTempDirectory("p0-compiler-test-")
        try {
            Fixture(root, architecture).action()
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private class Fixture(root: Path, architecture: String) {
        val out = root.resolve("bundle")
        private val profile = root.resolve("profile.json")
        private val inputs = Files.createDirectory(root.resolve("oci"))
        private val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        private val privateKey = Files.write(root.resolve("private.der"), keys.private.encoded)
        val publicKey = Files.write(root.resolve("public.der"), keys.public.encoded)
        private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
        private val config = """{"architecture":"$architecture","os":"linux"}""".encodeToByteArray()
        private val configId = hash(config)
        private val layer = "synthetic layer".encodeToByteArray()
        val layerId = hash(layer)
        private val raw = """{"schemaVersion":2,"config":{"digest":"sha256:$configId","size":${config.size}},"layers":[{"digest":"sha256:$layerId","size":${layer.size}}]}""".encodeToByteArray()
        private val manifest = hash(raw)

        init {
            Files.writeString(profile, """{
                "caddy":{"source":"docker.io/library/caddy@sha256:$manifest","id":"$configId"},
                "valkey":{"source":"docker.io/valkey/valkey@sha256:$manifest","id":"$configId"}
            }""")
            SliceBundle.SERVICES.forEach { Files.writeString(inputs.resolve("$it.oci"), "mock inspected archive: $it") }
        }

        fun materialize(archive: Path, dest: Path) {
            assertTrue(archive.fileName.toString().endsWith(".oci"))
            Files.write(dest.resolve("manifest.json"), raw)
            Files.write(dest.resolve(configId), config)
            Files.write(dest.resolve(layerId), layer)
        }
        fun args() = arrayOf(profile.toString(), inputs.toString(), "1", "Slice fixture", privateKey.toString(), out.toString())
    }
}
