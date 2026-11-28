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
import kotlinx.serialization.json.Json
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceSignature
import net.datamancy.appliance.contracts.sha256

class SliceCompilerTest {
    @Test fun signsExactlyTheTwoServiceProfile() = fixture {
        compileSlice(args(), ::materialize)
        val bytes = Files.readAllBytes(bundle.resolve("bundle.json"))
        SliceSignature.verify(bytes, Files.readAllBytes(bundle.resolve("bundle.sig")), publicKey)
        val manifest = SliceBundle.decode(bytes)
        assertEquals(SliceBundle.MEMBERS, Files.list(bundle).use { it.map { p -> p.fileName.toString() }.toList().toSet() })
        assertEquals(1L, manifest.sequence)
        assertEquals(sha256(bundle.resolve("caddy.oci")), manifest.images.getValue("caddy").archiveSha256)
        val receiptBytes = Files.readAllBytes(out.resolve("graph-inputs.json"))
        SliceSignature.verify(receiptBytes, Files.readAllBytes(out.resolve("graph-inputs.sig")), publicKey)
        val receipt = Json.decodeFromString<SliceGraphReceipt>(receiptBytes.decodeToString())
        assertEquals(digest(bytes), receipt.bundleSha256)
        assertEquals(sha256(profile), receipt.profileSha256)
        assertEquals(6, receipt.resources.size)
        receipt.resources.forEach { (path, pin) -> assertEquals(sha256(graph.resolve(path)), pin) }
        assertTrue("respond / \"P0 slice 1\" 200" in manifest.files.getValue("Caddyfile"))
        val bundle = manifest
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
        // Captured from the 658e231 compiler using its release profile, normalizing only image IDs.
        assertEquals(mapOf(
            "Caddyfile" to "b07061ef55bb44077044d8ac844aeb03b9c77da84d2d4b8a6e50b59cf5fbbbf8",
            "p0-slice-caddy.container" to "448490340305d64d8e295be4afb2d6a12846daf39e85e2a4d21c0ed9807d7722",
            "p0-slice-valkey.container" to "462ffe12386e9948368f36548aa1dbbc75658e3780cc01e9332dcf6f5e0ab9e0",
            "valkey.conf" to "f62376021410ef5ef2d1db3329b287950420c7ae5c2657d7cb549c22b876b840",
        ), bundle.files.mapValues { (_, value) -> digest(value.replace(Regex("Image=[0-9a-f]{64}"), "Image=fixture").encodeToByteArray()) })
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

    @Test fun onlyGraphResponseChangesTheUpdatePayload() = fixture {
        compileSlice(args(), ::materialize)
        val first = SliceBundle.decode(Files.readAllBytes(bundle.resolve("bundle.json")))
        val r2 = Files.createDirectory(graph.resolve("caddy/r2"))
        for (name in listOf("Caddyfile", "p0-slice-caddy.container")) Files.copy(graph.resolve("caddy/r1/$name"), r2.resolve(name))
        Files.writeString(r2.resolve("fragment.yaml"), caddy.read().replace("P0 slice 1", "Graph update").replace("\"revision\": 1", "\"revision\": 2"))
        writeProfile(r2.resolve("fragment.yaml"), 2)
        Files.writeString(profile, profile.read().replace("docker.io/library/caddy@", "mirror.example/library/caddy@"))
        val next = out.resolveSibling("next")
        compileSlice(args(next, "2"), ::materialize)
        val second = SliceBundle.decode(Files.readAllBytes(next.resolve("bundle/bundle.json")))
        assertEquals(first.copy(sequence = 2, files = first.files + ("Caddyfile" to
            first.files.getValue("Caddyfile").replace("P0 slice 1", "Graph update"))), second)
    }

    @Test fun rejectsGraphPinMismatch() = fixture {
        Files.writeString(caddy, caddy.read().replace("P0 slice 1", "unpinned change"))
        rejectsGraph()
    }

    @Test fun abi1RejectsReplacingAFixedMember() = fixture {
        Files.writeString(profile, profile.read().replace("\"caddy\":", "\"worklane\":"))
        rejectsGraph()
    }

    @Test fun rejectsMalformedOrUnsupportedFragmentsEvenWhenPinned() {
        val changes: List<(String) -> String> = listOf(
            { it.replace("\"dependencies\": []", "\"dependencies\": [\"worklane\"]") },
            { it.replace("\"dependencies\": []", "\"dependencies\": [\"valkey\"]") },
            { it.replace("\"revision\": 1", "\"revision\": 2") },
            { it.replace("\"revision\": 1", "\"revision\": \"1\"") },
            { it.replace("\"revision\": 1", "\"revision\": 1, \"revision\": 1") },
            { it.replace("\"dependencies\": []", "\"dependencies\": &deps []") },
            { it.replace("\"dependencies\": []", "\"dependencies\": *deps") },
            { it.replace("Caddyfile", "../Caddyfile") },
            { it.replace("P0 slice 1", "bad\\nresponse") },
        )
        changes.forEach { change -> fixture {
            Files.writeString(caddy, change(caddy.read()))
            writeProfile()
            rejectsGraph()
        } }
    }

    @Test fun rejectsPinnedPolicyChange() = fixture {
        val unit = caddy.resolveSibling("p0-slice-caddy.container")
        val oldHash = sha256(unit)
        Files.writeString(unit, unit.read().replace("PublishPort=127.0.0.1:", "PublishPort=0.0.0.0:"))
        Files.writeString(caddy, caddy.read().replace(oldHash, sha256(unit)))
        writeProfile()
        rejectsGraph()
    }

    @Test fun rejectsTamperedAndLinkedGraphResources() = fixture {
        val config = caddy.resolveSibling("Caddyfile")
        val moved = config.resolveSibling("original")
        Files.move(config, moved)
        Files.createSymbolicLink(config, moved)
        rejectsGraph()
        Files.delete(config)
        Files.writeString(config, "tampered")
        rejectsGraph()
    }

    @Test fun memcachedIsSelectedThroughGraphOnly() = fixture {
        typedProfile()
        compileSlice(args(), ::materialize)
        val signed = SliceBundle.decode(Files.readAllBytes(bundle.resolve("bundle.json")))
        assertEquals(2, signed.runtimeAbi)
        assertEquals("shared-memcached", signed.selected.getValue("memcached").graphId)
        assertTrue(signed.members.contains("memcached.oci"))
        assertTrue("Network=none" in signed.files.getValue("p0-slice-memcached.container"))
    }

    @Test fun typedSelectionRejectsMissingDependenciesAndUnreviewedEffectFields() {
        for (rewrite in listOf<(String) -> String>(
            { it.replace("\"dependencies\": []", "\"dependencies\": [\"missing\"]") },
            { it.replace("\"dependencies\": []", "\"dependencies\": [\"memcached\"]") },
            { it.replace("/usr/local/bin/memcached", "/bin/sh") },
            { it.replace("\"memoryMiB\": 96", "\"memoryMiB\": 96, \"podmanArgs\": [\"--privileged\"]") },
        )) fixture {
            typedProfile(rewrite)
            rejectsGraph()
        }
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
        val bundle = out.resolve("bundle")
        val profile = root.resolve("profile.json")
        val graph = Files.createDirectory(root.resolve("graph"))
        val caddy = graph.resolve("caddy/r1/fragment.yaml")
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
            for ((service, config) in mapOf("caddy" to "Caddyfile", "valkey" to "valkey.conf")) {
                val dir = Files.createDirectories(graph.resolve("$service/r1"))
                for (name in listOf("fragment.yaml", "p0-slice-$service.container", config)) {
                    val resource = "/${SliceBundle.PROFILE}/$service/r1/$name"
                    checkNotNull(javaClass.getResourceAsStream(resource)).use { Files.copy(it, dir.resolve(name)) }
                }
            }
            writeProfile()
            SliceBundle.SERVICES.forEach { Files.writeString(inputs.resolve("$it.oci"), "mock inspected archive: $it") }
        }

        fun materialize(archive: Path, dest: Path) {
            assertTrue(archive.fileName.toString().endsWith(".oci"))
            Files.write(dest.resolve("manifest.json"), raw)
            Files.write(dest.resolve(configId), config)
            Files.write(dest.resolve(layerId), layer)
        }
        fun Path.read(): String = Files.readString(this)

        fun writeProfile(fragment: Path = caddy, revision: Int = 1) {
            Files.writeString(profile, """{
                "schemaVersion":1, "profile":"${SliceBundle.PROFILE}", "services":{
                    "caddy":{"source":"docker.io/library/caddy@sha256:$manifest","id":"$configId",
                        "revision":$revision,"sha256":"${sha256(fragment)}"},
                    "valkey":{"source":"docker.io/valkey/valkey@sha256:$manifest","id":"$configId",
                        "revision":1,"sha256":"${sha256(graph.resolve("valkey/r1/fragment.yaml"))}"}
                }
            }""")
        }

        fun typedProfile(rewrite: (String) -> String = { it }) {
            val dir = Files.createDirectories(graph.resolve("memcached/r1"))
            val template = checkNotNull(javaClass.getResourceAsStream("/${SliceBundle.PROFILE}/memcached/r1/fragment.yaml"))
                .use { it.readAllBytes().decodeToString() }
            val fragment = Files.writeString(dir.resolve("fragment.yaml"), rewrite(template))
            val pin = """"memcached":{"source":"docker.io/library/memcached@sha256:$manifest","id":"$configId","revision":1,"sha256":"${sha256(fragment)}"},"""
            Files.writeString(profile, profile.read().replace("\"schemaVersion\":1", "\"schemaVersion\":2")
                .replace("\"valkey\":", "$pin\"valkey\":"))
            Files.writeString(inputs.resolve("memcached.oci"), "mock selected archive")
        }

        fun rejectsGraph() {
            assertFailsWith<IllegalArgumentException> { compileSlice(args()) { _, _ -> error("OCI accessed before graph admitted") } }
            assertFalse(Files.exists(out))
        }
        fun args(output: Path = out, sequence: String = "1") =
            arrayOf(profile.toString(), graph.toString(), inputs.toString(), sequence, privateKey.toString(), output.toString())
    }
}
