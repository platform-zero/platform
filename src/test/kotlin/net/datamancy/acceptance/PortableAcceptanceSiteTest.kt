package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*

class PortableAcceptanceSiteTest {
    private val h = "a".repeat(64)
    private val dir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
    private val generation = "q-0123456789ab"
    private val cedar = "7eaaaf331c32d64f53b443d83364c49ca4bf8ed3b5af4d5ae62d7951476471b4"
    private val birch = "4c7d2bfcdd74f618509bf8f80d0c7d4e716e78e9ed8d9a6b85a7a818297279d7"
    private val cedarCandidate = "263641ff133f0246c217dc8e818e2e5c318600c56a2253a623a5189bc8c666ca"
    private val birchCandidate = "8e8697bd3724a0a523c891e3f26d48fa187e0c78f86a523e7ea69367e31368dc"

    private fun policy(sha: String) = CandidateIdentity(h,h,h,h,sha)
    private fun objectFor(siteId: String, policySha: String, candidate: String, generation: String = this.generation): Pair<Path, JsonObject> {
        val domain = "$siteId.example.test"
        val root = Files.createTempDirectory("pa-", dir).toRealPath()
        val evidence = Files.createDirectory(root.resolve("releases"),dir)
        val socket = Files.createDirectory(root.resolve("run"),dir).resolve("s.sock")
        return root to buildJsonObject {
            put("schemaVersion", 1); put("siteId", siteId); put("generation", generation); put("candidateSha256",candidate)
            put("controllerSha256",h); put("suiteSha256",h); put("sitePolicySha256",policySha)
            put("privateDomain",domain); put("issuer","https://auth.$domain/realms/p0v3")
            putJsonObject("hosts") { put("apex",domain); put("auth","auth.$domain"); put("bookstack","bookstack.$domain") }
            put("controlSocket",socket.toString()); put("evidenceRoot",evidence.toString())
        }
    }
    private fun put(root: Path, text: String, name: String = "portable-site.json"): PortableSitePin {
        val path = Files.createFile(root.resolve(name),mode)
        val bytes = text.encodeToByteArray()
        Files.write(path,bytes)
        return PortableSitePin(path.toString(),QualificationEvidence.hash(bytes))
    }

    @Test fun independentSiteAndRunBindingsAndExactGraphRoute() {
        assertEquals(cedarCandidate, policy(cedar).portableReleaseCandidate(h))
        assertEquals(birchCandidate, policy(birch).portableReleaseCandidate(h))
        val definitions = listOf(Triple("cedar",cedar,cedarCandidate),Triple("birch",birch,birchCandidate))
        for ((name, digest, candidate) in definitions) for (id in listOf(generation,"q-abcdef012345")) {
            val (root, json) = objectFor(name,digest,candidate,id)
            val pin = put(root,json.toString())
            val binding = PortableAcceptanceBinding(pin,name,candidate,h,h)
            val selected = binding.read(id,digest)
            assertEquals("$name.example.test", selected.host("apex"))
            val definition = FunctionalCase("bookstack", Surface.WEB, "open", "runner", "https://bookstack.datamancy.net/login")
            assertEquals("https://bookstack.$name.example.test/login", Coverage.requirePortableCaseUrl(definition,selected,
                "https://bookstack.$name.example.test/login"))
            assertFails { Coverage.requirePortableCaseUrl(definition,selected,"https://auth.$name.example.test/login") }
            assertFails { Coverage.requirePortableCaseUrl(definition,selected,"https://bookstack.$name.example.test/other") }
            assertFails { selected.requireRoute("https://unnamed.$name.example.test/login") }
            assertFails { binding.read(id,"f".repeat(64)) }
            assertFails { binding.copy(controllerSha256 = "f".repeat(64)).read(id,digest) }
            assertFails { selected.socket() } // lexical offline selection is not a connected socket
        }
    }

    @Test fun refusesTokensJsonAmbiguityAndFilesystemAliases() {
        val (root, wire) = objectFor("cedar",cedar,cedarCandidate)
        val valid = put(root,wire.toString())
        val path = Path.of(valid.path)
        assertFails { PortableAcceptanceSite.read(path, h) }
        val dup = put(root,wire.toString().dropLast(1) + ",\"\\u0073iteId\":\"cedar\"}","dup.json")
        assertFails { PortableAcceptanceSite.read(Path.of(dup.path),dup.sha256) }
        val foreign = put(root,JsonObject(wire + ("issuer" to JsonPrimitive("https://auth.foreign.test/realms/p0v3"))).toString(),"foreign.json")
        assertFails { PortableAcceptanceSite.read(Path.of(foreign.path),foreign.sha256) }
        val link = Files.createSymbolicLink(root.resolve("alias.json"),path)
        assertFails { PortableAcceptanceSite.read(link,valid.sha256) }
        val hard = Files.createLink(root.resolve("hard.json"),path)
        assertFails { PortableAcceptanceSite.read(hard,valid.sha256) }
        val direct = put(root,wire.toString(),"mode.json")
        Files.setPosixFilePermissions(Path.of(direct.path),PosixFilePermissions.fromString("rw-r--r--"))
        assertFails { PortableAcceptanceSite.read(Path.of(direct.path),direct.sha256) }
        PortableAcceptanceSite.requireSocketLength("/" + "é".repeat(53))
        assertFails { PortableAcceptanceSite.requireSocketLength("/" + "é".repeat(54)) }
    }

    @Test fun historicalBindingWireDoesNotAddPortableField() {
        val json = Json { encodeDefaults = true }
        val prior = ExecutionBinding("trial",generation,ExecutionPhase.INSTALL,policy(cedar))
        assertFalse(json.encodeToString(prior).contains("portableSite"))
    }
}
