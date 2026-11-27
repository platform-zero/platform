package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.encodeToJsonElement
import kotlin.test.assertFails
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Pure source fixtures; they do not establish real Podman RepoDigests or image custody. */
class QualificationClientImageBuildTest {
    private val hash = "a".repeat(64)
    private val baseDigest = "sha256:${"b".repeat(64)}"
    private val basePin = "example.org/verified/toolchain@$baseDigest"
    private val buildId = "qcb-0123456789ab"
    private val tag = "localhost/p0v3-qualified-client:build-$buildId"
    private val base = AcquiredImage("toolchain-base", "https://example.org/source", basePin,
        basePin, hash, listOf(basePin), baseDigest, "amd64", "linux")
    private val inventory = AcquiredInventory(1, "acquired", listOf(base))
    private val pins = QualificationClientImageBuild.toolArgs.associateWith { "c".repeat(64) }

    private val runtimeFields = """"WorkingDir":"/opt/p0v3/acceptance","Env":["ANDROID_HOME=/opt/android-sdk","ANDROID_SDK_ROOT=/opt/android-sdk","ANDROID_AVD_HOME=/opt/android-avd","JAVA_HOME=/opt/qualified-tools","HOME=/tmp","XDG_RUNTIME_DIR=/tmp","TMPDIR=/tmp","PATH=/opt/qualified-tools/seafile-v9.0.15/bin:/opt/qualified-tools/bin:/opt/android-sdk/platform-tools:/usr/bin:/bin","LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu:/opt/android-sdk/emulator/lib64:/opt/android-sdk/emulator/lib64/qt/lib","PYTHONPATH=/opt/qualified-tools/seafile-v9.0.15/python"]"""

    private fun inspected(id: String, digest: String, pinned: String, tagName: String = tag,
        user: String = "1000:1000", entry: String = QualificationClientImageBuild.INSTALLED_ENTRY): String {
        val repos = if (pinned.isEmpty()) "[]" else "[\"$pinned\"]"
        return """[{"Id":"sha256:$id","Digest":"$digest","Architecture":"amd64","Os":"linux","RepoTags":["$tagName"],"RepoDigests":$repos,"Config":{"Entrypoint":["/usr/bin/python3","$entry"],"User":"$user",$runtimeFields}}]"""
    }

    private fun source(): Path {
        val original = Path.of("src/main/resources/runtime").toAbsolutePath().normalize()
        val context = Files.createTempDirectory("qclient-source-plan-")
        for (name in listOf("qualified-client.Containerfile", "qualified-client-entry.py"))
            Files.copy(original.resolve(name), context.resolve(name))
        return context
    }

    private fun discard(root: Path) {
        Files.walk(root).use { tree -> tree.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
    }

    @Test fun `one-use tag plan has no invented digest and refuses changed source or argv`() {
        val context = source()
        try {
            val plan = QualificationClientImageBuild.plan(context, inventory,
                inspected(hash, baseDigest, basePin), pins, buildId)
            assertEquals(tag, plan.tag)
            assertEquals("21e7d0d35cfcad69c7be65962962ffa317245a90a754ad57698bb9c2f5f51710",
                QualificationClientImageBuild.ENTRY_SHA256)
            assertEquals(ReleaseLocks.sha256(Files.readAllBytes(context.resolve("qualified-client-entry.py"))),
                plan.entrySha256)
            assertEquals(QualificationClientImageBuild.CONTAINERFILE_SHA256, plan.containerfileSha256)
            assertEquals("build", plan.argv.first())
            assertTrue(listOf("--pull=never", "--network=none", "--no-cache", "--format=oci")
                .all { it in plan.argv })
            assertEquals(tag, plan.argv[plan.argv.indexOf("--tag") + 1])
            assertEquals(20, plan.argv.count { it == "--build-arg" })
            assertTrue("TOOLCHAIN_BASE=$basePin" in plan.argv)
            assertTrue("ENTRY_SHA256=${QualificationClientImageBuild.ENTRY_SHA256}" in plan.argv)
            assertFalse("ENTRY_SHA256=50c7ec56189ab412f938525d1c74c688be9fd6da545c2709c60eed7f8f55187b" in plan.argv)
            assertFalse(plan.argv.any { it in listOf("pull", "/bin/sh", "sh", "bash", "--privileged") })
            assertEquals(context.toString(), plan.argv.last())
            QualificationClientImageBuild.validate(plan)
            for (changed in listOf(plan.copy(argv = plan.argv + "--pull=always"),
                plan.copy(tag = "localhost/p0v3-qualified-client:latest"),
                plan.copy(buildId = "qcb-foreign")))
                assertFailsWith<IllegalArgumentException> { QualificationClientImageBuild.validate(changed) }
            for (bad in listOf(pins - "SEAF_CLOSURE_SHA256", pins + ("unreviewed" to hash),
                pins + ("JAVA_SHA256" to "0".repeat(63))))
                assertFailsWith<IllegalArgumentException> {
                    QualificationClientImageBuild.plan(context, inventory,
                        inspected(hash, baseDigest, basePin), bad, buildId)
                }
            assertFailsWith<IllegalArgumentException> {
                QualificationClientImageBuild.plan(context, inventory.copy(status = "source-only"),
                    inspected(hash, baseDigest, basePin), pins, buildId)
            }
            assertFailsWith<IllegalArgumentException> {
                QualificationClientImageBuild.plan(context, inventory,
                    inspected(hash, baseDigest, "example.org/other@$baseDigest"), pins, buildId)
            }
            assertFailsWith<IllegalArgumentException> {
                QualificationClientImageBuild.plan(context, inventory,
                    inspected(hash, baseDigest, basePin), pins, "qcb-foreign")
            }
            Files.writeString(context.resolve("qualified-client-entry.py"), "changed entry bytes")
            assertFailsWith<IllegalArgumentException> { QualificationClientImageBuild.validate(plan) }
        } finally { discard(context) }
    }

    @Test fun `OCI archive manifest and actual installed entry bind local image without a fake RepoDigest`() {
        val context = source()
        val imageRoot = Files.createTempDirectory("qclient-image-mount-")
        val ociRoot = Files.createTempDirectory("qclient-oci-export-")
        try {
            fun placed(root: Path, absolute: String, contents: ByteArray): Path =
                root.resolve(absolute.removePrefix("/")).also {
                    Files.createDirectories(it.parent); Files.write(it, contents)
                }
            val entryPath = placed(imageRoot, QualificationClientImageBuild.INSTALLED_ENTRY,
                Files.readAllBytes(context.resolve("qualified-client-entry.py")))
            val actualPins = QualificationClientImageBuild.toolPaths.mapValues { (name, path) ->
                val bytes = "fixture-$name".toByteArray()
                placed(imageRoot, path, bytes)
                ReleaseLocks.sha256(bytes)
            }
            val plan = QualificationClientImageBuild.plan(context, inventory,
                inspected(hash, baseDigest, basePin), actualPins, buildId)
            val config = """{"os":"linux","architecture":"amd64","config":{"User":"1000:1000","Entrypoint":["/usr/bin/python3","/opt/p0v3/qualified-client-entry.py"],$runtimeFields}}""".toByteArray()
            val id = ReleaseLocks.sha256(config)
            val layer = "real layer fixture".toByteArray()
            val layerHash = ReleaseLocks.sha256(layer)
            val manifest = """{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:$id","size":${config.size}},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:$layerHash","size":${layer.size}}]}""".toByteArray()
            val digest = "sha256:${ReleaseLocks.sha256(manifest)}"
            placed(ociRoot, "/oci-layout", """{"imageLayoutVersion":"1.0.0"}""".toByteArray())
            placed(ociRoot, "/index.json", """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$digest","size":${manifest.size},"platform":{"os":"linux","architecture":"amd64"}}]}""".toByteArray())
            placed(ociRoot, "/blobs/sha256/$id", config)
            placed(ociRoot, "/blobs/sha256/$layerHash", layer)
            val manifestPath = placed(ociRoot, "/blobs/sha256/${digest.removePrefix("sha256:")}", manifest)
            fun observation(nativeDigest: String = "", repo: String = "", nativeEntry: String =
                QualificationClientImageBuild.INSTALLED_ENTRY) = QualificationClientImageObservation(
                inspected(id, nativeDigest, repo, entry = nativeEntry), imageRoot, ociRoot)
            val local = QualificationClientImageBuild.verify(plan, observation())
            assertEquals(digest, local.manifestDigest)
            assertEquals(id, local.imageId)
            assertNull(local.pinnedImage) // An exported archive is not yet a pullable digest reference.
            assertEquals(actualPins, local.toolSha256)
            val published = "localhost/p0v3-qualified-client@$digest"
            assertEquals(published, QualificationClientImageBuild.verify(plan,
                observation(digest, published)).pinnedImage)
            // Native serialization Digest need not equal the separately hashed OCI export.
            // It cannot become a published reference without an actual native RepoDigest.
            val distinct = "sha256:${"e".repeat(64)}"
            assertNull(QualificationClientImageBuild.verify(plan,
                observation(distinct,"localhost/p0v3-qualified-client@$distinct")).pinnedImage)
            for (bad in listOf(
                inspected(id,distinct,"").replace("/opt/p0v3/acceptance","/tmp"),
                inspected(id,distinct,"").replace("\"HOME=/tmp\"", "\"HOME=/tmp\",\"LEAK=other\""),
                inspected(id,distinct,"").replace("\"User\"", "\"Cmd\":[\"bash\"],\"User\""),
                inspected(hash,distinct,"")))
                assertFails { QualificationClientImageBuild.verifyExport(plan,bad,ociRoot) }
            val assets=Files.createDirectories(context.resolve("assets"))
            val staged=assets.resolve("source-manifest.json")
            val reviewed="""{"assets":[${actualPins.keys.joinToString(",") { "{}" }}]}"""
            Files.writeString(staged,reviewed)
            Files.setPosixFilePermissions(staged,PosixFilePermissions.fromString("rw-r--r--"))
            val manifestSha=ReleaseLocks.sha256(reviewed.encodeToByteArray())
            val probe=buildJsonObject {
                put("uid",1000); put("gid",1000); put("manifestSha256",manifestSha)
                put("rowsVerified",actualPins.size); put("entrySha256",plan.entrySha256)
                put("toolSha256",Json.encodeToJsonElement(actualPins))
            }.toString()
            fun runProbe(output:String, exit:Int, success:Boolean) {
                val op=Files.createTempDirectory("qclient-readback-")
                try {
                    var calls=0
                    val execution=QualificationClientBuildExecution(RuntimeCommands { argv ->
                        calls++
                        assertTrue(Files.isRegularFile(op.resolve("image-contained-byte-readback.intent.json")))
                        assertTrue(listOf("--network=none","--pull=never","--read-only","--cap-drop=ALL",
                            "1000:1000","sha256:$id").all { it in argv })
                        assertFalse(argv.any { it in listOf("--volume","--mount","--privileged",tag) })
                        RuntimeCommandResult(exit,output)
                    },{})
                    fun read()=execution.finalReadback(op,plan,inspected(id,distinct,""),ociRoot,context,manifestSha)
                    if(success) assertEquals(actualPins,read().toolSha256) else assertFails { read() }
                    val ack=Json.decodeFromString<QualificationClientBuildCommandAck>(
                        Files.readString(op.resolve("image-contained-byte-readback.ack.json")))
                    assertEquals(exit,ack.exitCode)
                    assertEquals(ReleaseLocks.sha256(output.encodeToByteArray()),ack.stdoutSha256)
                    assertFails { read() }
                    assertEquals(1,calls)
                } finally { discard(op) }
            }
            runProbe(probe,0,true)
            runProbe(probe,8,false)
            runProbe(probe.replace(manifestSha,"0".repeat(64)),0,false)
            runProbe(probe.replace(plan.entrySha256,"0".repeat(64)),0,false)
            runProbe(probe.replace(actualPins.getValue("JAVA_SHA256"),"0".repeat(64)),0,false)
            runProbe(probe.replace("\"rowsVerified\":18", "\"rowsVerified\":17"),0,false)
            for (changed in listOf(observation(digest, "localhost/p0v3-qualified-client@sha256:${"f".repeat(64)}"),
                observation(nativeEntry = "/usr/local/bin/qualified-client-entry.py")))
                assertFailsWith<IllegalArgumentException> { QualificationClientImageBuild.verify(plan, changed) }
            Files.writeString(manifestPath, "forged OCI manifest")
            assertFailsWith<IllegalArgumentException> { QualificationClientImageBuild.verify(plan, observation()) }
            Files.write(manifestPath, manifest)
            Files.writeString(entryPath, "old image entry")
            assertFailsWith<IllegalArgumentException> { QualificationClientImageBuild.verify(plan, observation()) }
            Files.write(entryPath, Files.readAllBytes(context.resolve("qualified-client-entry.py")))
            val java = imageRoot.resolve(QualificationClientImageBuild.toolPaths.getValue("JAVA_SHA256").removePrefix("/"))
            Files.writeString(java, "altered Java")
            assertFailsWith<IllegalArgumentException> { QualificationClientImageBuild.verify(plan, observation()) }
            Files.delete(entryPath)
            placed(imageRoot, "/usr/local/bin/qualified-client-entry.py",
                Files.readAllBytes(context.resolve("qualified-client-entry.py")))
            assertFailsWith<Exception> { QualificationClientImageBuild.verify(plan, observation()) }
        } finally { discard(imageRoot); discard(ociRoot); discard(context) }
    }
}
