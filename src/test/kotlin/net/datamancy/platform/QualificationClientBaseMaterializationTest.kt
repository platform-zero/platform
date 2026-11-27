package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Tiny synthetic source fixtures; no SDK download, JDK or image build occurs. */
class QualificationClientBaseMaterializationTest {
    private val digest = "sha256:${"b".repeat(64)}"
    private val image = "docker.io/library/debian@$digest"
    private val jdk = AcquiredImage("qualification-client-debian-parent", "ROOT_REVIEWED_OFFICIAL_OCI_PARENT",
        "docker.io/library/debian:trixie", image,
        "a".repeat(64), listOf(image), digest, "amd64", "linux")
    private val inventory = AcquiredInventory(1, "acquired", listOf(jdk))
    private val inspect = """[{"Id":"sha256:${"a".repeat(64)}","Digest":"$digest","Os":"linux","Architecture":"amd64","RepoDigests":["$image"]}]"""
    private val id = "qcb-base-0123456789ab"

    private fun sourcePath(imagePath: String): String = when {
        imagePath.startsWith("/usr/") -> "assets/native/usr/" + imagePath.removePrefix("/usr/")
        imagePath.startsWith("/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/") ->
            "assets/chromium-1187/chrome-linux/" + imagePath.removePrefix(
                "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/")
        imagePath.startsWith("/opt/qualified-tools/") -> "assets/qualified-tools/" +
            imagePath.removePrefix("/opt/qualified-tools/")
        imagePath.startsWith("/opt/android-sdk/") -> "assets/android-sdk/" +
            imagePath.removePrefix("/opt/android-sdk/")
        imagePath.startsWith("/opt/android-avd/") -> "assets/android-avd/" +
            imagePath.removePrefix("/opt/android-avd/")
        else -> error("Unexpected synthetic fixture")
    }

    private fun source(): Path {
        val root = Files.createTempDirectory("qclient-offline-base-")
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
        Files.copy(Path.of("src/main/resources/runtime/qualified-client-base.Containerfile"),
            root.resolve("qualified-client-base.Containerfile"))
        Files.setPosixFilePermissions(root.resolve("qualified-client-base.Containerfile"),
            PosixFilePermissions.fromString("rw-r--r--"))
        val pythonRoot = "/usr/lib/python3.13/"
        val mandatory = QualificationClientImageBuild.toolPaths.values.toSet() +
            setOf("/usr/bin/python3", "/usr/lib/x86_64-linux-gnu/libnss3.so",
                "/usr/lib/x86_64-linux-gnu/libnspr4.so", "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
                "/opt/qualified-tools/bin/javac", "/opt/qualified-tools/lib/jspawnhelper",
                "/opt/qualified-tools/lib/modules", "/opt/qualified-tools/lib/jvm.cfg",
                "/opt/qualified-tools/lib/server/libjvm.so",
                "/opt/qualified-tools/release", "/opt/qualified-tools/jmods/jdk.compiler.jmod",
                "/opt/qualified-tools/jmods/java.base.jmod",
                "/opt/qualified-tools/conf/security/java.security",
                "/opt/qualified-tools/legal/java.base/LICENSE", "/opt/qualified-tools/lib/jrt-fs.jar",
                "/opt/android-sdk/cmdline-tools/latest/bin/avdmanager",
                "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64",
                "/opt/android-sdk/emulator/lib64/libemulator.so",
                "/opt/android-sdk/platform-tools/source.properties",
                "/opt/android-sdk/cmdline-tools/latest/source.properties",
                "/opt/android-sdk/build-tools/36.0.0/source.properties",
                "/opt/android-sdk/emulator/source.properties",
                "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/icudtl.dat",
                "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/resources.pak",
                "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/locales/en-US.pak") +
            listOf("encodings/__init__.py", "ssl.py", "sqlite3/__init__.py", "ctypes/__init__.py",
                "hashlib.py", "lib-dynload/_ssl.so", "lib-dynload/_hashlib.so",
                "lib-dynload/_sqlite3.so", "lib-dynload/_ctypes.so").map { pythonRoot + it } +
            (0 until 300).map { pythonRoot + "unit_module_%03d.py".format(it) } +
            (0 until 20).map { "/opt/qualified-tools/bin/unit-tool-%02d".format(it) } +
            (0 until 60).map { "/opt/qualified-tools/jmods/unit-%02d.jmod".format(it) } +
            (0 until 30).map { "/opt/qualified-tools/lib/unit-%02d.jar".format(it) } +
            listOf(34, 36).flatMap { api -> listOf("", "-reader").flatMap { role ->
                listOf("/opt/android-avd/p0v3-api$api$role.ini",
                    "/opt/android-avd/p0v3-api$api$role.avd/config.ini") } } +
            listOf(34,36).map { "/opt/android-sdk/system-images/android-$it/google_apis/x86_64/source.properties" }
        val rows = mandatory.toSet().sorted().mapIndexed { index, path ->
            val source = sourcePath(path)
            val contents = when {
                path.startsWith("/opt/android-avd/") && path.endsWith(".ini") -> {
                    val api = if ("api34" in path) 34 else 36
                    val avd = path.removePrefix("/opt/android-avd/").substringBefore('.')
                    if (path.endsWith("/config.ini"))
                        "avd.id=<build>\navd.name=<build>\ndisk.dataPartition.path=<temp>\nabi.type=x86_64\ntag.id=google_apis\nhw.sdCard.path=\n".plus(
                            "image.sysdir.1=system-images/android-$api/google_apis/x86_64/\n").toByteArray()
                    else "avd.ini.encoding=UTF-8\npath=/opt/android-avd/$avd.avd\ntarget=android-$api\n".toByteArray()
                }
                path.endsWith("/signed-producer-key.pem") ->
                    "-----BEGIN PUBLIC KEY-----\nsource-only-fixture\n-----END PUBLIC KEY-----\n".toByteArray()
                else -> "source-only fixture $index: $path".toByteArray()
            }
            val file = root.resolve(source)
            Files.createDirectories(file.parent)
            Files.write(file, contents)
            val signed = path.startsWith("/opt/qualified-tools/seafile-v9.0.15/")
            val executable = path in QualificationClientImageBuild.toolPaths.values.toSet() - setOf(
                "/opt/android-sdk/system-images/android-34/google_apis/x86_64/system.img",
                "/opt/android-sdk/system-images/android-36/google_apis/x86_64/system.img") &&
                (!signed || path.endsWith("/app/seaf-cli") || path.endsWith("/bin/seaf-daemon")) ||
                path == "/usr/bin/python3" || path.startsWith("/opt/qualified-tools/bin/") ||
                path in setOf("/opt/qualified-tools/lib/jspawnhelper",
                    "/opt/android-sdk/cmdline-tools/latest/bin/avdmanager",
                    "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64")
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(when {
                signed && executable -> "rwx------"
                signed -> "rw-------"
                executable -> "rwxr-xr-x"
                else -> "rw-r--r--"
            }))
            buildJsonObject {
                put("imagePath", path); put("sourcePath", source)
                put("sha256", ReleaseLocks.sha256(contents)); put("size", contents.size)
                put("sourceUri", "https://example.invalid/reviewed-unit/$index")
                put("sourceSha256", ReleaseLocks.sha256(contents))
                put("origin", when {
                    path.startsWith("/usr/") -> "distribution-package"
                    path.startsWith("/opt/android-avd/") || "seafile-v9.0.15" in path -> "first-party-derived"
                    else -> "vendor-source"
                })
            }
        }
        Files.setPosixFilePermissions(root.resolve("assets/qualified-tools/seafile-v9.0.15"),
            PosixFilePermissions.fromString("rwx------"))
        val signerRoot="/opt/qualified-tools/seafile-v9.0.15/"
        val closureSha=rows.single { it["imagePath"]?.jsonPrimitive?.content==
            signerRoot+"signed-producer-closure.json" }["sha256"]!!.jsonPrimitive.content
        val selectedRows=rows.map { row ->
            val image=row["imagePath"]!!.jsonPrimitive.content
            val name=image.removePrefix(signerRoot)
            when {
                image.startsWith(signerRoot) && name in setOf("signed-producer-closure.json",
                    "signed-producer-key.pem","signed-producer-closure.sig") ->
                    JsonObject(row.toMutableMap().apply {
                        put("sourceUri",JsonPrimitive("first-party-local:sha256:$closureSha"))
                        put("sourceSha256",row["sha256"]!!)
                    })
                image.startsWith(signerRoot) -> JsonObject(row.toMutableMap().apply {
                    put("sourceUri",JsonPrimitive(
                        "https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/main/s/seafile/unit.deb"))
                })
                else -> row
            }
        }
        val manifest = root.resolve("assets/source-manifest.json")
        Files.writeString(manifest, buildJsonObject {
            put("schemaVersion", 1); put("assets", JsonArray(selectedRows))
        }.toString())
        Files.setPosixFilePermissions(manifest, PosixFilePermissions.fromString("rw-r--r--"))
        Files.walk(root.resolve("assets")).use { tree -> tree.forEach { path ->
            if (Files.isDirectory(path)) Files.setPosixFilePermissions(path,
                PosixFilePermissions.fromString(if (path == root.resolve(
                    "assets/qualified-tools/seafile-v9.0.15")) "rwx------" else "rwxr-xr-x"))
        } }
        return root
    }

    private fun discard(root: Path) {
        Files.walk(root).use { tree -> tree.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
    }

    @Test fun `only pinned non-executable Android RenderScript device libraries accept cross target ELF`() {
        val uri="https://dl.google.com/android/repository/build-tools_r36_linux.zip"
        val sha="5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b"
        val prefix="/opt/android-sdk/build-tools/36.0.0/renderscript/lib/"
        for((arch,elfClass,machine) in listOf(Triple("arm64-v8a",2,183),
                Triple("armeabi-v7a",1,40),Triple("x86",1,3))) {
            val path=Files.createTempFile("reviewed-device-link-", ".so")
            val header=ByteArray(64);header[0]=0x7f;header[1]='E'.code.toByte()
            header[2]='L'.code.toByte();header[3]='F'.code.toByte()
            header[4]=elfClass.toByte();header[5]=1;header[18]=machine.toByte()
            Files.write(path,header)
            Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-r--r--"))
            val image=prefix+"blas/$arch/libblasV8.so"
            assertTrue(QualificationClientBaseMaterialization.validatedCrossTargetRenderScript(
                image,uri,sha,"vendor-source",path))
            assertTrue(!QualificationClientBaseMaterialization.validatedCrossTargetRenderScript(
                prefix+"blas/$arch/unlisted.so",uri,sha,"vendor-source",path))
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.validatedCrossTargetRenderScript(
                    image,uri,"0".repeat(64),"vendor-source",path) }
            header[18]=62;Files.write(path,header)
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.validatedCrossTargetRenderScript(
                    image,uri,sha,"vendor-source",path) }
        }
    }
    @Test fun `complete offline source plan pins full JDK and exact asset context but cannot build`() {
        val root = source()
        try {
            val plan = QualificationClientBaseMaterialization.plan(root, inventory, inspect, id)
            assertEquals("localhost/p0v3-qualified-client-base:build-$id", plan.tag)
            assertEquals(QualificationClientBaseMaterialization.RECIPE_SHA256, plan.recipeSha256)
            val recipe = Files.readString(root.resolve("qualified-client-base.Containerfile"))
            assertTrue("USER 1000:1000" in recipe && "--network=none" in recipe &&
                "/opt/qualified-tools/bin/java" in recipe &&
                "P0V3_JDK21_SOURCE_OK" in recipe &&
                "import hashlib, json, ssl, sqlite3, ctypes, sysconfig, seafile, seafile.rpcclient, pysearpc" in recipe &&
                "'/opt/android-sdk/emulator/emulator', '-version'" in recipe &&
                "signed-producer-key.pem" in recipe &&
                "source_sha != h" in recipe &&
                "first-party-local:sha256:" in recipe &&
                "stat.S_IMODE(owned(root, True).st_mode) != 0o700" in recipe &&
                "hashlib.file_digest(source, 'sha256').hexdigest() != expected[path]" in recipe &&
                "os.chmod(path, 0o755 if executable else 0o644, follow_symlinks=False)" in recipe &&
                recipe.indexOf("Seafile copied byte changed after pinned image verification") <
                    recipe.indexOf("os.chmod(path, 0o755 if executable else 0o644") &&
                recipe.indexOf("os.chmod(parent, 0o755") < recipe.indexOf("USER 1000:1000"))
            assertEquals(root.toString(), plan.argv.last())
            assertTrue(listOf("--pull=never", "--network=none", "--no-cache", "--format=oci")
                .all { it in plan.argv })
            assertEquals(2, plan.argv.count { it == "--build-arg" })
            QualificationClientBaseMaterialization.validate(plan)
            val signedRoot = root.resolve("assets/qualified-tools/seafile-v9.0.15")
            Files.setPosixFilePermissions(signedRoot, PosixFilePermissions.fromString("rwxr-xr-x"))
            assertFailsWith<IllegalArgumentException> { QualificationClientBaseMaterialization.validate(plan) }
            Files.setPosixFilePermissions(signedRoot, PosixFilePermissions.fromString("rwx------"))
            val recipePath = root.resolve("qualified-client-base.Containerfile")
            Files.writeString(recipePath, recipe + "\n# altered after review\n")
            assertFailsWith<IllegalArgumentException> { QualificationClientBaseMaterialization.validate(plan) }
            Files.writeString(recipePath, recipe)
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.validate(plan.copy(argv = plan.argv + "--pull=always"))
            }
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.plan(root, inventory.copy(status = "downloaded"),
                    inspect, id)
            }
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.plan(root, inventory.copy(images = listOf(
                    jdk.copy(reference = "docker.io/library/debian:bookworm"))),
                    inspect, id)
            }
            val extra = root.resolve("assets/chromium-1187/chrome-linux/unlisted-binary")
            Files.writeString(extra, "not in owner asset manifest")
            assertFailsWith<IllegalArgumentException> { QualificationClientBaseMaterialization.validate(plan) }
            Files.delete(extra)
            val missing = root.resolve(sourcePath("/opt/android-sdk/system-images/android-36/google_apis/x86_64/system.img"))
            Files.delete(missing)
            assertFailsWith<Exception> { QualificationClientBaseMaterialization.validate(plan) }
        } finally { discard(root) }
    }

    @Test fun `all four native AVD indexes must be pinned and cannot escape their paired templates`() {
        val root = source()
        try {
            val plan = QualificationClientBaseMaterialization.plan(root, inventory, inspect, id)
            QualificationClientBaseMaterialization.validate(plan)
            val index = root.resolve("assets/android-avd/p0v3-api34-reader.ini")
            Files.setPosixFilePermissions(index, PosixFilePermissions.fromString("rw-------"))
            assertFailsWith<IllegalArgumentException> { QualificationClientBaseMaterialization.validate(plan) }
            Files.setPosixFilePermissions(index, PosixFilePermissions.fromString("rw-r--r--"))
            Files.writeString(index, "avd.ini.encoding=UTF-8\npath=/opt/android-avd/p0v3-api36-reader.avd\n" +
                "target=android-34\n")
            assertFailsWith<IllegalArgumentException> { QualificationClientBaseMaterialization.validate(plan) }
            Files.delete(index)
            assertFailsWith<Exception> { QualificationClientBaseMaterialization.validate(plan) }
        } finally { discard(root) }
    }

    @Test fun `local signer URI groups reviewed closure but each signer source SHA is its own bytes`() {
        val root=source()
        try {
            QualificationClientBaseMaterialization.validateStagedContext(root)
            val file=root.resolve("assets/source-manifest.json")
            val original=Files.readString(file)
            val manifest=Json.parseToJsonElement(original).jsonObject
            val rows=manifest.getValue("assets").jsonArray
            val key="/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem"
            fun changed(field:String,value:String)=buildJsonObject {
                put("schemaVersion",1)
                put("assets",JsonArray(rows.map { row ->
                    if(row.jsonObject.getValue("imagePath").jsonPrimitive.content!=key) row
                    else JsonObject(row.jsonObject.toMutableMap().apply { put(field,JsonPrimitive(value)) })
                }))
            }.toString()
            Files.writeString(file,changed("sourceSha256","f".repeat(64)))
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.validateStagedContext(root) }
            Files.writeString(file,changed("sourceUri","https://snapshot.debian.org/archive/debian/fake-key.pem"))
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.validateStagedContext(root) }
        } finally { discard(root) }
    }
    @Test fun `empty input and forged AVD configuration refuse before any build`() {
        val root = source()
        try {
            Files.writeString(root.resolve("assets/source-manifest.json"), "{}")
            assertFailsWith<Exception> {
                QualificationClientBaseMaterialization.plan(root, inventory, inspect, id)
            }
        } finally { discard(root) }
        val another = source()
        try {
            Files.writeString(another.resolve("assets/android-avd/p0v3-api34.avd/config.ini"),
                "avd.id=<build>\navd.name=<build>\ndisk.dataPartition.path=<temp>\nabi.type=x86_64\ntag.id=google_apis\n" +
                    "image.sysdir.1=system-images/android-36/google_apis/x86_64/\n")
            assertFailsWith<IllegalArgumentException> {
                QualificationClientBaseMaterialization.plan(another, inventory, inspect, id)
            }
        } finally { discard(another) }
    }
}
