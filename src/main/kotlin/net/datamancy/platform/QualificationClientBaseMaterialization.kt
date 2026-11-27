package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlinx.serialization.json.*

/** Source plan, not an acquisition receipt, native build, vendor signature or ready base.
 * `jdk` is the legacy field name for the acquired Debian trixie distribution parent;
 * the full JDK21 actually installed in the client comes from the verified original
 * JDK21_ARCHIVE under /opt/qualified-tools, never from this parent image.
 */
internal data class QualificationClientBasePlan(val buildId: String, val tag: String,
    val context: Path, val recipeSha256: String, val manifestSha256: String,
    val jdk: AcquiredImage, val argv: List<String>)

internal object QualificationClientBaseMaterialization {
    private val json = Json { ignoreUnknownKeys = false }
    private val hash = Regex("[a-f0-9]{64}")
    private val digest = Regex("sha256:[a-f0-9]{64}")
    private val buildId = Regex("qcb-base-[a-f0-9]{12}")
    private val reference = Regex("[a-z0-9.-]+/[a-zA-Z0-9/_.-]+@sha256:[a-f0-9]{64}")
    private val parentTag = Regex("docker\\.io/library/debian:trixie")
    private const val repo = "localhost/p0v3-qualified-client-base"
    private val prefixes = mapOf(
        "/usr/" to "assets/native/usr/",
        "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/" to
            "assets/chromium-1187/chrome-linux/",
        "/opt/qualified-tools/" to "assets/qualified-tools/",
        "/opt/android-sdk/" to "assets/android-sdk/",
        "/opt/android-avd/" to "assets/android-avd/")
    private val required = QualificationClientImageBuild.toolPaths.values.toSet() +
        setOf("/usr/bin/python3", "/usr/lib/x86_64-linux-gnu/libnss3.so",
            "/usr/lib/x86_64-linux-gnu/libnspr4.so",
            "/opt/qualified-tools/bin/javac", "/opt/qualified-tools/lib/jspawnhelper",
            "/opt/qualified-tools/lib/modules",
            "/opt/qualified-tools/lib/jvm.cfg", "/opt/qualified-tools/release",
            "/opt/qualified-tools/jmods/jdk.compiler.jmod",
            "/opt/android-sdk/cmdline-tools/latest/bin/avdmanager",
            "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64",
            "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/icudtl.dat",
            "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/resources.pak") +
        (34..36 step 2).flatMap { api -> listOf("", "-reader").flatMap { role ->
            listOf("/opt/android-avd/p0v3-api$api$role.ini",
                "/opt/android-avd/p0v3-api$api$role.avd/config.ini") } }
    private val allowedOrigins = setOf("vendor-source", "distribution-package", "first-party-derived")
    private val executableTools = QualificationClientImageBuild.toolPaths.values.toSet() +
        setOf("/usr/bin/python3", "/opt/qualified-tools/bin/javac",
            "/opt/android-sdk/cmdline-tools/latest/bin/avdmanager") - setOf(
        "/opt/android-sdk/system-images/android-34/google_apis/x86_64/system.img",
        "/opt/android-sdk/system-images/android-36/google_apis/x86_64/system.img",
        "/opt/qualified-tools/seafile-v9.0.15/python/seafile/__init__.py",
        "/opt/qualified-tools/seafile-v9.0.15/python/seafile/rpcclient.py",
        "/opt/qualified-tools/seafile-v9.0.15/python/pysearpc/__init__.py",
        "/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.json",
        "/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem",
        "/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.sig")

    private fun executable(image: String): Boolean = image in executableTools ||
        image in QualificationClientExecutablePaths.additional ||
        image.startsWith("/opt/qualified-tools/bin/") ||
        image in setOf("/opt/qualified-tools/lib/jspawnhelper", "/opt/qualified-tools/lib/jexec",
            "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64",
            "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome_crashpad_handler") ||
        image.startsWith("/opt/android-sdk/cmdline-tools/latest/bin/") ||
        image.matches(Regex("/usr/bin/python3\\.[0-9]+")) ||
        image.matches(Regex("/opt/android-sdk/emulator/bin64/(?:crashpad_handler|emulator-check)"))

    private fun safeFile(path: Path, max: Long): ByteArray {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1L..max)
        return Files.readAllBytes(path).also { require(it.size.toLong() in 1L..max) }
    }

    private fun sourceHash(path: Path, size: Long): String {
        require(size in 1L..(16L * 1024 * 1024 * 1024) && path.isAbsolute &&
            path.normalize() == path && path.toRealPath() == path &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) == size)
        val sha = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(1024 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                sha.update(buffer, 0, n)
            }
        }
        return sha.digest().joinToString("") { "%02x".format(it) }
    }

    /** The 18 official build-tools RenderScript device-link libraries are target
     * artifacts, not host executables. Require their exact reviewed archive pin,
     * canonical target ABI and non-executable mode; all other ELF remains amd64. */
    internal fun validatedCrossTargetRenderScript(image:String,uri:String,sourceSha:String,
        origin:String,path:Path):Boolean {
        val prefix="/opt/android-sdk/build-tools/36.0.0/renderscript/lib/"
        if(!image.startsWith(prefix)) return false
        val parts=image.removePrefix(prefix).split('/')
        if(parts.size!=3 || parts[1] !in setOf("arm64-v8a","armeabi-v7a","x86") ||
            !when(parts[0]) {
                "blas" -> parts[2]=="libblasV8.so"
                "intermediates" -> parts[2] in setOf("libc.so","libm.so")
                "packaged" -> parts[2] in setOf("libRSSupport.so","librsjni.so","librsjni_androidx.so")
                else -> false
            }) return false
        require(uri=="https://dl.google.com/android/repository/build-tools_r36_linux.zip" &&
            sourceSha=="5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b" &&
            origin=="vendor-source" && Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rw-r--r--"))
        val header=Files.newInputStream(path,NOFOLLOW_LINKS).use { it.readNBytes(64) }
        val target=when(parts[1]) {
            "arm64-v8a" -> 2 to 183
            "armeabi-v7a" -> 1 to 40
            else -> 1 to 3
        }
        require(header.size==64 && header[0]==0x7f.toByte() &&
            header[1]=='E'.code.toByte() && header[2]=='L'.code.toByte() &&
            header[3]=='F'.code.toByte() && header[4]==target.first.toByte() &&
            header[5]==1.toByte() && header[18]==target.second.toByte() &&
            header[19]==0.toByte()) { "Official RenderScript device-link ABI mismatch" }
        return true
    }

    private fun x64IfElf(path: Path) {
        val header = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(64) }
        if (header.size >= 4 && header[0] == 0x7f.toByte() &&
            header[1] == 'E'.code.toByte() && header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()) {
            require(header.size == 64 && header[4] == 2.toByte() &&
                header[5] == 1.toByte() && header[18] == 62.toByte() &&
                header[19] == 0.toByte()) { "Staged ELF is not linux/amd64" }
        }
    }

    /** The owner supplies original, independently reviewed receipts and raw native base
     * inspect; these strings and hashes cannot themselves establish upstream custody.
     * No asset is downloaded or generated by this pure planner.
     */
    fun plan(context: Path, jdkInventory: AcquiredInventory, baseInspectJson: String,
        id: String, reviewedImageOnlyRecipeSha256: String? = null): QualificationClientBasePlan {
        require(reviewedImageOnlyRecipeSha256 == null ||
            reviewedImageOnlyRecipeSha256 == QualificationImageOnlyDerivedReview.RECIPE &&
            context == QualificationImageOnlyDerivedReview.derived)
        require(context.isAbsolute && context.normalize() == context && context.toRealPath() == context &&
            Files.isDirectory(context, NOFOLLOW_LINKS) && buildId.matches(id) &&
            jdkInventory.schemaVersion == 1 && jdkInventory.status == "acquired" &&
            jdkInventory.images.size == 1)
        val jdk = jdkInventory.images.single()
        require(jdk.product == "qualification-client-debian-parent" &&
            jdk.source == "ROOT_REVIEWED_OFFICIAL_OCI_PARENT" &&
            jdk.os == "linux" && jdk.architecture == "amd64" &&
            parentTag.matches(jdk.reference) &&
            jdk.pinnedImage.startsWith("docker.io/library/debian@sha256:") &&
            reference.matches(jdk.pinnedImage) && digest.matches(jdk.selectedManifestDigest) &&
            jdk.pinnedImage.endsWith("@${jdk.selectedManifestDigest}") &&
            hash.matches(jdk.imageId) && jdk.pinnedImage in jdk.repoDigests &&
            baseInspectJson.toByteArray().size in 1..65536)
        val inspected = json.parseToJsonElement(baseInspectJson).jsonArray.single().jsonObject
        require(inspected.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") == jdk.imageId &&
            inspected.getValue("Digest").jsonPrimitive.content == jdk.selectedManifestDigest &&
            inspected.getValue("Os").jsonPrimitive.content == "linux" &&
            inspected.getValue("Architecture").jsonPrimitive.content == "amd64" &&
            jdk.pinnedImage in inspected.getValue("RepoDigests").jsonArray.map { it.jsonPrimitive.content })
        validateStagedContext(context)
        val pin = ReleaseLocks.sha256(safeFile(context.resolve("assets/source-manifest.json"), 4 * 1024 * 1024))
        val tag = "$repo:build-$id"
        val recipeSha=reviewedImageOnlyRecipeSha256 ?: RECIPE_SHA256
        val argv = command(context, jdk, pin, tag, recipeSha)
        return QualificationClientBasePlan(id, tag, context, recipeSha, pin, jdk, argv)
    }

    /** Independent closure check for the acquisition producer, before reporting a staged
     * context. This is not a JDK selection, native image build, or readiness claim. */
    internal fun validateStagedContext(context: Path) {
        require(context.isAbsolute && context.normalize() == context &&
            context.toRealPath() == context && Files.isDirectory(context, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(context, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------"))
        val recipePath = context.resolve("qualified-client-base.Containerfile")
        require(Files.getPosixFilePermissions(recipePath, NOFOLLOW_LINKS) ==
            PosixFilePermissions.fromString("rw-r--r--") &&
            ReleaseLocks.sha256(safeFile(recipePath, 65536)) == RECIPE_SHA256)
        val manifestPath = context.resolve("assets/source-manifest.json")
        require(Files.getPosixFilePermissions(manifestPath, NOFOLLOW_LINKS) ==
            PosixFilePermissions.fromString("rw-r--r--")) {
            "Copied manifest must be readable by the non-root QClient"
        }
        validateAssets(context, safeFile(manifestPath, 4 * 1024 * 1024))
    }

    private fun validateAssets(context: Path, bytes: ByteArray) {
        val content = bytes.decodeToString(throwOnInvalidSequence = true)
        val manifest = json.parseToJsonElement(content).jsonObject
        require(manifest.keys == setOf("schemaVersion", "assets") &&
            manifest.getValue("schemaVersion").jsonPrimitive.int == 1)
        val rows = manifest.getValue("assets").jsonArray
        require(rows.size in required.size..200000)
        val signerRoot="/opt/qualified-tools/seafile-v9.0.15/"
        val signerNames=setOf("signed-producer-closure.json","signed-producer-key.pem",
            "signed-producer-closure.sig")
        val signerRows=rows.filter { row ->
            row.jsonObject.getValue("imagePath").jsonPrimitive.content.removePrefix(signerRoot) in signerNames &&
                row.jsonObject.getValue("imagePath").jsonPrimitive.content.startsWith(signerRoot) }
        require(signerRows.size==3 && signerRows.map {
            it.jsonObject.getValue("imagePath").jsonPrimitive.content.removePrefix(signerRoot)
        }.toSet()==signerNames)
        val closureSha=signerRows.single { it.jsonObject.getValue("imagePath").jsonPrimitive.content==
            signerRoot+"signed-producer-closure.json" }.jsonObject.getValue("sha256").jsonPrimitive.content
        require(hash.matches(closureSha))
        val names = HashSet<String>()
        val sourceNames = HashSet<String>()
        var deviceLinkLibraries=0
        for (row in rows) {
            val item = row.jsonObject
            require(item.keys == setOf("imagePath", "sourcePath", "sha256", "size",
                "sourceUri", "sourceSha256", "origin"))
            val image = item.getValue("imagePath").jsonPrimitive.content
            val source = item.getValue("sourcePath").jsonPrimitive.content
            val prefix = prefixes.keys.singleOrNull { image.startsWith(it) }
                ?: throw IllegalArgumentException("Foreign base image destination")
            val expected = prefixes.getValue(prefix) + image.removePrefix(prefix)
            val localSigner=image.startsWith(signerRoot) &&
                image.removePrefix(signerRoot) in signerNames
            val uri=item.getValue("sourceUri").jsonPrimitive.content
            val origin=item.getValue("origin").jsonPrimitive.content
            require(source == expected && !source.split('/').any { it in setOf(".", "..", "") } &&
                image !in names && source !in sourceNames &&
                hash.matches(item.getValue("sha256").jsonPrimitive.content) &&
                hash.matches(item.getValue("sourceSha256").jsonPrimitive.content) &&
                origin in allowedOrigins &&
                (!image.startsWith("/usr/") || origin=="distribution-package") &&
                (!image.startsWith("/opt/android-avd/") ||
                    !image.endsWith(".ini") || origin=="first-party-derived") &&
                (if(localSigner) origin=="first-party-derived" &&
                    uri=="first-party-local:sha256:$closureSha" &&
                    item.getValue("sourceSha256").jsonPrimitive.content==
                        item.getValue("sha256").jsonPrimitive.content
                else uri.startsWith("https://") && uri.length in 16..2048 &&
                    (!image.startsWith(signerRoot) || origin=="first-party-derived" &&
                        uri.startsWith("https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/") )))
            val path = context.resolve(source)
            val size = item.getValue("size").jsonPrimitive.long
            require(path.startsWith(context) &&
                sourceHash(path, size) == item.getValue("sha256").jsonPrimitive.content)
            if(validatedCrossTargetRenderScript(image,uri,
                    item.getValue("sourceSha256").jsonPrimitive.content,origin,path))
                deviceLinkLibraries++
            else x64IfElf(path)
            require((Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L)
            val permissions = Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
            val signed = image.startsWith("/opt/qualified-tools/seafile-v9.0.15/")
            require(permissions == PosixFilePermissions.fromString(when {
                signed && executable(image) -> "rwx------"
                signed -> "rw-------"
                executable(image) -> "rwxr-xr-x"
                else -> "rw-r--r--"
            })) {
                "Staged files must be private signed originals or usable non-root copy inputs"
            }
            val name = path.fileName.toString().lowercase()
            require(name !in setOf("id_rsa", "id_ed25519", "debug.keystore") &&
                listOf(".key", ".p12", ".pfx", ".pkcs12").none { name.endsWith(it) }) {
                "Private key material cannot enter the QClient image"
            }
            if (name.endsWith(".pem")) {
                require(size <= 1048576 && !safeFile(path, 1048576).decodeToString()
                    .contains("PRIVATE KEY"))
            }
            if (image == "/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem")
                require(safeFile(path, 4096).decodeToString(throwOnInvalidSequence = true)
                    .startsWith("-----BEGIN PUBLIC KEY-----"))
            names += image; sourceNames += source
        }
        require(deviceLinkLibraries in setOf(0,18)) { "Incomplete RenderScript device-link ABI set" }
        // COPY imports whole directories. Reject unlisted files, symlinks and undeclared
        // transitives rather than pinning only the obvious executables.
        val actualSources = HashSet<String>()
        for (prefix in prefixes.values) {
            val directory = context.resolve(prefix.removeSuffix("/"))
            require(Files.isDirectory(directory, NOFOLLOW_LINKS) && directory.toRealPath() == directory)
            Files.walk(directory).use { tree -> tree.forEach { path ->
                require(path.toRealPath() == path && !Files.isSymbolicLink(path))
                if (Files.isDirectory(path, NOFOLLOW_LINKS)) {
                    val signedRoot = context.resolve("assets/qualified-tools/seafile-v9.0.15")
                    require(Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) ==
                        PosixFilePermissions.fromString(if (path == signedRoot) "rwx------" else "rwxr-xr-x")) {
                        "Copied directories must be non-root traversable, except the private signed staging root"
                    }
                }
                if (Files.isRegularFile(path, NOFOLLOW_LINKS)) {
                    require(actualSources.size < 200000)
                    actualSources += context.relativize(path).toString()
                } else require(Files.isDirectory(path, NOFOLLOW_LINKS))
            } }
        }
        // The signed producer is verified against this PRIVATE staged root by the
        // owner. Only the separate COPY'd image root becomes non-root traversable.
        val signedRoot = context.resolve("assets/qualified-tools/seafile-v9.0.15")
        require(signedRoot.toRealPath() == signedRoot && Files.isDirectory(signedRoot, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(signedRoot, NOFOLLOW_LINKS) ==
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")) {
            "Original signed Seafile staging root must remain private"
        }
        val avdNames = listOf(34, 36).flatMap { api -> listOf("", "-reader").map { role ->
            "p0v3-api$api$role" } }
        val avdFiles = avdNames.flatMap { name -> listOf(
            "/opt/android-avd/$name.ini", "/opt/android-avd/$name.avd/config.ini") }.toSet()
        require(actualSources == sourceNames && names.containsAll(required) &&
            names.filter { it.startsWith("/opt/android-avd/") }.toSet() == avdFiles)
        // A pin on the interpreter, browser or JDK executable is not an installed
        // runtime. Demand their indexed payloads before handing a context to Podman.
        fun indexedUnder(prefix: String) = names.any { it.startsWith(prefix) }
        val python = Regex("/usr/lib/python3\\.[0-9]+/")
        val pythonRoots = names.mapNotNull { python.find(it)?.value }.toSet()
        require(pythonRoots.size == 1 && names.count {
            it.startsWith(pythonRoots.single()) } >= 300 &&
            names.count { it.startsWith("/opt/qualified-tools/bin/") } >= 20 &&
            names.count { it.startsWith("/opt/qualified-tools/jmods/") && it.endsWith(".jmod") } >= 60 &&
            names.count { it.startsWith("/opt/qualified-tools/lib/") } >= 30 &&
            setOf("/opt/qualified-tools/conf/security/java.security",
                "/opt/qualified-tools/legal/java.base/LICENSE",
                "/opt/qualified-tools/lib/jrt-fs.jar").all { it in names } &&
            pythonRoots.single().let { root ->
            listOf("encodings/__init__.py", "ssl.py", "sqlite3/__init__.py",
                "ctypes/__init__.py", "hashlib.py").all { "$root$it" in names } &&
                listOf("_ssl.", "_hashlib.", "_sqlite3.", "_ctypes.").all { module ->
                    names.any { it.startsWith("${root}lib-dynload/$module") && it.endsWith(".so") }
                }
        } &&
            names.any { it.startsWith("/usr/lib/x86_64-linux-gnu/libssl.so") } &&
            names.any { it.startsWith("/usr/lib/x86_64-linux-gnu/libcrypto.so") } &&
            names.any { it.startsWith("/usr/lib/x86_64-linux-gnu/libsqlite3.so") } &&
            indexedUnder("/opt/qualified-tools/lib/server/libjvm.so") &&
            indexedUnder("/opt/qualified-tools/jmods/java.base.jmod") &&
            indexedUnder("/opt/android-sdk/emulator/lib64/") &&
            indexedUnder("/opt/android-sdk/emulator/qemu/linux-x86_64/") &&
            names.any { it.startsWith(
                "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/locales/") &&
                it.endsWith(".pak") } &&
            listOf("/opt/android-sdk/platform-tools/source.properties",
                "/opt/android-sdk/cmdline-tools/latest/source.properties",
                "/opt/android-sdk/build-tools/36.0.0/source.properties",
                "/opt/android-sdk/emulator/source.properties").all { it in names } &&
            listOf(34, 36).all { api ->
                "/opt/android-sdk/system-images/android-$api/google_apis/x86_64/source.properties" in names
            }) { "Incomplete indexed Python, ELF, JDK, Chromium or official Android payload" }
        fun properties(path: Path): Map<String, String> {
            val raw = safeFile(path, 65536).decodeToString(throwOnInvalidSequence = true)
            require(raw.all { it == '\n' || it == '\r' || it in ' '..'~' })
            val rows = raw.lineSequence().filter { it.isNotBlank() && !it.startsWith('#') }.map { line ->
                require('=' in line)
                val key = line.substringBefore('='); val value = line.substringAfter('=')
                require(key.matches(Regex("[A-Za-z][A-Za-z0-9_.-]*")))
                key to value
            }.toList()
            require(rows.map { it.first }.toSet().size == rows.size)
            return rows.toMap()
        }
        for (api in listOf(34, 36)) for (role in listOf("", "-reader")) {
            val avd = "p0v3-api$api$role"
            val index = properties(context.resolve("assets/android-avd/$avd.ini"))
            require(index.keys in listOf(setOf("avd.ini.encoding", "path", "target"),
                setOf("avd.ini.encoding", "path", "path.rel", "target")) &&
                index["avd.ini.encoding"] == "UTF-8" && index["path"] == "/opt/android-avd/$avd.avd" &&
                index["target"] == "android-$api" &&
                ("path.rel" !in index || index["path.rel"] == "avd/$avd.avd"))
            val config = properties(context.resolve("assets/android-avd/$avd.avd/config.ini"))
            // The genuine official generator emits literal <build> placeholders,
            // not an AvdId property; the separately pinned .ini supplies identity.
            require(config["avd.id"] == "<build>" && config["avd.name"] == "<build>" &&
                config["disk.dataPartition.path"] == "<temp>" &&
                config["abi.type"] == "x86_64" && config["tag.id"] == "google_apis" &&
                config["image.sysdir.1"] == "system-images/android-$api/google_apis/x86_64/" &&
                "/opt/android-sdk/system-images/android-$api/google_apis/x86_64/system.img" in names)
        }
    }

    private fun recipe(context:Path,pin:String)=context.resolve(if(pin==RECIPE_SHA256)
        "qualified-client-base.Containerfile" else "qualified-client-base-image-only-v4.Containerfile")
    private fun command(context: Path, jdk: AcquiredImage, pin: String, tag: String,
        recipeSha:String = RECIPE_SHA256) =
        listOf("build", "--pull=never", "--network=none", "--no-cache", "--format=oci",
            "--tag", tag, "--file", recipe(context,recipeSha).toString(),
            "--build-arg", "DISTRIBUTION_BASE=${jdk.pinnedImage}",
            "--build-arg", "BASE_ASSET_MANIFEST_SHA256=$pin", context.toString())

    /** Repeat under the owner's build-ID lock before sealing its CREATE_NEW intent. */
    fun validate(plan: QualificationClientBasePlan) {
        require(buildId.matches(plan.buildId) && plan.tag == "$repo:build-${plan.buildId}" &&
            plan.context.isAbsolute && plan.context.normalize() == plan.context &&
            plan.context.toRealPath() == plan.context &&
            plan.jdk.product == "qualification-client-debian-parent" &&
            plan.jdk.source == "ROOT_REVIEWED_OFFICIAL_OCI_PARENT" &&
            parentTag.matches(plan.jdk.reference) &&
            plan.jdk.pinnedImage.startsWith("docker.io/library/debian@sha256:") &&
            plan.recipeSha256 in setOf(RECIPE_SHA256,QualificationImageOnlyDerivedReview.RECIPE) &&
            (plan.recipeSha256==RECIPE_SHA256 ||
                plan.context==QualificationImageOnlyDerivedReview.derived &&
                plan.manifestSha256==QualificationImageOnlyDerivedReview.MANIFEST) &&
            ReleaseLocks.sha256(safeFile(recipe(plan.context,plan.recipeSha256), 65536)) ==
                plan.recipeSha256 &&
            ReleaseLocks.sha256(safeFile(plan.context.resolve("assets/source-manifest.json"), 4 * 1024 * 1024)) ==
                plan.manifestSha256 &&
            plan.argv == command(plan.context, plan.jdk, plan.manifestSha256, plan.tag,plan.recipeSha256))
        validateStagedContext(plan.context)
    }

    // Pinned to the reviewed new recipe. A change requires distinct source review.
    internal const val RECIPE_SHA256 = "8d50f217de3e622c5b3538c613cb2e5d922ff675e05fc146a6992f503cc8934e"
}
