package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.json.*

/** Pure source plan. No image, receipt, vendor signature or acquisition is created here. */
internal data class QualificationClientImagePlan(
    val context: Path, val containerfileSha256: String, val entrySha256: String,
    val buildId: String, val tag: String, val base: AcquiredImage,
    val toolPins: Map<String, String>, val argv: List<String>)

/** Validated *data* from a caller-owned native readback, NOT a build/receipt or release approval. */
internal data class QualificationClientImageReadback(
    val imageId: String, val manifestDigest: String, val pinnedImage: String?,
    val entrySha256: String, val toolSha256: Map<String, String> = emptyMap())

/** Image root must be a native-owned readback of this exact inspected image, not a worktree.
 * The effectful owner binds mount/copy provenance, PID/store/census and CREATE_NEW receipts.
 */
internal data class QualificationClientImageObservation(
    val imageInspectJson: String, val imageRoot: Path, val ociRoot: Path)

internal object QualificationClientImageBuild {
    private val hex = Regex("[a-f0-9]{64}")
    private val manifest = Regex("sha256:[a-f0-9]{64}")
    private val reference = Regex("[a-z0-9.-]+/[a-zA-Z0-9/_.-]+@sha256:[a-f0-9]{64}")
    private const val LOCAL_BASE_SOURCE = "FIRST_PARTY_LOCAL_QCLIENT_BASE"
    private fun nativeBase(base: AcquiredImage): Boolean = base.source == LOCAL_BASE_SOURCE &&
        base.product == "qualification-client-base" && base.repoDigests.isEmpty() &&
        base.pinnedImage == "sha256:${base.imageId}" &&
        base.reference.matches(Regex("localhost/p0v3-qualified-client-base:build-qcb-base-[a-f0-9]{12}"))
    private fun selectedBase(base: AcquiredImage): Boolean = nativeBase(base) ||
        (reference.matches(base.pinnedImage) && base.pinnedImage.endsWith("@${base.selectedManifestDigest}") &&
            base.pinnedImage in base.repoDigests && base.source.isNotBlank())
    private val buildIdPattern = Regex("qcb-[a-f0-9]{12}")
    private const val REPOSITORY = "localhost/p0v3-qualified-client"
    // Source revisions frozen by the owner; changes require a distinct reviewed plan.
    internal const val ENTRY_SHA256 = "21e7d0d35cfcad69c7be65962962ffa317245a90a754ad57698bb9c2f5f51710"
    internal const val CONTAINERFILE_SHA256 = "d90a1a7f0263241fb0acdd67e5d5de6069cfea3205de037e2303746d52744133"
    internal const val INSTALLED_ENTRY = "/opt/p0v3/qualified-client-entry.py"
    internal val toolArgs = listOf("CHROMIUM_SHA256", "CERTUTIL_SHA256", "JAVA_SHA256",
        "KEYTOOL_SHA256", "ADB_SHA256", "APKSIGNER_SHA256", "EMULATOR_SHA256",
        "API34_SYSTEM_SHA256", "API36_SYSTEM_SHA256", "SEAF_CLI_SHA256",
        "SEAF_DAEMON_SHA256", "SEAFILE_INIT_SHA256", "SEAFILE_RPC_SHA256",
        "PYSEARPC_INIT_SHA256", "SEAF_CLOSURE_SHA256", "SEAF_PRODUCER_KEY_SHA256",
        "SEAF_PRODUCER_SIGNATURE_SHA256", "OPENSSL_SHA256")
    private val json = Json { ignoreUnknownKeys = false }
    internal val toolPaths = mapOf(
        "CHROMIUM_SHA256" to "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome",
        "CERTUTIL_SHA256" to "/opt/qualified-tools/bin/certutil",
        "JAVA_SHA256" to "/opt/qualified-tools/bin/java",
        "KEYTOOL_SHA256" to "/opt/qualified-tools/bin/keytool",
        "ADB_SHA256" to "/opt/android-sdk/platform-tools/adb",
        "APKSIGNER_SHA256" to "/opt/android-sdk/build-tools/36.0.0/apksigner",
        "EMULATOR_SHA256" to "/opt/android-sdk/emulator/emulator",
        "API34_SYSTEM_SHA256" to "/opt/android-sdk/system-images/android-34/google_apis/x86_64/system.img",
        "API36_SYSTEM_SHA256" to "/opt/android-sdk/system-images/android-36/google_apis/x86_64/system.img",
        "SEAF_CLI_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli",
        "SEAF_DAEMON_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon",
        "SEAFILE_INIT_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/python/seafile/__init__.py",
        "SEAFILE_RPC_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/python/seafile/rpcclient.py",
        "PYSEARPC_INIT_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/python/pysearpc/__init__.py",
        "SEAF_CLOSURE_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.json",
        "SEAF_PRODUCER_KEY_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem",
        "SEAF_PRODUCER_SIGNATURE_SHA256" to "/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.sig",
        "OPENSSL_SHA256" to "/usr/bin/openssl")

    private fun boundedSource(path: Path, maximum: Long): ByteArray {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1..maximum)
        return Files.readAllBytes(path).also { require(it.size.toLong() in 1..maximum) }
    }

    /** `baseInspectJson` must be obtained by Sol from the canonical store, never generated here. */
    fun plan(context: Path, baseInventory: AcquiredInventory, baseInspectJson: String,
        toolPins: Map<String, String>, buildId: String): QualificationClientImagePlan {
        require(context.isAbsolute && context.normalize() == context && context.toRealPath() == context &&
            Files.isDirectory(context, NOFOLLOW_LINKS) &&
            baseInventory.schemaVersion == 1 && baseInventory.status == "acquired" &&
            baseInventory.images.size == 1 && buildIdPattern.matches(buildId) &&
            toolPins.keys == toolArgs.toSet() &&
            toolPins.values.all(hex::matches))
        val base = baseInventory.images.single()
        require(base.os == "linux" && base.architecture == "amd64" && hex.matches(base.imageId) &&
            manifest.matches(base.selectedManifestDigest) && selectedBase(base))
        inspect(baseInspectJson, base.imageId, base.selectedManifestDigest, base.pinnedImage,
            nativeBase(base), base.reference)
        val recipe = boundedSource(context.resolve("qualified-client.Containerfile"), 65536)
        val entry = boundedSource(context.resolve("qualified-client-entry.py"), 262144)
        require(ReleaseLocks.sha256(recipe) == CONTAINERFILE_SHA256 &&
            ReleaseLocks.sha256(entry) == ENTRY_SHA256) { "QClient image inputs changed; no build plan" }
        val tag = "$REPOSITORY:build-$buildId"
        val plan = QualificationClientImagePlan(context, CONTAINERFILE_SHA256, ENTRY_SHA256,
            buildId, tag, base, toolPins.toMap(), command(context, base, toolPins, tag))
        validate(plan)
        return plan
    }

    private fun command(context: Path, base: AcquiredImage, toolPins: Map<String, String>,
        tag: String): List<String> {
        val args = mapOf("TOOLCHAIN_BASE" to base.pinnedImage, "ENTRY_SHA256" to ENTRY_SHA256) + toolPins
        // Fixed recipe only. The effectful owner rechecks these source bytes before its
        // CREATE_NEW intent and does not replay an uncertain Podman result.
        return listOf("build", "--pull=never", "--network=none", "--no-cache", "--format=oci",
            "--tag", tag, "--file", context.resolve("qualified-client.Containerfile").toString()) +
            args.toSortedMap().flatMap { (key, value) -> listOf("--build-arg", "$key=$value") } +
            listOf(context.toString())
    }

    /** Recheck immediately before the owned build intent: no replaced source or altered argv. */
    fun validate(plan: QualificationClientImagePlan) {
        require(plan.context.isAbsolute && plan.context.normalize() == plan.context &&
            plan.context.toRealPath() == plan.context &&
            Files.isDirectory(plan.context, NOFOLLOW_LINKS) &&
            plan.containerfileSha256 == CONTAINERFILE_SHA256 && plan.entrySha256 == ENTRY_SHA256 &&
            buildIdPattern.matches(plan.buildId) && plan.tag == "$REPOSITORY:build-${plan.buildId}" &&
            plan.toolPins.keys == toolArgs.toSet() && plan.toolPins.values.all(hex::matches) &&
            plan.base.os == "linux" && plan.base.architecture == "amd64" &&
            hex.matches(plan.base.imageId) && manifest.matches(plan.base.selectedManifestDigest) &&
            selectedBase(plan.base) &&
            ReleaseLocks.sha256(boundedSource(plan.context.resolve("qualified-client.Containerfile"), 65536)) ==
                plan.containerfileSha256 &&
            ReleaseLocks.sha256(boundedSource(plan.context.resolve("qualified-client-entry.py"), 262144)) ==
                plan.entrySha256 &&
            plan.argv == command(plan.context, plan.base, plan.toolPins, plan.tag)) {
            "Frozen QClient build plan or source changed before owned intent"
        }
    }

    private fun inspect(raw: String, imageId: String, digest: String, pinned: String,
        local: Boolean, referenceTag: String) {
        require(raw.toByteArray().size in 1..65536)
        val image = json.parseToJsonElement(raw).jsonArray.single().jsonObject
        require(image.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") == imageId &&
            (if (local) referenceTag in image.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content }
                else image.getValue("Digest").jsonPrimitive.content == digest &&
                    pinned in image.getValue("RepoDigests").jsonArray.map { it.jsonPrimitive.content }) &&
            image.getValue("Architecture").jsonPrimitive.content == "amd64" &&
            image.getValue("Os").jsonPrimitive.content == "linux") {
            "Canonical image inspect does not match independently selected digest"
        }
    }

    /** Validate actual OCI export bytes, not a locally invented Docker RepoDigest.
     * The owner binds the export and contained byte probe to the same canonical config ID.
     * This method never creates an immutable pullable image reference.
     */
    internal fun verifyExport(plan: QualificationClientImagePlan,
        inspect: String, ociRoot: Path): QualificationClientImageReadback {
        validate(plan)
        require(inspect.toByteArray().size in 1..65536)
        val image = json.parseToJsonElement(inspect).jsonArray.single().jsonObject
        val id = image.getValue("Id").jsonPrimitive.content.removePrefix("sha256:")
        require(hex.matches(id) && id != plan.base.imageId &&
            image.getValue("Os").jsonPrimitive.content == "linux" &&
            image.getValue("Architecture").jsonPrimitive.content == "amd64" &&
            plan.tag in image.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content })
        val inspectedConfig = runtimeConfig(image.getValue("Config").jsonObject)
        val layout = json.parseToJsonElement(boundedSource(imageFile(ociRoot,
            "/oci-layout"), 4096).decodeToString()).jsonObject
        require(layout.getValue("imageLayoutVersion").jsonPrimitive.content == "1.0.0")
        val index = json.parseToJsonElement(boundedSource(imageFile(ociRoot,
            "/index.json"), 1048576).decodeToString()).jsonObject
        require(index.getValue("schemaVersion").jsonPrimitive.int == 2)
        val descriptor = index.getValue("manifests").jsonArray.single().jsonObject
        require(descriptor.getValue("mediaType").jsonPrimitive.content ==
            "application/vnd.oci.image.manifest.v1+json" &&
            descriptor["platform"]?.jsonObject?.let {
                it.getValue("os").jsonPrimitive.content == "linux" &&
                    it.getValue("architecture").jsonPrimitive.content == "amd64"
            } != false)
        val selected = descriptor.getValue("digest").jsonPrimitive.content
        require(manifest.matches(selected) && selected != plan.base.selectedManifestDigest)
        fun blob(digest: String) = imageFile(ociRoot, "/blobs/sha256/${digest.removePrefix("sha256:")}")
        val manifestBytes = boundedSource(blob(selected), 4 * 1024 * 1024)
        require("sha256:${ReleaseLocks.sha256(manifestBytes)}" == selected &&
            descriptor.getValue("size").jsonPrimitive.long == manifestBytes.size.toLong())
        val selectedManifest = json.parseToJsonElement(manifestBytes.decodeToString()).jsonObject
        require(selectedManifest.getValue("schemaVersion").jsonPrimitive.int == 2 &&
            selectedManifest.getValue("mediaType").jsonPrimitive.content ==
                "application/vnd.oci.image.manifest.v1+json")
        val configDescriptor = selectedManifest.getValue("config").jsonObject
        val configDigest = configDescriptor.getValue("digest").jsonPrimitive.content
        require(configDescriptor.getValue("mediaType").jsonPrimitive.content ==
            "application/vnd.oci.image.config.v1+json" && manifest.matches(configDigest) &&
            configDigest == "sha256:$id")
        val configBytes = boundedSource(blob(configDigest), 16 * 1024 * 1024)
        require(ReleaseLocks.sha256(configBytes) == id &&
            configDescriptor.getValue("size").jsonPrimitive.long == configBytes.size.toLong())
        val ociConfig = json.parseToJsonElement(configBytes.decodeToString()).jsonObject
        val imageConfig = ociConfig.getValue("config").jsonObject
        require(ociConfig.getValue("os").jsonPrimitive.content == "linux" &&
            ociConfig.getValue("architecture").jsonPrimitive.content == "amd64" &&
            runtimeConfig(imageConfig) == inspectedConfig)
        val layers = selectedManifest.getValue("layers").jsonArray
        require(layers.isNotEmpty() && layers.size <= 256)
        for (layer in layers) {
            val record = layer.jsonObject
            val digest = record.getValue("digest").jsonPrimitive.content
            require(manifest.matches(digest) &&
                record.getValue("mediaType").jsonPrimitive.content in setOf(
                    "application/vnd.oci.image.layer.v1.tar",
                    "application/vnd.oci.image.layer.v1.tar+gzip",
                    "application/vnd.oci.image.layer.v1.tar+zstd") &&
                record.getValue("size").jsonPrimitive.long == Files.size(blob(digest)) &&
                streamedHash(blob(digest)) == digest.removePrefix("sha256:"))
        }
        // Local Podman Digest can describe a different native serialization than
        // the exported OCI manifest. Neither is promoted to a RepoDigest: bind
        // actual native config ID and all exported OCI bytes independently.
        val nativeDigest = image["Digest"]?.jsonPrimitive?.contentOrNull
        require(nativeDigest == null || nativeDigest.isEmpty() || manifest.matches(nativeDigest))
        val nativeRefs = image["RepoDigests"]?.let { if (it is JsonNull) emptyList() else
            it.jsonArray.map { ref -> ref.jsonPrimitive.content } } ?: emptyList()
        val exact = "$REPOSITORY@$selected"
        require(nativeRefs.all { it == exact ||
            nativeDigest?.let(manifest::matches) == true && it == "$REPOSITORY@$nativeDigest" })
        return QualificationClientImageReadback(id, selected, exact.takeIf { it in nativeRefs },
            plan.entrySha256)
    }

    private fun runtimeConfig(config: JsonObject): Pair<Map<String, String>, List<String>> {
        fun list(key: String) = config[key]?.takeUnless { it is JsonNull }?.jsonArray
            ?.map { it.jsonPrimitive.content }.orEmpty()
        val env = list("Env").map { it.split('=', limit = 2) }
        require(env.all { it.size == 2 } && env.map { it[0] }.distinct().size == env.size)
        val expected = mapOf(
            "ANDROID_HOME" to "/opt/android-sdk", "ANDROID_SDK_ROOT" to "/opt/android-sdk",
            "ANDROID_AVD_HOME" to "/opt/android-avd", "JAVA_HOME" to "/opt/qualified-tools",
            "HOME" to "/tmp", "XDG_RUNTIME_DIR" to "/tmp", "TMPDIR" to "/tmp",
            "PATH" to "/opt/qualified-tools/seafile-v9.0.15/bin:/opt/qualified-tools/bin:/opt/android-sdk/platform-tools:/usr/bin:/bin",
            "LD_LIBRARY_PATH" to "/usr/lib/x86_64-linux-gnu:/opt/android-sdk/emulator/lib64:/opt/android-sdk/emulator/lib64/qt/lib",
            "PYTHONPATH" to "/opt/qualified-tools/seafile-v9.0.15/python")
        val cmd = list("Cmd")
        require(config.getValue("User").jsonPrimitive.content == "1000:1000" &&
            config.getValue("WorkingDir").jsonPrimitive.content == "/opt/p0v3/acceptance" &&
            list("Entrypoint") == listOf("/usr/bin/python3", INSTALLED_ENTRY) &&
            (cmd.isEmpty() || cmd == listOf("bash")) &&
            env.associate { it[0] to it[1] } == expected &&
            list("OnBuild").isEmpty() &&
            listOf("Volumes", "ExposedPorts", "Healthcheck").all { key ->
                config[key].let { it == null || it is JsonNull || it == JsonObject(emptyMap()) }
            }) { "Final image runtime configuration differs from frozen BASE plus final recipe" }
        return expected to cmd
    }

    private fun imageFile(root: Path, absolute: String): Path {
        require(absolute.startsWith('/') && Path.of(absolute).none { it.toString() in setOf(".", "..") } &&
            root.isAbsolute && root.normalize() == root && root.toRealPath() == root &&
            Files.isDirectory(root, NOFOLLOW_LINKS))
        val selected = root.resolve(absolute.removePrefix("/"))
        require(selected.startsWith(root) && selected.toRealPath() == selected &&
            Files.isRegularFile(selected, NOFOLLOW_LINKS)) { "Image readback escaped native image root" }
        return selected
    }

    private fun streamedHash(path: Path): String {
        require(Files.size(path) in 1L..(16L * 1024 * 1024 * 1024))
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

    /** Independently hash the actual files in the native-owned mounted/extracted image.
     * This pure validator does NOT prove the mount provenance; Sol must prove that
     * imageRoot belongs to imageInspectJson's exact canonical-store image under lock.
     */
    fun verify(plan: QualificationClientImagePlan,
        observed: QualificationClientImageObservation): QualificationClientImageReadback {
        val entry = boundedSource(imageFile(observed.imageRoot, INSTALLED_ENTRY), 262144)
        require(ReleaseLocks.sha256(entry) == plan.entrySha256)
        val result = verifyExport(plan, observed.imageInspectJson, observed.ociRoot)
        require(toolPaths.keys == toolArgs.toSet())
        val actual = toolPaths.mapValues { (_, path) -> streamedHash(imageFile(observed.imageRoot, path)) }
        require(actual == plan.toolPins) { "Final image tool bytes differ from source-pinned recipe ARGs" }
        return result.copy(toolSha256 = actual)
    }
}
