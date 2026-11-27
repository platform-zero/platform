package net.datamancy.platform

import java.nio.file.Files
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.long

@Serializable data class AcquiredImage(val product: String, val source: String, val reference: String,
    val pinnedImage: String, val imageId: String, val repoDigests: List<String>,
    val selectedManifestDigest: String, val architecture: String, val os: String)
@Serializable data class AcquiredInventory(val schemaVersion: Int, val status: String, val images: List<AcquiredImage>)
data class RuntimeCommandResult(val exitCode: Int, val output: String)
internal fun interface RuntimeCommands { fun run(args: List<String>): RuntimeCommandResult }
internal class PrivateCommandTimeout : IllegalStateException("Private Podman command timed out")

/** Fixed-store command transport. Does not run shell strings, publish ports or manage systemd. */
internal class PrivateRootfulCommands(private val timeoutSeconds: Long = 900, val store: RuntimeStore = RuntimeStore.LEGACY) : RuntimeCommands {
    fun scoped(store: RuntimeStore) = PrivateRootfulCommands(timeoutSeconds, store)
    companion object {
        const val ROOT = "/mnt/media/p0-v3/release-runtime/graph"
        const val RUN = "/run/p0-v3-release-runtime/store"
        const val NETWORK = "/mnt/media/p0-v3/release-runtime/network-config"
        val prefix = listOf("sudo", "-n", "podman", "--remote=false", "--root=$ROOT", "--runroot=$RUN", "--network-config-dir=$NETWORK")
    }
    override fun run(args: List<String>): RuntimeCommandResult = runBounded(args,null)
    /** Only an explicitly selected owner's native build keeps the old transport's
     * otherwise-discarded stderr. Empty output is recorded as empty, not success. */
    internal fun runWithRetainedStderr(args:List<String>,destination:Path):RuntimeCommandResult {
        ReleasePrivateFiles.directory(destination.parent)
        require(destination.isAbsolute && destination.normalize()==destination &&
            !Files.exists(destination,NOFOLLOW_LINKS))
        return runBounded(args,destination)
    }
    private fun runBounded(args:List<String>,retainedStderr:Path?):RuntimeCommandResult {
        store.verifyConfiguration()
        val log = Files.createTempFile("p0v3-image-command-", ".log",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        val errors = Files.createTempFile("p0v3-command-errors-", ".log",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        try {
            val process = ProcessBuilder(store.prefix() + args).redirectOutput(log.toFile()).redirectError(errors.toFile()).apply {
                listOf("CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST", "PODMAN_HOST").forEach(environment()::remove)
                if (store != RuntimeStore.LEGACY) listOf("CONTAINERS_CONF", "CONTAINERS_CONF_OVERRIDE", "CONTAINERS_STORAGE_CONF").forEach(environment()::remove)
            }.start()
            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.toHandle().descendants().use { children -> children.toList().asReversed().forEach { it.destroyForcibly() } }
                process.destroyForcibly().waitFor()
                throw PrivateCommandTimeout()
            }
            require(Files.size(log) <= 2_000_000 && Files.size(errors) <= 2_000_000) { "Podman command output too large" }
            return RuntimeCommandResult(process.exitValue(), Files.readString(log))
        } finally {
            try {
                if(retainedStderr!=null) retainNativeBuildStderr(errors,retainedStderr)
            } finally {
                Files.deleteIfExists(log); Files.deleteIfExists(errors)
            }
        }
    }
    internal fun retainNativeBuildStderr(errors:Path,destination:Path) {
        ReleasePrivateFiles.directory(destination.parent)
        require(destination.isAbsolute && destination.normalize()==destination &&
            !Files.exists(destination,NOFOLLOW_LINKS))
        val size=Files.size(errors)
        FileChannel.open(destination,setOf(CREATE_NEW,WRITE,NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { output ->
            Files.newInputStream(errors,NOFOLLOW_LINKS).use { input ->
                var remaining=2_000_000
                val buffer=ByteArray(65536)
                while(remaining>0) {
                    val count=input.read(buffer,0,minOf(buffer.size,remaining))
                    if(count<0) break
                    val bytes=ByteBuffer.wrap(buffer,0,count)
                    while(bytes.hasRemaining()) output.write(bytes)
                    remaining-=count
                }
            }
            output.force(true)
        }
        ReleasePrivateFiles.sync(destination.parent)
        val captured=Files.readAllBytes(destination)
        ReleasePrivateFiles.save(destination.resolveSibling(destination.fileName.toString()+".observation.json"),
            Json.encodeToString(buildJsonObject {
                put("schemaVersion",1);put("actualStderrBytes",size)
                put("capturedStderrBytes",captured.size)
                put("capturedStderrSha256",ReleaseLocks.sha256(captured))
                put("truncated",size>captured.size)
            }).encodeToByteArray())
    }
}

/** Real content-addressed image staging. This does not claim product compatibility or release acceptance. */
internal class ImageStaging(private val commands: RuntimeCommands) {
    companion object {
        private val json = Json { ignoreUnknownKeys = false }
        fun inventory(path: Path): AcquiredInventory {
            require(Files.isRegularFile(path) && Files.size(path) in 1..2_000_000) { "Missing or oversized image inventory" }
            return json.decodeFromString(Files.readString(path))
        }
        fun real() = ImageStaging(PrivateRootfulCommands())

        /** Produce the exact qualified-image inventory row from the retained build
         * result. Never use a request-supplied reference or substitute OCI digest for
         * native ID; the current canonical-store observation is enforced at staging. */
        internal fun localQualificationInventory(result: QualificationClientBuildResult): AcquiredInventory {
            require(result.schemaVersion == 1 && result.phase == "IMAGE" &&
                result.buildId.matches(Regex("qcb-[a-f0-9]{12}")) &&
                result.tag == "localhost/p0v3-qualified-client:build-${result.buildId}" &&
                result.localImage == "sha256:${result.imageId}")
            val image = AcquiredImage("qualification-client","FIRST_PARTY_LOCAL_QCLIENT_IMAGE",
                result.tag,requireNotNull(result.localImage),result.imageId,emptyList(),
                result.manifestDigest,"amd64","linux")
            return AcquiredInventory(1,"acquired",listOf(image))
        }
        /** A locally built qualification image has a native config-ID reference, NOT a
         * fabricated RepoDigest. Its retained OCI export authenticates the independently
         * selected manifest and config. Other products never enter this branch. */
        internal fun verifiedLocalQualificationImage(image: AcquiredImage): QualificationPrerequisites.FinalImageLineage {
            val hex = Regex("[a-f0-9]{64}")
            val buildId = Regex("qcb-[a-f0-9]{12}")
            require(image.product == "qualification-client" &&
                image.source == "FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
                hex.matches(image.imageId) &&
                image.pinnedImage == "sha256:${image.imageId}" && image.repoDigests.isEmpty() &&
                image.selectedManifestDigest.matches(Regex("sha256:[a-f0-9]{64}")) &&
                image.architecture == "amd64" && image.os == "linux" &&
                image.reference.startsWith("localhost/p0v3-qualified-client:build-") &&
                buildId.matches(image.reference.removePrefix("localhost/p0v3-qualified-client:build-")))
            val id = image.reference.removePrefix("localhost/p0v3-qualified-client:build-")
            val root = GenerationRuntime.BASE.resolve("qualification-client-builds").resolve(id)
            val result = json.decodeFromString<QualificationClientBuildResult>(ReleasePrivateFiles.read(
                root.resolve("verification.result.json"),65536).decodeToString(throwOnInvalidSequence = true))
            require(result.schemaVersion == 1 && result.phase == "IMAGE" && result.buildId == id &&
                result.tag == image.reference && result.localImage == image.pinnedImage &&
                result.imageId == image.imageId && result.manifestDigest == image.selectedManifestDigest &&
                (result.pinnedImage == null || result.pinnedImage ==
                    "localhost/p0v3-qualified-client@${result.manifestDigest}"))
            val request = json.decodeFromString<QualificationClientBuildRequest>(ReleasePrivateFiles.read(
                root.resolve("request.json"),65536).decodeToString(throwOnInvalidSequence = true))
            require(request.buildId==id)
            val lineage=QualificationPrerequisites.verifiedFinalImageLineage(request,result)
            val oci = root.resolve("oci/blobs/sha256")
            fun blob(sha: String, limit: Int): ByteArray {
                require(hex.matches(sha))
                val path = oci.resolve(sha)
                require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath() == path &&
                    Files.size(path) in 1L..limit.toLong())
                return ReleasePrivateFiles.read(path,limit).also {
                    require(ReleaseLocks.sha256(it) == sha)
                }
            }
            val manifestBytes = blob(image.selectedManifestDigest.removePrefix("sha256:"),4 * 1024 * 1024)
            val index = json.parseToJsonElement(ReleasePrivateFiles.read(
                root.resolve("oci/index.json"),1048576).decodeToString(throwOnInvalidSequence = true)).jsonObject
            val descriptor = index.getValue("manifests").jsonArray.single().jsonObject
            require(index.getValue("schemaVersion").jsonPrimitive.content == "2" &&
                descriptor.getValue("digest").jsonPrimitive.content == image.selectedManifestDigest &&
                descriptor.getValue("size").jsonPrimitive.long == manifestBytes.size.toLong())
            val manifest = json.parseToJsonElement(manifestBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
            require(manifest.getValue("schemaVersion").jsonPrimitive.content == "2" &&
                manifest.getValue("mediaType").jsonPrimitive.content ==
                    "application/vnd.oci.image.manifest.v1+json")
            val config = manifest.getValue("config").jsonObject
            require(config.getValue("digest").jsonPrimitive.content == "sha256:${image.imageId}" &&
                config.getValue("size").jsonPrimitive.long == blob(image.imageId,16 * 1024 * 1024).size.toLong())
            return lineage
        }

        internal fun localNativeIdentity(image: AcquiredImage, inspect: String) {
            require(inspect.encodeToByteArray().size in 1..65536)
            val row = json.parseToJsonElement(inspect).jsonArray.single().jsonObject
            require(row.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") == image.imageId &&
                row.getValue("Os").jsonPrimitive.content == "linux" &&
                row.getValue("Architecture").jsonPrimitive.content == "amd64" &&
                image.reference in row.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content } &&
                (row["Digest"]?.jsonPrimitive?.contentOrNull?.let {
                    it.isEmpty() || it.matches(Regex("sha256:[a-f0-9]{64}"))
                } ?: true)) {
                "Canonical native local image ID differs from retained OCI manifest/config"
            }
        }
    }
    fun stage(inventory: AcquiredInventory): List<String> {
        val digest = Regex("sha256:[a-f0-9]{64}")
        require(inventory.schemaVersion == 1 && inventory.images.size in 1..256 &&
            inventory.images.map { it.product }.distinct().size == inventory.images.size) { "Invalid candidate inventory" }
        inventory.images.forEach { image ->
            require(image.product.matches(Regex("[a-z][a-z0-9-]{0,63}")) &&
                image.imageId.matches(Regex("[a-f0-9]{64}")) && digest.matches(image.selectedManifestDigest) &&
                (image.product == "qualification-client" &&
                    image.source == "FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
                    image.pinnedImage == "sha256:${image.imageId}" ||
                    image.pinnedImage.matches(Regex("[a-z0-9.-]+/[a-zA-Z0-9/_.-]+@sha256:[a-f0-9]{64}")) &&
                    image.pinnedImage.endsWith("@${image.selectedManifestDigest}")) &&
                image.architecture == "amd64" && image.os == "linux") { "Unpinned or unsupported image: ${image.product}" }
        }
        val info = commands.run(listOf("info", "--format", "json"))
        check(info.exitCode == 0) { "Cannot inspect private Podman store" }
        val store = Json.parseToJsonElement(info.output).jsonObject.getValue("store").jsonObject
        require(store.getValue("graphRoot").jsonPrimitive.content == PrivateRootfulCommands.ROOT &&
            store.getValue("runRoot").jsonPrimitive.content == PrivateRootfulCommands.RUN) { "Podman private-store mismatch" }
        return inventory.images.sortedBy { it.product }.map { image ->
            if (image.product == "qualification-client" &&
                image.source == "FIRST_PARTY_LOCAL_QCLIENT_IMAGE") {
                verifiedLocalQualificationImage(image)
                val observed = commands.run(listOf("image", "inspect", image.pinnedImage))
                check(observed.exitCode == 0) { "Locally built qualification image is absent; never pull it" }
                localNativeIdentity(image,observed.output)
                return@map image.product
            }
            var inspection = commands.run(listOf("image", "inspect", image.pinnedImage))
            if (inspection.exitCode != 0) {
                val pull = commands.run(listOf("pull", "--platform=linux/amd64", image.pinnedImage))
                check(pull.exitCode == 0) { "Digest pull failed: ${image.product}" }
                inspection = commands.run(listOf("image", "inspect", image.pinnedImage))
            }
            check(inspection.exitCode == 0) { "Image not present after acquisition: ${image.product}" }
            val actual = Json.parseToJsonElement(inspection.output).jsonArray.single().jsonObject
            require(actual.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") == image.imageId &&
                actual.getValue("Digest").jsonPrimitive.content == image.selectedManifestDigest &&
                actual.getValue("Architecture").jsonPrimitive.content == image.architecture &&
                actual.getValue("Os").jsonPrimitive.content == image.os) { "Image content identity mismatch: ${image.product}" }
            image.product
        }
    }
}
