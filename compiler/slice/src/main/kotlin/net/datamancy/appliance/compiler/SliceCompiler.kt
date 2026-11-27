package net.datamancy.appliance.compiler

import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.util.zip.GZIPInputStream
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceImage
import net.datamancy.appliance.contracts.SliceSignature
import net.datamancy.appliance.contracts.copyBounded
import net.datamancy.appliance.contracts.readBounded
import net.datamancy.appliance.contracts.sha256

fun main(args: Array<String>) = compileSlice(args, ::materializeArchive)

internal fun compileSlice(args: Array<String>, materialize: (Path, Path) -> Unit) {
    require(args.size == 6) { "usage: p0-slice-compiler PROFILE GRAPH_ROOT OCI_DIR SEQUENCE PRIVATE_KEY_DER OUTPUT_DIR" }
    val (profile, graph, ociDir, rawSequence, key) = args
    val sequence = requireNotNull(rawSequence.toLongOrNull()?.takeIf { it > 0 }) { "invalid bundle sequence" }
    val plan = SliceGraph.plan(Path.of(profile), Path.of(graph))
    val signer = Path.of(key)
    require(Files.isRegularFile(signer, NOFOLLOW_LINKS)) { "missing or linked signing key" }
    val output = Path.of(args.last()).toAbsolutePath()
    require(!Files.exists(output, NOFOLLOW_LINKS)) { "output already exists" }
    val sizes = plan.pins.mapValues { (name, pin) ->
        val file = Path.of(ociDir, "$name.oci")
        require(Files.isRegularFile(file, NOFOLLOW_LINKS)) { "missing or invalid OCI archive: $file" }
        Files.size(file).also {
            require(it in 1..(pin.archiveLimitMiB?.times(SliceBundle.MIB) ?: SliceBundle.MAX_OCI)) {
                "archive exceeds the explicit profile bound: $name"
            }
        }
    }
    require(sizes.values.sum() <= SliceBundle.MAX_BUNDLE_ARCHIVES) { "aggregate OCI archive envelope exceeded" }
    require(Files.getFileStore(output.parent).usableSpace >= sizes.values.sum() + 3 * sizes.values.max() + 256 * SliceBundle.MIB) {
        "insufficient disk headroom for OCI compilation"
    }
    val staged = Files.createTempDirectory(output.parent, ".p0-compile-")
    try {
        val destination = Files.createDirectory(staged.resolve("bundle"))
        val images = plan.pins.mapValues { (name, pin) ->
            val manifestDigest = pin.source.substringAfter('@')
            val source = Path.of(ociDir, "$name.oci")
            val size = sizes.getValue(name)
            val archive = destination.resolve("$name.oci")
            require(copyBounded(source, archive, size) == size) { "OCI archive changed during staging: $name" }
            val unpacked = Files.createTempDirectory(staged, ".$name-blobs-")
            val measured = pin.archiveLimitMiB != null
            val expanded = try {
                materialize(archive, unpacked)
                checkImage(unpacked, manifestDigest, pin.id, measured)
            } finally {
                unpacked.toFile().deleteRecursively()
            }
            SliceImage(manifestDigest, pin.id, sha256(archive, size), size.takeIf { measured }, expanded)
        }
        val bytes = SliceBundle(SliceBundle.PROFILE, if (plan.selected.isEmpty()) 1 else 2, 1, sequence, images,
            plan.files, plan.selected).encode()
        require(bytes.size <= SliceBundle.MAX_MANIFEST) { "manifest too large" }
        Files.write(destination.resolve(SliceBundle.MANIFEST), bytes)
        Files.write(destination.resolve(SliceBundle.SIGNATURE), SliceSignature.sign(bytes, signer))
        val receipt = Json.encodeToString(SliceGraphReceipt(1, SliceBundle.PROFILE, sequence, plan.profileSha256,
            plan.resources, plan.pins, digest(bytes), plan.selected)).encodeToByteArray()
        Files.write(staged.resolve("graph-inputs.json"), receipt)
        Files.write(staged.resolve("graph-inputs.sig"), SliceSignature.sign(receipt, signer))
        Files.move(staged, output, ATOMIC_MOVE)
    } finally {
        staged.toFile().deleteRecursively()
    }
}

private fun materializeArchive(archive: Path, unpacked: Path) {
    val status = ProcessBuilder(
        "skopeo", "--override-os", "linux", "--override-arch", "amd64", "copy", "--quiet", "--preserve-digests",
        "oci-archive:$archive", "dir:$unpacked",
    )
        .inheritIO().start().waitFor()
    require(status == 0) { "cannot read pinned OCI archive: $archive" }
}

private fun checkImage(dir: Path, expectedManifest: String, expectedId: String, measured: Boolean): Long? {
    val manifestFile = dir.resolve("manifest.json")
    val manifestBytes = readBounded(manifestFile, 1024 * 1024)
    require("sha256:${sha256(manifestFile)}" == expectedManifest) { "selected OCI manifest does not match profile" }
    val manifest = Json.parseToJsonElement(manifestBytes.decodeToString()).jsonObject
    fun blob(descriptor: JsonObject): Path {
        val digest = descriptor.getValue("digest").jsonPrimitive.content
        require(digest.matches(Regex("sha256:[0-9a-f]{64}"))) { "invalid blob descriptor" }
        val file = dir.resolve(digest.removePrefix("sha256:"))
        val size = descriptor.getValue("size").jsonPrimitive.long
        require(size in 1..SliceBundle.MAX_LARGE_OCI && Files.isRegularFile(file, NOFOLLOW_LINKS) && Files.size(file) == size &&
            "sha256:${sha256(file, size)}" == digest) { "OCI blob checksum or size mismatch: $digest" }
        return file
    }
    val config = manifest.getValue("config").jsonObject
    require(config.getValue("digest").jsonPrimitive.content == "sha256:$expectedId") { "wrong image ID" }
    val metadata = Json.parseToJsonElement(readBounded(blob(config), 1024 * 1024).decodeToString()).jsonObject
    require(metadata["os"]?.jsonPrimitive?.content == "linux" && metadata["architecture"]?.jsonPrimitive?.content == "amd64") {
        "wrong OCI platform"
    }
    var expanded = 0L
    fun count(bytes: InputStream) {
        val buffer = ByteArray(256 * 1024)
        while (true) {
            val size = bytes.read(buffer)
            if (size < 0) break
            expanded += size
            require(expanded <= SliceBundle.MAX_EXPANDED_OCI) { "expanded layer envelope exceeded" }
        }
    }
    val layers = manifest.getValue("layers").jsonArray
    if (measured) require(layers.size in 1..128) { "invalid measured archive layer count" }
    for (entry in layers) {
        val layer = entry.jsonObject
        val file = blob(layer)
        if (!measured) continue
        when (layer.getValue("mediaType").jsonPrimitive.content) {
            "application/vnd.oci.image.layer.v1.tar" -> expanded += Files.size(file)
            "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.docker.image.rootfs.diff.tar.gzip" ->
                Files.newInputStream(file, NOFOLLOW_LINKS).use { source ->
                    GZIPInputStream(source, 256 * 1024).use(::count)
                }
            "application/vnd.oci.image.layer.v1.tar+zstd" -> {
                // Do not expand to disk or let a crafted frame select unbounded decoder memory.
                val decoder = ProcessBuilder("zstd", "-q", "-d", "-c", "-M128MB", "--", file.toString())
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start()
                try {
                    decoder.outputStream.close()
                    decoder.inputStream.use(::count)
                    require(decoder.waitFor() == 0) { "unmeasurable zstd layer" }
                } finally {
                    if (decoder.isAlive) decoder.destroyForcibly().waitFor()
                }
            }
            else -> error("unmeasurable OCI layer encoding")
        }
        require(expanded in 1..SliceBundle.MAX_EXPANDED_OCI) { "expanded image envelope exceeded" }
    }
    return expanded.takeIf { measured }
}
