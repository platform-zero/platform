package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceImage
import net.datamancy.appliance.contracts.SliceSignature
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
    val staged = Files.createTempDirectory(output.parent, ".p0-compile-")
    try {
        val destination = Files.createDirectory(staged.resolve("bundle"))
        val images = plan.pins.mapValues { (name, pin) ->
            val manifestDigest = pin.source.substringAfter('@')
            val source = Path.of(ociDir, "$name.oci")
            require(Files.isRegularFile(source, NOFOLLOW_LINKS) && Files.size(source) in 1..SliceBundle.MAX_OCI) {
                "missing or invalid OCI archive: $source"
            }
            val archive = Files.copy(source, destination.resolve("$name.oci"), NOFOLLOW_LINKS)
            require(Files.isRegularFile(archive, NOFOLLOW_LINKS) && Files.size(archive) in 1..SliceBundle.MAX_OCI)
            val unpacked = Files.createTempDirectory(staged, ".$name-blobs-")
            try {
                materialize(archive, unpacked)
                checkImage(unpacked, manifestDigest, pin.id)
            } finally {
                unpacked.toFile().deleteRecursively()
            }
            SliceImage(manifestDigest, pin.id, sha256(archive))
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

private fun checkImage(dir: Path, expectedManifest: String, expectedId: String) {
    val manifestFile = dir.resolve("manifest.json")
    val manifestBytes = readBounded(manifestFile, 1024 * 1024)
    require("sha256:${sha256(manifestFile)}" == expectedManifest) { "selected OCI manifest does not match profile" }
    val manifest = Json.parseToJsonElement(manifestBytes.decodeToString()).jsonObject
    fun blob(descriptor: JsonObject): Path {
        val digest = descriptor.getValue("digest").jsonPrimitive.content
        require(digest.matches(Regex("sha256:[0-9a-f]{64}"))) { "invalid blob descriptor" }
        val file = dir.resolve(digest.removePrefix("sha256:"))
        require(Files.isRegularFile(file, NOFOLLOW_LINKS) && Files.size(file) == descriptor.getValue("size").jsonPrimitive.long &&
            "sha256:${sha256(file)}" == digest) { "OCI blob checksum or size mismatch: $digest" }
        return file
    }
    val config = manifest.getValue("config").jsonObject
    require(config.getValue("digest").jsonPrimitive.content == "sha256:$expectedId") { "wrong image ID" }
    val metadata = Json.parseToJsonElement(readBounded(blob(config), 1024 * 1024).decodeToString()).jsonObject
    require(metadata["os"]?.jsonPrimitive?.content == "linux" && metadata["architecture"]?.jsonPrimitive?.content == "amd64") {
        "wrong OCI platform"
    }
    manifest.getValue("layers").jsonArray.forEach { blob(it.jsonObject) }
}
