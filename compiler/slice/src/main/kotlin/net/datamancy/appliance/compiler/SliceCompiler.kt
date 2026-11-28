package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceImage

fun main(args: Array<String>) = compileSlice(args, ::materializeArchive)

internal fun compileSlice(args: Array<String>, materialize: (Path, Path) -> Unit) {
    require(args.size == 5 || args.size == 6) { "usage: p0-slice-compiler PROFILE GRAPH_ROOT OCI_DIR SEQUENCE OUTPUT_DIR" }
    val (profile, graph, ociDir, rawSequence) = args
    val sequence = rawSequence.toLong()
    val output = Path.of(args.last()).toAbsolutePath()
    require(!Files.exists(output, NOFOLLOW_LINKS)) { "output already exists" }
    val staged = Files.createTempDirectory(output.parent, ".p0-compile-")
    try {
        val destination = Files.createDirectory(staged.resolve("bundle"))
        val images = linkedMapOf<String, SliceImage>()
        val plan = SliceGraph.plan(Path.of(profile), Path.of(graph)) { name ->
            val source = Path.of(ociDir, "$name.oci")
            val archive = destination.resolve("$name.oci")
            Files.newInputStream(source, NOFOLLOW_LINKS).use { Files.copy(it, archive) }
            val unpacked = Files.createTempDirectory(staged, ".$name-blobs-")
            val image = try {
                materialize(archive, unpacked)
                readImage(unpacked)
            } finally {
                unpacked.toFile().deleteRecursively()
            }
            images[name] = image
            image.id
        }
        val bytes = SliceBundle(SliceBundle.PROFILE, plan.runtimeAbi, 1, sequence, images,
            plan.files, plan.selected).encode()
        Files.write(destination.resolve(SliceBundle.MANIFEST), bytes)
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
    check(status == 0) { "cannot read OCI archive: $archive" }
}

private fun readImage(dir: Path): SliceImage {
    val bytes = Files.newInputStream(dir.resolve("manifest.json"), NOFOLLOW_LINKS).use { it.readAllBytes() }
    val config = Json.parseToJsonElement(bytes.decodeToString()).jsonObject.getValue("config").jsonObject
    return SliceImage("sha256:${digest(bytes)}", config.getValue("digest").jsonPrimitive.content.removePrefix("sha256:"))
}
