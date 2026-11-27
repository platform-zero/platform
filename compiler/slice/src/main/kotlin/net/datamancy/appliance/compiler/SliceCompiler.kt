package net.datamancy.appliance.compiler

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import kotlinx.serialization.Serializable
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

@Serializable
private data class ImagePin(val source: String, val id: String)

fun main(args: Array<String>) = compileSlice(args, ::materializeArchive)

internal fun compileSlice(args: Array<String>, materialize: (Path, Path) -> Unit) {
    require(args.size == 6) { "usage: p0-slice-compiler PROFILE OCI_DIR SEQUENCE CADDY_MESSAGE PRIVATE_KEY_DER OUTPUT_DIR" }
    val (profile, ociDir, sequence, message, key) = args
    require(message.matches(Regex("[a-zA-Z0-9 ._-]{1,100}"))) { "use a short plain-text Caddy response" }
    val pins = Json.decodeFromString<Map<String, ImagePin>>(readBounded(Path.of(profile), 8192).decodeToString())
    val repositories = mapOf("caddy" to "docker.io/library/caddy", "valkey" to "docker.io/valkey/valkey")
    require(pins.keys == repositories.keys) { "profile must pin only Caddy and Valkey" }
    val output = Path.of(args.last()).toAbsolutePath()
    require(!Files.exists(output, NOFOLLOW_LINKS)) { "output already exists" }
    val staged = Files.createTempDirectory(output.parent, ".p0-compile-")
    try {
        val images = repositories.mapValues { (name, repository) ->
            val pin = pins.getValue(name)
            require(pin.source.matches(Regex("${Regex.escape(repository)}@sha256:[0-9a-f]{64}")))
            val manifestDigest = pin.source.substringAfter('@')
            val source = Path.of(ociDir, "$name.oci")
            require(Files.isRegularFile(source, NOFOLLOW_LINKS) && Files.size(source) in 1..SliceBundle.MAX_OCI) {
                "missing or invalid OCI archive: $source"
            }
            val archive = Files.copy(source, staged.resolve("$name.oci"), NOFOLLOW_LINKS)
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
        val bundle = SliceBundle(SliceBundle.PROFILE, 1, 1, sequence.toLong(), images, renderSlice(images, message))
        val bytes = bundle.encode()
        Files.write(staged.resolve(SliceBundle.MANIFEST), bytes)
        Files.write(staged.resolve(SliceBundle.SIGNATURE), SliceSignature.sign(bytes, Path.of(key)))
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

private fun renderSlice(images: Map<String, SliceImage>, message: String): Map<String, String> {
    fun unit(service: String, specific: String) = """
        [Unit]
        Description=P0 slice $service
        RequiresMountsFor=/var/lib/p0

        [Container]
        ContainerName=p0-slice-$service
        Image=${images.getValue(service).id}
        Pull=never
        User=10000:10000
        NoNewPrivileges=true
        DropCapability=all
        ReadOnly=true
        Notify=healthy
        HealthInterval=2s
        HealthTimeout=2s
        HealthRetries=3
        HealthStartPeriod=30s
        HealthOnFailure=kill
    """.trimIndent() + "\n" + specific.trimIndent() + "\n\n" + """
        [Service]
        Restart=on-failure
        TimeoutStartSec=90
        TimeoutStopSec=45
    """.trimIndent() + "\n"
    return linkedMapOf(
        // The pinned Caddy executable carries cap_net_bind_service=ep. Linux rejects exec
        // when that file capability is outside the bounding set, even for our high port.
        "p0-slice-caddy.container" to unit("caddy", """
            AddCapability=NET_BIND_SERVICE
            Network=bridge
            PublishPort=127.0.0.1:8080:8080
            Volume=/run/p0-slice/Caddyfile:/etc/caddy/Caddyfile:ro
            Entrypoint=/usr/bin/caddy
            Exec=run --config /etc/caddy/Caddyfile --adapter caddyfile
            HealthCmd=wget -q -O /dev/null http://127.0.0.1:8080/healthz
        """),
        "p0-slice-valkey.container" to unit("valkey", """
            Network=none
            Volume=/run/p0-slice/valkey.conf:/etc/valkey.conf:ro
            Volume=/var/lib/p0/state/valkey:/data:rw
            Entrypoint=/usr/local/bin/valkey-server
            Exec=/etc/valkey.conf
            StopTimeout=30
            HealthCmd=valkey-cli ping | grep -qx PONG
        """),
        "Caddyfile" to """
            {
                admin off
                auto_https off
                persist_config off
            }
            :8080 {
                respond /healthz 200
                respond / "$message" 200
                respond 404
            }
        """.trimIndent() + "\n",
        "valkey.conf" to """
            bind 127.0.0.1
            protected-mode yes
            dir /data
            appendonly yes
            appendfsync everysec
            save ""
        """.trimIndent() + "\n",
    )
}
