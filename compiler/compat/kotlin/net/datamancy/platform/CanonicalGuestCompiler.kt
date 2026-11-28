package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Offline compiler for canonical Debian guests, not a host admission path. */
internal object CanonicalGuestCompiler {
    @Serializable private data class Selection(val schemaVersion: Int, val fragments: List<String>,
        val imageFileCapabilities: Map<String, List<String>> = emptyMap(),
        val referenceModules: List<String> = emptyList())
    private val fragmentPath = Regex("v[23]/([a-z][a-z0-9-]{0,39})/r([1-9][0-9]*)")

    private fun load(ref: String): GraphFragment {
        val path = fragmentPath.matchEntire(ref) ?: error("Expected normalized v2/v3 fragment path: $ref")
        val resource = CanonicalGuestCompiler::class.java.getResourceAsStream("/fragments/$ref/fragment.yaml")
            ?: error("No canonical fragment at $ref")
        return resource.use { GraphFragment.lint(it.readAllBytes()) }.also {
            require(it.product == path.groupValues[1] && it.revision.toString() == path.groupValues[2]) {
                "Canonical fragment product/revision differs from its path: $ref"
            }
        }
    }

    fun compile(selectionFile: Path, ociDir: Path, output: Path, skopeo: String) {
        val selected = Json.decodeFromString<Selection>(Files.readString(selectionFile))
        require(selected.schemaVersion == 1 && selected.fragments.isNotEmpty() &&
            selected.fragments.distinct().size == selected.fragments.size) { "Select distinct canonical fragment paths" }
        val definitions = selected.fragments.sorted().map(::load)
        val missing = definitions.flatMap { it.artifacts }.distinct().sorted().filterNot {
            Files.isRegularFile(ociDir.resolve("$it.oci"), NOFOLLOW_LINKS)
        }
        val gaps = buildList {
            if (selected.referenceModules.isNotEmpty()) add("Reference modules without executable fragments: ${selected.referenceModules.joinToString()}")
            if (missing.isNotEmpty()) add("Missing OCI archives under $ociDir: " + missing.joinToString { "$it.oci" })
        }
        require(gaps.isEmpty()) { gaps.joinToString("\n") }
        validateClosure(definitions)
        require(Files.notExists(output, NOFOLLOW_LINKS)) { "Bundle output must be a new directory: $output" }
        val artifacts = definitions.flatMap { it.artifacts }.distinct().sorted()
        val stage = Files.createTempDirectory(output.toAbsolutePath().parent, ".p0-canonical-")
        try {
            val images = Files.createDirectory(stage.resolve("images"))
            val verified = artifacts.map { artifact ->
                val source = ociDir.resolve("$artifact.oci")
                require(Files.isRegularFile(source, NOFOLLOW_LINKS)) { "Missing OCI archive: $source" }
                val archive = Files.copy(source, images.resolve("$artifact.oci"), NOFOLLOW_LINKS)
                acquired(artifact, archive, skopeo)
            }
            val inventory = AcquiredInventory(1, "acquired", verified)
            val projections = definitions.map { it.project(inventory, "vm", FragmentPhase.INSTALL) }
            val specs = projections.map { it.spec }
            val processes = specs.flatMap { it.processes }.map { p ->
                val attachments = projections.flatMap { it.providerNetworks[p.id].orEmpty() }
                p.copy(networks = (p.networks + attachments).distinct(), capabilities =
                    (p.capabilities + selected.imageFileCapabilities[p.id].orEmpty()).distinct())
            }
            require(processes.map { it.id }.containsAll(selected.imageFileCapabilities.keys)) { "Capability binding for unselected process" }
            val spec = specs.first().copy(processes = processes,
                volumes = specs.flatMap { it.volumes },
                networks = specs.flatMap { it.networks }.distinct(),
                databaseAccess = specs.flatMap { it.databaseAccess },
                unmountedRecoveryVolumes = specs.flatMap { it.unmountedRecoveryVolumes }.toSet())
            val quadlets = RuntimeQuadlets.renderGuest(spec)
            val units = Files.createDirectory(stage.resolve("units"))
            for ((name, text) in quadlets.files) Files.writeString(units.resolve(name), text)
            Files.writeString(stage.resolve("volumes.tsv"), buildString {
                for (volume in spec.volumes.sortedBy { it.id }) {
                    // RuntimeVolume defines the primary group to equal its primary UID.
                    append("${volume.id}\t${volume.userId}\t${volume.userId}\n")
                }
            })
            Files.writeString(stage.resolve("services.list"), quadlets.services.joinToString("\n", postfix = "\n"))
            Files.move(stage, output)
        } finally {
            stage.toFile().deleteRecursively()
        }
    }

    private fun validateClosure(definitions: List<GraphFragment>) {
        val providers = definitions.associateBy { it.product }
        require(providers.size == definitions.size) { "Select only one fragment revision per product" }
        for (f in definitions) {
            val missing = f.providers - providers.keys
            require(missing.isEmpty()) { "Missing providers for ${f.product}: ${missing.joinToString()}" }
            for (provider in f.providers) {
                val realProcesses = providers.getValue(provider).install.processes
                require(realProcesses.containsAll(f.providerProcesses[provider].orEmpty())) {
                    "${f.product} requires process IDs not supplied by $provider"
                }
                require(provider !in f.providerNetworks || provider in realProcesses) {
                    "Provider network for ${f.product} has no $provider process to attach"
                }
            }
            for (input in f.inputs.filter { it.owner != f.product }) {
                require(input.name in providers.getValue(input.owner).exportedInputs) {
                    "${input.owner} did not export site input ${input.name} for ${f.product}"
                }
            }
        }
        for ((name, uses) in definitions.flatMap { it.inputs }.groupBy { it.name }) {
            require(uses.map { it.owner to it.purpose }.distinct().size == 1) {
                "Conflicting owners or purposes for site input $name"
            }
        }
        for ((name, uses) in definitions.flatMap { f -> f.networks.map { it to f } }.groupBy({ it.first }, { it.second })) {
            if (uses.size == 1) continue
            val owner = uses.singleOrNull { candidate -> uses.filterNot { it == candidate }.all {
                name in it.providerNetworks[candidate.product].orEmpty()
            } }
            require(owner != null) { "No unique declared owner of shared network $name" }
        }
    }

    private fun acquired(artifact: String, archive: Path, skopeo: String): AcquiredImage {
        fun inspect(vararg options: String): ByteArray {
            val process = ProcessBuilder(listOf(skopeo, "inspect", "--raw") + options + "oci-archive:$archive")
                .redirectError(ProcessBuilder.Redirect.INHERIT).start()
            try {
                val bytes = process.inputStream.use { it.readAllBytes() }
                require(process.waitFor() == 0) { "Cannot inspect $artifact OCI archive" }
                return bytes
            } finally {
                process.destroyForcibly()
            }
        }
        fun parse(raw: ByteArray): JsonObject = Json.parseToJsonElement(raw.decodeToString()).jsonObject
        fun String.digest() = "sha256:$this"
        val manifest = inspect()
        val descriptor = parse(manifest).also { require(it.getValue("schemaVersion").jsonPrimitive.int == 2) }
            .getValue("config").jsonObject
        require(descriptor.getValue("mediaType").jsonPrimitive.content == "application/vnd.oci.image.config.v1+json")
        val config = inspect("--config")
        val imageId = ReleaseLocks.sha256(config)
        val platform = parse(config)
        require(descriptor.getValue("digest").jsonPrimitive.content == imageId.digest() &&
            platform.getValue("os").jsonPrimitive.content == "linux" &&
            platform.getValue("architecture").jsonPrimitive.content == "amd64") {
            "$artifact archive must provide its exact linux/amd64 OCI image config"
        }
        val manifestDigest = ReleaseLocks.sha256(manifest).digest()
        // Projection requires a digest-qualified logical reference. The guest unit uses
        // the actual config ID instead so importing an untagged archive needs no synthetic tag.
        val pinned = "localhost/$artifact@$manifestDigest"
        return AcquiredImage(artifact, "oci-archive", "$artifact.oci", pinned, imageId,
            emptyList(), manifestDigest, "amd64", "linux")
    }
}
