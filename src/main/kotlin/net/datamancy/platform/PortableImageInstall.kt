package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

@Serializable internal data class PortableImageInstallObservation(val product: String, val reference: String,
    val imageId: String, val manifestDigest: String, val archiveSha256: String, val inspectSha256: String,
    val importedByThisInvocation: Boolean)
@Serializable internal data class PortableImageInstallResult(val siteId: String, val releaseManifestSha256: String,
    val images: List<PortableImageInstallObservation>)

/** Exact offline OCI shipment -> selected store. Never uses a mutable tag, network,
 * default store, historical image import, or native exit as an identity proof. */
internal object PortableImageInstall {
    private val names = Regex("[a-z0-9]+(?:-[a-z0-9]+)*")
    private val digest = Regex("sha256:[a-f0-9]{64}")
    private val reference = Regex("[a-z0-9][a-z0-9./_:-]*@sha256:[a-f0-9]{64}")
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val json = PortableInstallContract.json
    internal data class Selection(val product: String, val archive: ManagedLaneImageBinding)

    @Serializable private data class Intent(val schemaVersion: Int = 1, val siteId: String,
        val graphRoot: String, val releaseManifestSha256: String, val product: String, val reference: String,
        val imageId: String, val manifestDigest: String, val archiveSha256: String, val archiveBytes: Long)
    @Serializable private data class LoadAck(val intentSha256: String, val exitCode: Int, val outputSha256: String)
    @Serializable private data class Result(val intentSha256: String, val loadAckSha256: String, val inspectSha256: String)

    private fun selected(host: PortableHostRuntime, inputs: PortableReleaseInputs): List<Selection> {
        require(!host.context.detachedFixture)
        host.requireOwner()
        inputs.requireContext(host.context)
        inputs.controllerLauncher(host.context)
        RuntimeStore.CANONICAL_V2.verifyConfiguration(host)
        return selectShipment(inputs)
    }

    /** Pure shipment selection shared with the offline typed-engine slice; verifies the
     * real archive closure but creates neither a store nor an installation receipt. */
    internal fun selectShipment(inputs: PortableReleaseInputs): List<Selection> =
        inputs.installImageRoles().keys.sorted().map { product -> Selection(product, inputs.canonicalImage(product)) }
    private fun transport(host: PortableHostRuntime): RuntimeCommands {
        val store = RuntimeStore.CANONICAL_V2
        return RuntimeCommands { args ->
            require(args.size >= 3 && args[0] == "image" && args[1] in setOf("exists", "inspect", "load"))
            PortableHostCommand(store.prefix(host) + args, mapOf("LANG" to "C", "LC_ALL" to "C")).run(
                if (args[1] == "load") 900 else 30, 131072)
        }
    }
    private fun journal(host: PortableHostRuntime) = host.context.dataRoot.resolve("image-install")

    /** Call under the selected owner's site mutation exclusion and capacity gate.
     * Site-wide journal ensures a different generation cannot replay uncertain imports. */
    fun install(host: PortableHostRuntime, inputs: PortableReleaseInputs): PortableImageInstallResult {
        val selected = selected(host, inputs)
        val journal = journal(host)
        ReleasePrivateFiles.directory(journal.parent)
        // Do not reserve a partial per-run release directory or touch an existing store path.
        if (Files.notExists(journal, NOFOLLOW_LINKS)) {
            try { Files.createDirectory(journal, mode); ReleasePrivateFiles.sync(journal.parent) }
            catch (_: java.nio.file.FileAlreadyExistsException) { /* validated below under the one site journal lock */ }
        }
        val context = host.context
        return PortableImageInstallResult(context.policy.siteId, context.bootstrap.releaseManifestSha256,
            apply(journal, context.policy.siteId, host.canonicalGraphRoot, context.bootstrap.releaseManifestSha256,
                selected, transport(host)))
    }

    /** START guard: exact selected digest reference must resolve. A present image is
     * observed, not credited as a load attempt; outstanding uncertain loads still fail. */
    fun requireInstalled(host: PortableHostRuntime, inputs: PortableReleaseInputs) {
        val context = host.context
        require(!context.detachedFixture)
        host.requireOwner()
        inputs.requireContext(context)
        inputs.installImageRoles()
        RuntimeStore.CANONICAL_V2.verifyConfiguration(host)
        val commands = transport(host)
        fun inspectAll() {
            for (row in inputs.inventory.images) require(inspect(commands, row.pinnedImage, "sha256:${row.imageId}", row.selectedManifestDigest) != null) {
                "Selected canonical image absent: ${row.product}"
            }
        }
        val journal = journal(host)
        if (Files.notExists(journal, NOFOLLOW_LINKS)) inspectAll()
        else ReleasePrivateFiles.locked(journal) { requireResolved(journal); inspectAll() }
    }

    private fun inspect(commands: RuntimeCommands, ref: String, image: String, manifest: String): String? {
        require(reference.matches(ref) && digest.matches(image) && digest.matches(manifest))
        val presence = commands.run(listOf("image", "exists", ref))
        require(presence.output.isBlank() && presence.exitCode in 0..1) { "Canonical image presence readback uncertain" }
        if (presence.exitCode == 1) return null
        val inspected = commands.run(listOf("image", "inspect", ref))
        require(inspected.exitCode == 0 && inspected.output.encodeToByteArray().size in 1..131072) {
            "Canonical image inspect failed or was too large"
        }
        val row = Json.parseToJsonElement(inspected.output).jsonArray.single().jsonObject
        fun string(key: String) = row.getValue(key).jsonPrimitive.also { require(it.isString) }.content
        require(string("Id").removePrefix("sha256:") == image.removePrefix("sha256:") && string("Digest") == manifest &&
            string("Os") == "linux" && string("Architecture") == "amd64") { "Canonical image identity mismatch: $ref" }
        return ReleaseLocks.sha256(inspected.output.encodeToByteArray())
    }
    private fun requireResolved(journal: Path) {
        val entries = Files.list(journal).use { it.limit(4097).map { path -> path.fileName.toString() }.toList().toSet() }
        val record = Regex("[a-f0-9]{64}\\.(intent|load-ack|result)\\.json")
        require(entries.size <= 4096 && entries.all { it == "control.lock" || record.matches(it) }) {
            "Unexpected canonical image journal entry"
        }
        for (entry in entries.filter { it.endsWith(".intent.json") }) {
            val prefix = entry.removeSuffix(".intent.json")
            val ack = "$prefix.load-ack.json"
            val result = "$prefix.result.json"
            val intent = ReleasePrivateFiles.read(journal.resolve(entry), 16384)
            val intentSha = ReleaseLocks.sha256(intent)
            require(ack in entries) { "Previous canonical OCI import has no original command ACK; no replay" }
            val ackBytes = ReleasePrivateFiles.read(journal.resolve(ack), 16384)
            val actual = PortableInstallContract.decodeCanonical<LoadAck>(ackBytes)
            require(actual.intentSha256 == intentSha && actual.exitCode in 0..255 &&
                PortableInstallContract.digest.matches(actual.outputSha256)) { "Canonical OCI load ACK not bound to original intent" }
            require(actual.exitCode == 0) { "Previous canonical OCI command acknowledged a failure; no replay" }
            require(result in entries) { "Previous canonical OCI load exited 0 without a semantic result; no replay" }
            val observed = PortableInstallContract.decodeCanonical<Result>(ReleasePrivateFiles.read(journal.resolve(result), 16384))
            require(observed.intentSha256 == intentSha && observed.loadAckSha256 == ReleaseLocks.sha256(ackBytes) &&
                PortableInstallContract.digest.matches(observed.inspectSha256)) { "Canonical image result not bound to its original load ACK" }
        }
        require(entries.filter { it.endsWith(".result.json") || it.endsWith(".load-ack.json") }.all {
            it.substringBefore('.') + ".intent.json" in entries
        })
    }

    /** Only the final process boundary is substitutable in offline Kotlin tests. No
     * installed command constructs this transport from an operator argument. */
    internal fun apply(journal: Path, siteId: String, graphRoot: Path, releaseSha256: String,
        selected: List<Selection>, commands: RuntimeCommands): List<PortableImageInstallObservation> =
        ReleasePrivateFiles.locked(journal) {
            require(PortableInstallContract.digest.matches(releaseSha256) && selected.isNotEmpty() && selected.size <= 65 &&
                selected.all { names.matches(it.product) } && selected.map { it.product }.distinct().size == selected.size)
            requireResolved(journal)
            // Resolve the whole selection before the first load; a mismatched image is not absence.
            val before = selected.associateWith { (_, item) ->
                inspect(commands, item.sourceImageReference, item.expectedImageId, item.expectedManifestDigest)
            }
            selected.map { choice ->
                val (product, item) = choice
                val existing = before[choice]
                val ref = item.sourceImageReference
                val initial = Intent(siteId = siteId, graphRoot = graphRoot.toString(), releaseManifestSha256 = releaseSha256,
                    product = product, reference = ref, imageId = item.expectedImageId, manifestDigest = item.expectedManifestDigest,
                    archiveSha256 = item.archive.sha256, archiveBytes = item.archiveBytes)
                val key = ReleaseLocks.sha256("$ref|${item.expectedImageId}|${item.expectedManifestDigest}".encodeToByteArray())
                val readback = if (existing != null) existing else {
                    val intent = journal.resolve("$key.intent.json")
                    val ack = journal.resolve("$key.load-ack.json")
                    val result = journal.resolve("$key.result.json")
                    require(listOf(intent, ack, result).all { Files.notExists(it, NOFOLLOW_LINKS) }) {
                        "A previously loaded identity is now absent; do not replay its original import"
                    }
                    // A preceding approved alias may have loaded this exact reference. No effect or
                    // result is inferred if observation now proves it is present.
                    inspect(commands, ref, item.expectedImageId, item.expectedManifestDigest)?.let {
                        return@map initial.observation(it, false)
                    }
                    val bytes = PortableInstallContract.canonical(json.encodeToJsonElement(Intent.serializer(), initial))
                    ReleasePrivateFiles.save(intent, bytes)
                    val loaded = commands.run(listOf("image", "load", "--input", item.archive.path))
                    val output = loaded.output.encodeToByteArray()
                    require(loaded.exitCode in 0..255 && output.size <= 131072)
                    val actual = LoadAck(ReleaseLocks.sha256(bytes), loaded.exitCode, ReleaseLocks.sha256(output))
                    val ackBytes = PortableInstallContract.canonical(json.encodeToJsonElement(LoadAck.serializer(), actual))
                    ReleasePrivateFiles.save(ack, ackBytes) // actual exit/output, before interpretation or another command
                    require(actual.exitCode == 0) { "Canonical OCI load command acknowledged failure; retain intent and ACK" }
                    val proven = requireNotNull(inspect(commands, ref, item.expectedImageId, item.expectedManifestDigest)) {
                        "OCI import exited without exact digest-reference readback; retain original intent"
                    }
                    val terminal = Result(actual.intentSha256, ReleaseLocks.sha256(ackBytes), proven)
                    ReleasePrivateFiles.save(result, PortableInstallContract.canonical(json.encodeToJsonElement(Result.serializer(), terminal)))
                    proven
                }
                initial.observation(readback, existing == null)
            }
        }
    private fun Intent.observation(hash: String, imported: Boolean) = PortableImageInstallObservation(product, reference,
        imageId, manifestDigest, archiveSha256, hash, imported)
}
