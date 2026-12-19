package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Source-only proof from the actual staged OCI archives, before guest assembly.
 * A selected image/source mismatch is a build error, not an operator-supplied attestation.
 */
internal object GuestOciSiteInputs {
    private const val ERP_ATTESTATION = "erp-source-attestation.json"
    private val mastodonFiles = setOf("mastodon-redis-bridge.json", "mastodon-bridge-scripts.json")
    private val sha256 = Regex("[a-f0-9]{64}")

    // Names only. Acquiring and validating the corresponding bytes remains mandatory at build time.
    fun plannedNames(fragment: GraphFragment): Set<String> = when (fragment.product) {
        "mastodon" -> mastodonFiles
        "erpnext" -> setOf(ERP_ATTESTATION)
        "onlyoffice" -> setOf(OfficeRuntime.GUEST_API)
        "wikijs" -> GuestWikiV3.overlay.keys
        else -> emptySet()
    }.intersect(fragment.inputs.map { it.name }.toSet())

    fun forSelection(fragments: List<GraphFragment>, inventory: AcquiredInventory, images: Path): Map<String, String> {
        require(fragments.map { it.product }.distinct().size == fragments.size) { "Duplicate guest product" }
        return buildMap {
            for (fragment in fragments.sortedBy { it.product }) {
                val ref = Triple(fragment.product, fragment.id, fragment.revision)
                val files = when (ref) {
                    Triple("mastodon", "private-mastodon-shared-redis-bridge", 5) ->
                        mastodon(inventory, images)
                    Triple("erpnext", "private-erpnext", 1) ->
                        erpnext(inventory, images)
                    Triple("onlyoffice", "private-onlyoffice", 1) -> if (fragment.inputs.any { it.name == OfficeRuntime.GUEST_API }) {
                        val image = acquired(inventory, "onlyoffice")
                        val values = Json.parseToJsonElement(extract(images, image, maxSize = 96 * 1024)).jsonObject
                        require(values.keys == setOf(OfficeRuntime.GUEST_API))
                        values.mapValues { it.value.jsonPrimitive.content }
                    } else emptyMap()
                    Triple("wikijs", "private-wikijs", 1) -> if (GuestWikiV3.projected(fragment)) {
                        val image = acquired(inventory, "wikijs")
                        require(GuestWikiV3.matches(image))
                        Json.parseToJsonElement(extract(images, image, maxSize = 512 * 1024)).jsonObject
                            .mapValues { it.value.jsonPrimitive.content }.also { require(it.keys == GuestWikiV3.overlay.keys) }
                    } else emptyMap()
                    else -> emptyMap()
                }
                for ((name, text) in files) {
                    require(fragment.product in fragment.artifacts &&
                        fragment.inputs.singleOrNull { it.name == name }?.owner == fragment.product &&
                        fragment.templates.none { it.output == name }) { "Undeclared OCI-derived guest input: $name" }
                    require(put(name, text) == null) { "Duplicate OCI-derived guest input: $name" }
                }
            }
        }
    }

    private fun acquired(inventory: AcquiredInventory, product: String): AcquiredImage {
        require(inventory.schemaVersion == 1 && inventory.status == "acquired")
        return requireNotNull(inventory.images.singleOrNull { it.product == product }).also {
            require(it.source == "oci-archive" && it.reference == "$product.oci" &&
                it.os == "linux" && it.architecture == "amd64" && sha256.matches(it.imageId) &&
                it.selectedManifestDigest.startsWith("sha256:") &&
                sha256.matches(it.selectedManifestDigest.removePrefix("sha256:")))
        }
    }

    private fun mastodon(inventory: AcquiredInventory, images: Path): Map<String, String> {
        val image = acquired(inventory, "mastodon")
        val provider = acquired(inventory, "valkey")
        val providerVersion = Json.parseToJsonElement(extract(images, provider)).jsonPrimitive.content
        val generation = GuestCoreSiteInputs.MASTODON_GENERATION
        val scripts = extract(images, image, generation)
        // Distinct non-credentials satisfy the renderer's ABI. Only the two JSON files leave here;
        // the supervisor owns site-side token templates and the bridge script already ships.
        val files = MastodonRedisBridgeSource.inputs(generation, image, providerVersion, scripts,
            frontendPassword = "1".repeat(64), backendPassword = "0".repeat(64))
            .filterKeys { it in mastodonFiles }
        require(files.keys == mastodonFiles)
        return files
    }

    private fun erpnext(inventory: AcquiredInventory, images: Path): Map<String, String> {
        val image = acquired(inventory, "erpnext")
        // Reuse releaseSourceAttestationInput's exact pins through the pure guest renderer.
        // These constants are only expected values, never evidence or a fallback output.
        val expected = if (image.selectedManifestDigest == "sha256:b44e7281ad29d608199923f7bfdb3667e361ee741641d0d4f55193462164b329" &&
            image.imageId == "f86b255a903e6936dca15b7c87e5442a36556f366a66c322a177ae28b1cc87bc") {
            requireNotNull(javaClass.getResource("/fragments/v3/erpnext/r1/erp16-source-profile.json")).readText()
        } else ErpNextRuntime.guestInputs("https://erp.p0.home.arpa",
            "0".repeat(64), "1".repeat(64), "2".repeat(64)).getValue(ERP_ATTESTATION)
        val observed = extract(images, image, expected)
        require(Json.parseToJsonElement(observed) == Json.parseToJsonElement(expected))
        return mapOf(ERP_ATTESTATION to observed)
    }

    private fun extract(images: Path, image: AcquiredImage, context: String = "", maxSize: Int = 4096): String {
        // compile-canonical.sh launches the off-guest compiler from the checkout root.
        val script = Path.of("image/derive-guest-oci-inputs.py").toAbsolutePath()
        val archive = images.resolve(image.reference).toAbsolutePath()
        require(Files.isRegularFile(script, NOFOLLOW_LINKS) && Files.isRegularFile(archive, NOFOLLOW_LINKS))
        val output = Files.createTempFile(images.parent, ".p0-source-proof-", ".json")
        try {
            val process = ProcessBuilder("/usr/bin/python3", "-I", "-S", "-B", script.toString(), image.product,
                archive.toString(), image.selectedManifestDigest, image.imageId, context)
                .redirectError(ProcessBuilder.Redirect.INHERIT).redirectOutput(output.toFile()).start()
            try {
                require(process.waitFor(240, TimeUnit.SECONDS) && process.exitValue() == 0) { "OCI source proof failed" }
                val bytes = Files.newInputStream(output).use { it.readNBytes(maxSize + 1) }
                require(bytes.size in 1..maxSize) { "Invalid OCI source proof size" }
                return bytes.decodeToString(throwOnInvalidSequence = true)
            } finally {
                if (process.isAlive) process.destroyForcibly()
                process.outputStream.close()
            }
        } finally { Files.deleteIfExists(output) }
    }
}
