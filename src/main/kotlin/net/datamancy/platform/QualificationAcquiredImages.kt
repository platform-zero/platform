package net.datamancy.platform

/** Shared prepublication producer and candidate reader checks. This validates a selected
 * acquisition inventory; it does not turn retained observations or source inventories into one. */
internal object QualificationAcquiredImages {
    private val hex = Regex("[a-f0-9]{64}")
    private val digest = Regex("sha256:[a-f0-9]{64}")
    private val product = Regex("[a-z][a-z0-9-]{0,63}")
    private val registryPin = Regex("[a-z0-9.-]+/[a-z0-9/_.-]+@sha256:[a-f0-9]{64}")
    private val finalTag = Regex("localhost/p0v3-qualified-client:build-qcb-[a-f0-9]{12}")
    private const val client = "qualification-client"
    private const val localSource = "FIRST_PARTY_LOCAL_QCLIENT_IMAGE"

    fun validate(inventory: AcquiredInventory, signedClient: AcquiredImage): Map<String, ActivationImagePin> {
        require(inventory.schemaVersion == 1 && inventory.status == "acquired" &&
            inventory.images.size in 39..256 && inventory.images.map { it.product }.distinct().size == inventory.images.size) {
            "A distinct acquired image inventory is required"
        }
        require(signedClient.product == client && inventory.images.singleOrNull { it.product == client } == signedClient) {
            "Selected QClient differs from the exact signed acquisition row"
        }
        return inventory.images.associate { image ->
            require(product.matches(image.product) && hex.matches(image.imageId) &&
                digest.matches(image.selectedManifestDigest) && image.os == "linux" && image.architecture == "amd64" &&
                if (image.source == localSource) {
                    image.product == client && finalTag.matches(image.reference) &&
                        image.pinnedImage == "sha256:${image.imageId}" && image.repoDigests.isEmpty()
                } else {
                    registryPin.matches(image.pinnedImage) && image.pinnedImage.endsWith("@${image.selectedManifestDigest}") &&
                        (image.product != client || image.pinnedImage in image.repoDigests)
                }) { "Unpinned or unsupported acquired image: ${image.product}" }
            image.product to ActivationImagePin(image.pinnedImage, image.imageId)
        }
    }
}
