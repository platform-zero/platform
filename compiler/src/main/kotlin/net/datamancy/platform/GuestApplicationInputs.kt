package net.datamancy.platform

internal fun AcquiredImage.matchesGuestPin(config: String, manifest: String): Boolean =
    os == "linux" && architecture == "amd64" && imageId == config && selectedManifestDigest == "sha256:$manifest"

/** Requests only the product's own templates. GuestLocalSiteInputs remains the ownership gate. */
internal data class GuestApplicationInputs(
    val fragmentId: String,
    val site: (GraphFragment, Boolean) -> Map<String, String>,
    val roster: GuestRoster? = null,
    val admit: ((GraphFragment, AcquiredImage) -> Unit)? = null,
    val initializer: GuestInitializer? = null,
)

internal data class GuestInitializer(val id: String, val prepare: (GraphFragment, RuntimeProcess) -> RuntimeProcess)

internal data class GuestRoster(
    val key: String,
    val selected: (GuestSelection) -> Boolean,
    val templates: (Map<String, String>, Boolean) -> Map<String, String>,
) {
    init { require(key.matches(Regex("[a-z][a-z0-9-]*"))) }
}
