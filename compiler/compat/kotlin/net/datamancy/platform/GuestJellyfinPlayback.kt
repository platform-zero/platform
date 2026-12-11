package net.datamancy.platform

/** Newly compiled Debian guests only; never relabel an upstream acquisition or an installed site. */
internal object GuestJellyfinPlayback {
    const val manifest = "sha256:cb7eb6203ef4e07cde8bc3ca38960f17502cae559f728654b56b8e625cdca9a7"
    const val imageId = "a81663f07062e519e0caabb60c00f5e76730e47e66e317ecc5a416791cc8cf09"

    fun requireCandidate(image: AcquiredImage) {
        require(image.product == "jellyfin" && image.os == "linux" && image.architecture == "amd64" &&
            image.selectedManifestDigest == manifest && image.imageId == imageId) {
            "Jellyfin requires the library-scoped playback image; see graph/components/jellyfin/oci/README.md"
        }
    }
}
