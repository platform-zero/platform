package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertFailsWith

class GuestJellyfinPlaybackTest {
    @Test fun `guest media requires both derived identities and rejects the stock archive`() {
        val image = AcquiredImage("jellyfin", "oci-archive", "jellyfin.oci", "localhost/jellyfin@${GuestJellyfinPlayback.manifest}",
            GuestJellyfinPlayback.imageId, emptyList(), GuestJellyfinPlayback.manifest, "amd64", "linux")
        GuestJellyfinPlayback.requireCandidate(image)
        val stockId = "995797bf87597b4247190e0034827f7887b34e75a4f603374591eab4f44172cb"
        val stockManifest = "sha256:7da5184caa38c553f219f6772476540081f392a68049e2b68c923f6daf877f8e"
        for (invalid in listOf(image.copy(selectedManifestDigest = stockManifest), image.copy(imageId = stockId),
            image.copy(selectedManifestDigest = stockManifest, imageId = stockId), image.copy(architecture = "arm64"))) {
            assertFailsWith<IllegalArgumentException> { GuestJellyfinPlayback.requireCandidate(invalid) }
        }
    }
}
