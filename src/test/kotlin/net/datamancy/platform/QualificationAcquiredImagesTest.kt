package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class QualificationAcquiredImagesTest {
    private val config = "a".repeat(64)
    private val manifest = "sha256:${"b".repeat(64)}"
    private val client = AcquiredImage("qualification-client", "FIRST_PARTY_LOCAL_QCLIENT_IMAGE",
        "localhost/p0v3-qualified-client:build-qcb-0123456789ab", "sha256:$config", config,
        emptyList(), manifest, "amd64", "linux")
    private val ordinary = (1..38).map { n ->
        val tag = "example.org/fixture-$n"
        AcquiredImage("fixture-$n", "test", "$tag:1", "$tag@$manifest", config,
            listOf("$tag@$manifest"), manifest, "amd64", "linux")
    }
    private val selected = AcquiredInventory(1, "acquired", ordinary + client)

    @Test fun `preparer validates both representations and refuses missing or foreign rows`() {
        assertEquals(ActivationImagePin("sha256:$config", config),
            QualificationAcquiredImages.validate(selected, client).getValue(client.product))
        val remote = client.copy(source = "test", reference = "example.org/client:1",
            pinnedImage = "example.org/client@$manifest", repoDigests = listOf("example.org/client@$manifest"))
        assertEquals(39, QualificationAcquiredImages.validate(selected.copy(images = ordinary + remote), remote).size)
        for (bad in listOf(selected.copy(status = "native-store-readback-only"),
            selected.copy(images = ordinary + ordinary.first().copy(product = "foreign")),
            selected.copy(images = ordinary + ordinary.first()),
            selected.copy(images = ordinary.drop(1) + ordinary.first().copy(architecture = "arm64") + client),
            selected.copy(images = ordinary.drop(1) + ordinary.first().copy(pinnedImage = "foreign@$manifest") + client),
            selected.copy(images = ordinary + client.copy(selectedManifestDigest = "sha256:${"c".repeat(64)}")),
            selected.copy(images = ordinary + client.copy(repoDigests = listOf("localhost/client@$manifest"))))) {
            assertFailsWith<IllegalArgumentException> { QualificationAcquiredImages.validate(bad, client) }
        }
    }

    @Test fun `candidate consumes exact pinned document and published identities or refuses`() {
        val dir = Files.createTempDirectory("acquired-reader-unit-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val file = dir.resolve("inventory.json")
        try {
            val bytes = Json.encodeToString(selected).encodeToByteArray()
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            Files.write(file, bytes)
            val pin = ActivationInput(file.toString(), ReleaseLocks.sha256(bytes))
            val images = QualificationAcquiredImages.validate(selected, client)
            fun read(closure: Map<String, ActivationImagePin>, signed: AcquiredImage = client) =
                QualificationCandidateIdentity.verifyAcquiredInventory(pin,
                    ActivationArtifactClosure(1, emptyMap(), closure, emptyMap()), signed)
            read(images)
            assertFailsWith<IllegalArgumentException> { read(images - "fixture-1") }
            assertFailsWith<IllegalArgumentException> { read(images + ("foreign" to images.getValue("fixture-1"))) }
            assertFailsWith<IllegalArgumentException> { read(images, client.copy(reference = "localhost/p0v3-qualified-client:build-qcb-abcdef123456")) }
            Files.writeString(file, "{}")
            assertFailsWith<IllegalArgumentException> { read(images) }
        } finally { Files.deleteIfExists(file); Files.delete(dir) }
    }
}
