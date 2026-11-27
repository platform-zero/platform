package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import org.junit.jupiter.api.io.TempDir
import kotlin.test.*

/** Metadata fixtures only: no signing keys, signature bytes, or publish operations. */
class QualificationPublicationLayoutTest {
    @TempDir lateinit var temp: Path
    private val layout = QualificationPublicationLayout
    private val owner = UnixSystem().uid
    private fun bind(path: Path, perms: String, file: Boolean = false): Path {
        if (file) Files.writeString(path, "opaque layout fixture only") else Files.createDirectory(path)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(perms))
        return path
    }
    private fun fixedInputs(): Pair<Path, Path> {
        val trust = bind(temp.resolve("release-trust"), "rwxr-xr-x")
        val request = bind(temp.resolve("qualification-publication"), "rwx------")
        return bind(trust.resolve("qualification-producer-ed25519.pub"), "rw-r--r--", true) to
            bind(request.resolve("artifacts.request.json"), "rw-------", true)
    }

    @Test fun absentRegistryIsNotCreatedAndIsDistinctFromMissingAuthority() {
        val missing = layout.inspectAt(temp, owner)
        assertFalse(missing.layoutReady)
        assertEquals("AUTHORIZED_CREATE_REQUIRED", missing.checks.single { it.role == "registry" }.state)
        assertEquals("MISSING", missing.checks.single { it.role == "reviewed-anchor-file" }.state)
        fixedInputs()
        val report = layout.inspectAt(temp, owner)
        assertTrue(report.layoutReady); assertFalse(report.signatureVerified); assertFalse(report.artifactsPublished)
        assertFalse(report.qualificationEvidenceProduced)
        assertFalse(Files.exists(temp.resolve("release-artifacts")))
    }

    @Test fun existingRegistryMustMatchTheActualPublisherGuard() {
        fixedInputs()
        val registry = bind(temp.resolve("release-artifacts"), "rwx------")
        assertFalse(layout.inspectAt(temp, owner).layoutReady)
        assertFails { layout.requireDirectory(registry, 493, owner) }
        Files.setPosixFilePermissions(registry, PosixFilePermissions.fromString("rwxr-xr-x"))
        layout.requireDirectory(registry, 493, owner)
        assertTrue(layout.inspectAt(temp, owner).layoutReady)
        assertFalse(layout.inspectAt(temp, owner + 1).layoutReady)
        assertFails { layout.requireDirectory(temp, null, owner + 1) }
    }

    @Test fun symlinkRegistryAndHardLinkedRequestRefused() {
        val (_, request) = fixedInputs()
        val other = bind(temp.resolve("not-registry"), "rwxr-xr-x")
        val registry = Files.createSymbolicLink(temp.resolve("release-artifacts"), other)
        Files.createLink(temp.resolve("same-request"), request)
        val found = layout.inspectAt(temp, owner).checks.associate { it.role to it.state }
        assertEquals("NONCANONICAL", found.getValue("registry"))
        assertEquals("LINK_COUNT", found.getValue("fixed-wrapper-request-file"))
        assertFails { layout.requireDirectory(registry, 493, owner) }
    }

    @Test fun exactDigestAddressingIsSharedByPublisherAndConsumer() {
        val sha = "a".repeat(64)
        assertEquals(temp.resolve("$sha.json"), layout.registryFile(temp, sha))
        listOf("../$sha", "$sha.json", sha.uppercase(), "", "summary").forEach {
            assertFails { layout.registryFile(temp, it) }
        }
    }
}
