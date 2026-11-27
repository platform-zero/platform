package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.io.path.createTempDirectory
import kotlin.test.*

class GenerationCapacityRegistryTest {
    @Test fun exactClientEvidenceNamespacesAreNotGenerationReservations() {
        val root = createTempDirectory("capacity-registry-")
        try {
            val uid = UnixSystem().uid
            val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            val evidence = Files.createDirectory(root.resolve("qualification-client-builds"),mode)
            assertFalse(GenerationCapacityRegistry.isGeneration(evidence,true,uid))
            assertFailsWith<IllegalArgumentException> { GenerationCapacityRegistry.isGeneration(evidence,false,uid) }
            assertFailsWith<IllegalArgumentException> { GenerationCapacityRegistry.isGeneration(evidence,true,uid + 1) }
            assertTrue(GenerationCapacityRegistry.isGeneration(root.resolve("q-123456789abc"),true,uid))
            val bogus = Files.createDirectory(root.resolve("qualification-client-unknown"),mode)
            assertFailsWith<IllegalArgumentException> { GenerationCapacityRegistry.isGeneration(bogus,true,uid) }
            val link = Files.createSymbolicLink(root.resolve("qualification-client-acquisitions"),evidence)
            assertFailsWith<IllegalArgumentException> { GenerationCapacityRegistry.isGeneration(link,true,uid) }
        } finally { root.toFile().deleteRecursively() }
    }
}
