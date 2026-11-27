package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class QualificationClientExecutablePathsTest {
    @Test fun `all audited extra executables match fixed offline base recipe and no arbitrary data`() {
        val paths=QualificationClientExecutablePaths.additional
        assertEquals(45,paths.size)
        val recipe=Files.readString(Path.of(
            "src/main/resources/runtime/qualified-client-base.Containerfile"))
        val block=recipe.substringAfter("additional_executables = set('''\n")
            .substringBefore("\n'''.split())")
        assertEquals(paths,block.lineSequence().filter { it.isNotBlank() }.toSet())
        assertEquals("8d50f217de3e622c5b3538c613cb2e5d922ff675e05fc146a6992f503cc8934e",
            QualificationClientBaseMaterialization.RECIPE_SHA256)
        assertEquals("/opt/android-sdk/emulator/lib64/vulkan/glslangValidator",
            QualificationClientExecutablePaths.vendorModeException)
        assertTrue(QualificationClientExecutablePaths.vendorModeException in paths)
        for(data in listOf("/opt/android-sdk/emulator/source.properties",
            "/opt/android-sdk/build-tools/36.0.0/lib/apksigner.jar",
            "/opt/android-sdk/emulator/lib64/libQt6Arbitrary.so",
            "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/resources.pak",
            "/opt/android-sdk/platform-tools/NOTICE.txt")) assertFalse(data in paths)
    }
}
