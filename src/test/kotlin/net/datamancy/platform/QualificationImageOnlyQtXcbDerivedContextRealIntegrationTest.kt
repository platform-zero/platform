package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Selected native source/byte check only; never a root review or image receipt. */
class QualificationImageOnlyQtXcbDerivedContextRealIntegrationTest {
    @Test fun full3074RowsKeepExactOriginalsOmitOnlyFiveReviewedImagePathsAndRetainFourCopyrightNotices() {
        val base=Path.of("/mnt/media/p0-v3/image-acquisition-receipts")
        val prior=base.resolve("image-only-derived-context-qctx-c5f23ba5/context")
        val derived=base.resolve("image-only-qt-xcb-derived-context-qctx-91eca0e2/context")
        val original=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-7348cf25a429/context")
        val before=Files.readAllBytes(prior.resolve("assets/source-manifest.json"))
        val after=Files.readAllBytes(derived.resolve("assets/source-manifest.json"))
        assertEquals("fb50d93de649ebfb7a0f889285be97f5569bcd85d82135295544cfa83dfd836f",ReleaseLocks.sha256(before))
        assertEquals("e33b19e44ef26c155be8596f28b075fdcb9edbb708ef05f25cb83ec75a33564e",ReleaseLocks.sha256(after))
        assertEquals("1bfa535b11ad7ebf2c997f683a61af2eea4204fc2c35ce823256283129a5eea4",
            ReleaseLocks.sha256(Files.readAllBytes(original.resolve("assets/source-manifest.json"))))
        assertEquals("5696dfa33a2f2967e182559e9d0509792131270ed4f5ac2ac39523b7eeb3c4a3",
            ReleaseLocks.sha256(Files.readAllBytes(derived.resolve("qualified-client-base-image-only-v4.Containerfile"))))
        assertEquals(QualificationClientBaseMaterialization.RECIPE_SHA256,
            ReleaseLocks.sha256(Files.readAllBytes(derived.resolve("qualified-client-base.Containerfile"))))
        val old=Json.parseToJsonElement(before.decodeToString()).jsonObject.getValue("assets").jsonArray
            .associateBy { it.jsonObject.getValue("imagePath").jsonPrimitive.content }
        val changed=Json.parseToJsonElement(after.decodeToString()).jsonObject.getValue("assets").jsonArray
            .associateBy { it.jsonObject.getValue("imagePath").jsonPrimitive.content }
        assertEquals(3071,old.size);assertEquals(3074,changed.size)
        val tiff="/opt/android-sdk/emulator/lib64/qt/plugins/imageformats/libqtiffAndroidEmu.so"
        assertEquals(setOf(tiff),old.keys-changed.keys)
        assertEquals("20ff70d23339c0d4efa9f20f3d76aa2bce2f78af10c1bdb906637dcb16a246ff",
            old.getValue(tiff).jsonObject.getValue("sha256").jsonPrimitive.content)
        assertFalse(Files.exists(derived.resolve(old.getValue(tiff).jsonObject.getValue("sourcePath").jsonPrimitive.content)))
        assertTrue(Files.exists(prior.resolve(old.getValue(tiff).jsonObject.getValue("sourcePath").jsonPrimitive.content)))
        val added=mapOf(
            "/usr/lib/x86_64-linux-gnu/libICE.so.6" to "551550ecec0044de5548693d3feaa53a10c76b95e1bd1ae21476e3481e00da59",
            "/usr/lib/x86_64-linux-gnu/libSM.so.6" to "8bacaea082b2ce4284bff87ab3c2aa9852d97b38e088206394665788d9e7f1b2",
            "/usr/share/doc/libice6/copyright" to "fc16500a74acc2d0a7bb2fa1005956a52551abdce2afe0642a9a8dc2b6af53c6",
            "/usr/share/doc/libsm6/copyright" to "333d829128c80619625f7e43a0ff0e79f36812b2b7ba12696eec9b4b42ce729b")
        assertEquals(added.keys,changed.keys-old.keys)
        for((path,row) in old) if(path!=tiff) assertEquals(row,changed.getValue(path))
        val selected=Json.parseToJsonElement(Files.readString(base.resolve(
            "signed-qt-xcb-two-elf-two-copyright-member-readback-qmember-e70d4507/result.json")))
            .jsonObject.getValue("members").jsonArray.map { it.jsonObject }
            .filter { it.getValue("role").jsonPrimitive.content!="packagedAlias" }
            .associateBy { it.getValue("imagePath").jsonPrimitive.content }
        for((path,digest) in added) {
            val row=changed.getValue(path).jsonObject
            val pin=selected.getValue(path)
            assertEquals(digest,row.getValue("sha256").jsonPrimitive.content)
            assertEquals(digest,pin.getValue("sha256").jsonPrimitive.content)
            assertEquals("distribution-package",row.getValue("origin").jsonPrimitive.content)
            assertEquals(pin.getValue("packageArchiveSha256").jsonPrimitive.content,
                row.getValue("sourceSha256").jsonPrimitive.content)
        }
        QualificationImageOnlyDerivedReview.verify(derived,original,
            (Files.getAttribute(derived,"unix:uid") as Number).toLong())
    }
}
