package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Selected native readback of a copied 3071-row proposal; NOT a root phase review or BASE image. */
class QualificationImageOnlyDerivedContextRealIntegrationTest {
    @Test fun exactFourCompilerOmissionsTwoSignedElfAliasesAndTwoOriginalCopyrightNotices() {
        val root=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/image-only-derived-context-qctx-c5f23ba5")
        val context=root.resolve("context")
        val original=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-7348cf25a429/context")
        val evidence=Json.parseToJsonElement(Files.readString(root.resolve("result.json"))).jsonObject
        val actual=Files.readAllBytes(context.resolve("assets/source-manifest.json"))
        val old=Files.readAllBytes(original.resolve("assets/source-manifest.json"))
        assertEquals("fb50d93de649ebfb7a0f889285be97f5569bcd85d82135295544cfa83dfd836f",ReleaseLocks.sha256(actual))
        assertEquals("1bfa535b11ad7ebf2c997f683a61af2eea4204fc2c35ce823256283129a5eea4",ReleaseLocks.sha256(old))
        assertEquals(QualificationClientBaseMaterialization.RECIPE_SHA256,
            ReleaseLocks.sha256(Files.readAllBytes(original.resolve("qualified-client-base.Containerfile"))))
        assertEquals(QualificationClientBaseMaterialization.RECIPE_SHA256,
            ReleaseLocks.sha256(Files.readAllBytes(context.resolve("qualified-client-base.Containerfile"))))
        val oldRows=Json.parseToJsonElement(old.decodeToString()).jsonObject.getValue("assets").jsonArray
            .associateBy { it.jsonObject.getValue("imagePath").jsonPrimitive.content }
        val rows=Json.parseToJsonElement(actual.decodeToString()).jsonObject.getValue("assets").jsonArray
            .associateBy { it.jsonObject.getValue("imagePath").jsonPrimitive.content }
        val omitted=evidence.getValue("omittedImagePaths").jsonArray.map { it.jsonPrimitive.content }.toSet()
        assertEquals(4,omitted.size)
        assertEquals(3071,rows.size)
        assertEquals(3071,oldRows.size)
        assertEquals(oldRows.keys-omitted,rows.keys.intersect(oldRows.keys))
        for(path in omitted) {
            assertFalse(path in rows)
            assertTrue(path in oldRows)
            assertTrue(Files.isRegularFile(original.resolve(oldRows.getValue(path).jsonObject
                .getValue("sourcePath").jsonPrimitive.content)))
        }
        for((path,row) in oldRows) if(path !in omitted) assertEquals(row,rows.getValue(path))
        val added=mapOf(
            "/usr/lib/x86_64-linux-gnu/libXtst.so.6" to "90289665882c7f141ef6ac4853c17ac473d8644576db5d86961433ed3c586eac",
            "/usr/lib/x86_64-linux-gnu/libxkbfile.so.1" to "7629ae1673868231ebb26b5cce5dde38720add4f2b0c785cafa9f0be4d9e3d8e",
            "/usr/share/doc/libxtst6/copyright" to "304f78731e1e0e78132fbba4e1909c8642878a3b8c4837b36cb2d38891bf2204",
            "/usr/share/doc/libxkbfile1/copyright" to "41044d815bd99a5d1267fdabc79b5041fa83c7134639bb81e84f367cefe68316")
        assertEquals(added.keys,rows.keys-oldRows.keys)
        val signed=Json.parseToJsonElement(Files.readString(Path.of(
            "/mnt/media/p0-v3/image-acquisition-receipts/signed-x11-two-elf-two-copyright-member-readback-qmember-b97a1634/result.json"))).jsonObject
            .getValue("members").jsonArray.map { it.jsonObject }.filter { it.getValue("role").jsonPrimitive.content!="packagedAlias" }
            .associateBy { it.getValue("imagePath").jsonPrimitive.content }
        for((path,digest) in added) {
            val row=rows.getValue(path).jsonObject
            val member=signed.getValue(path)
            assertEquals(digest,row.getValue("sha256").jsonPrimitive.content)
            assertEquals(digest,member.getValue("sha256").jsonPrimitive.content)
            assertEquals("distribution-package",row.getValue("origin").jsonPrimitive.content)
            assertEquals(member.getValue("packageArchiveSha256").jsonPrimitive.content,
                row.getValue("sourceSha256").jsonPrimitive.content)
            assertEquals(member.getValue("bytes").jsonPrimitive.long,
                row.getValue("size").jsonPrimitive.long)
        }
        // Source validation hashes every staged byte and enumerates every COPY tree,
        // including retained executables, ELF ABI, AVD evidence and these two notices.
        QualificationClientBaseMaterialization.validateStagedContext(context)
    }
}
