package net.datamancy.platform

import org.junit.jupiter.api.Assertions.assertEquals
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class QualificationMatrixActorTest {
    private val owner = "00000000-0000-4000-8000-000000000001"
    private val reader = "00000000-0000-4000-8000-000000000002"
    private val ownerUpstream = "00000000-0000-4000-8000-000000000003"
    private val readerUpstream = "00000000-0000-4000-8000-000000000004"
    private val issuer = QualificationMatrixActor.fixedProviderUuid()
    private fun rows(firstIssuer: String = issuer, readerSubject: String = reader,
        extra: String = "") = "owner\t$ownerUpstream\t$owner\t$firstIssuer\tf\n" +
        "reader\t$readerUpstream\t$readerSubject\t$issuer\tf\n" + extra

    @Test fun `RESTORE compares verified current target head not historical original manifest`() {
        val originalManifest="a".repeat(64)
        val targetManifest="b".repeat(64)
        val candidate="c".repeat(64)
        val controller="d".repeat(64)
        val source="q-111111111111"
        val target="q-222222222222"
        val invocation="case-11111111-1111-1111-1111-111111111111"
        val head=MatrixAcknowledgedHead(MatrixOriginalPrincipal.ORIGINAL_OWNER,invocation,
            source,target,"e".repeat(64),targetManifest,candidate,controller,
            MatrixHeadState.VERIFIED_NO_ROTATIONS,0,0,0,null,
            "f".repeat(64),"f".repeat(64),"f".repeat(64),null)
        val original=MatrixOriginalSession(MatrixOriginalPrincipal.ORIGINAL_OWNER,invocation,
            source,target,"e".repeat(64),originalManifest,candidate,controller,
            "!OriginalRoom1234:matrix.datamancy.net","@user:matrix.datamancy.net",
            owner,ownerUpstream,"DEVICE0001","0".repeat(64),"1".repeat(64),
            ActivationInput("/synthetic/owner","2".repeat(64)),
            ActivationInput("/synthetic/refresh","3".repeat(64)),head)
        assertEquals(false, original.selectedManifestSha256==targetManifest)
        assertEquals(true,QualificationMatrixActor.currentTargetManifest(original,head,targetManifest))
        assertEquals(false,QualificationMatrixActor.currentTargetManifest(original,head,originalManifest))
        assertEquals(false,QualificationMatrixActor.currentTargetManifest(original,
            head.copy(controllerDistributionSha256="0".repeat(64)),targetManifest))
    }
    @Test fun `exact two selected native MAS links only`() {
        val readback = QualificationMatrixActor.parseMasLinks(rows())
        assertEquals(setOf("owner", "reader"), readback.keys)
        assertEquals(reader, readback.getValue("reader").jsonObject.getValue("nativeSubject").jsonPrimitive.content)
    }

    @Test fun `rejects changed provider duplicated principal and extra row`() {
        for (bad in listOf(rows(firstIssuer = "00000000-0000-4000-8000-000000000099"),
            rows(extra = "third\t$owner\t$reader\t$issuer\tf\n"),
            rows(readerSubject = owner), rows().replace("reader\t", "owner\t"),
            rows().replace("\tf\n", "\tt\n"), rows().replace(owner, "not-a-uuid"))) {
            assertThrows(IllegalArgumentException::class.java) { QualificationMatrixActor.parseMasLinks(bad) }
        }
    }
}
