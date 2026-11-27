package net.datamancy.platform

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFails

/** Pure forged bundles and pins: no retained disk, sudo, generator or native read. */
class AbandonedPreparationLineageRetainedTest {
    private val controller="a".repeat(64)
    private val target="q-083e9b7d2a64"
    private val member=GenerationMember("$target-v2")
    private val source=FragmentAssemblyFixture.plan().specs.single().let { spec ->
        spec.copy(name=member.name,fragmentBinding=RuntimeFragmentBinding("fixture","fixture",emptyMap(),controller,1000,1000))
    }
    private val lineage=AbandonedPreparationLineage("q-5962a9fda75b",
        ActivationInput("/fixtures/original-terminal.json","b".repeat(64)),
        ActivationInput("/fixtures/original-census.json","c".repeat(64)),
        "d".repeat(64),"e".repeat(64))
    private val bundle=GenerationBundle(GenerationRequest(id=target,candidateSha256=controller,
        members=listOf(member),diskReservationMiB=4096,releaseCandidateSha256=controller,
        abandonedPreparation=lineage),listOf(GenerationPin(member,"f".repeat(64),emptyMap(),
        "1".repeat(64),source)),1024)
    private fun bound(value:GenerationBundle=bundle,proof:AbandonedPreparationLineage=lineage,
        generation:String=target) = AbandonedPreparationLineages.retainedIdentity(value,proof,generation)

    @Test fun `retained shape binds entire sealed request identity and typed predecessor reference`() {
        val bytes=Json.encodeToString(bundle).toByteArray()
        val sha=ReleaseLocks.sha256(bytes)
        assertTrue(AbandonedPreparationLineages.sealedBytes(bytes,bundle,sha))
        assertFalse(AbandonedPreparationLineages.sealedBytes(bytes,bundle,"0".repeat(64)))
        assertFalse(AbandonedPreparationLineages.sealedBytes(bytes,bundle.copy(memoryReservationMiB=1025),sha))
        assertFalse(AbandonedPreparationLineages.sealedBytes(bytes+byteArrayOf(0),bundle,sha))
        assertTrue(bound())
        assertFalse(bound(generation="q-74ba90c9136d"))
        assertFalse(bound(value=bundle.copy(memoryReservationMiB=1025).copy(
            request=bundle.request.copy(id="q-74ba90c9136d"))))
        assertFalse(bound(value=bundle.copy(request=bundle.request.copy(candidateSha256="2".repeat(64)))))
        assertFalse(bound(value=bundle.copy(request=bundle.request.copy(releaseCandidateSha256="2".repeat(64)))))
        assertFalse(bound(value=bundle.copy(members=listOf(bundle.members.single().copy(
            spec=source.copy(fragmentBinding=source.fragmentBinding!!.copy(controllerSha256="2".repeat(64))))))))
        assertFalse(bound(value=bundle.copy(members=listOf(bundle.members.single().copy(
            member=member.copy(name="foreign"))))))
        assertFalse(bound(proof=lineage.copy(terminal=lineage.terminal.copy(sha256="2".repeat(64)))))
        assertFalse(bound(proof=lineage.copy(correctedOwnershipSourceSha256="2".repeat(64))))
        assertFalse(bound(proof=lineage.copy(priorGeneration="q-deadbeefdead")))
        assertFalse(bound(proof=lineage.copy(correctedOwnershipSourceSha256="not-a-digest"),
            value=bundle.copy(request=bundle.request.copy(abandonedPreparation=
                lineage.copy(correctedOwnershipSourceSha256="not-a-digest")))))
    }
    @Test fun `fresh request cannot use a historical corrected-source pin`() {
        assertFails { AbandonedPreparationLineages.inspect("q-eddce4f578b1",controller,lineage) }
        // Even an otherwise plausible synthetic bundle cannot be a retained
        // instance: the ORIGINAL immutable bundle SHA + typed terminal are required.
        assertFails { AbandonedPreparationLineages.inspectRetained(
            bundle.copy(request=bundle.request.copy(id="q-eeeeeeeeeeee")),lineage) }
    }
}
