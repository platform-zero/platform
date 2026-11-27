package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertFails
import kotlin.test.assertEquals
import kotlinx.serialization.json.*

/** Pure custody-shape checks; not a MAS issuer ACK, encrypted import or native journey. */
class QualificationMatrixOriginalCustodyTest {
    private val a = "a".repeat(64)
    private val b = "b".repeat(64)
    private val c = "c".repeat(64)
    private val invocation = "case-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private fun zero(role: MatrixOriginalPrincipal = MatrixOriginalPrincipal.ORIGINAL_OWNER) = MatrixAcknowledgedHead(
        role, invocation, "q-aaaaaaaaaaaa", "q-aaaaaaaaaaaa", a, b, c, a,
        MatrixHeadState.VERIFIED_NO_ROTATIONS, 0, 0, 0, null, a, a, b, null)
    private fun check(head: MatrixAcknowledgedHead) = QualificationMatrixOriginalCustody.requireHeadShape(head, b)
    @Test fun explicitZeroIsRequired() {
        check(zero())
        check(zero(MatrixOriginalPrincipal.ORIGINAL_READER))
        assertFails { check(zero().copy(lastResultSha256 = a)) }
        assertFails { check(zero().copy(latestRefreshSha256 = a)) }
        assertFails { check(zero().copy(globalSequence = 1)) }
        assertFails { check(zero().copy(state = MatrixHeadState.ACKNOWLEDGED_ENTRY)) }
    }
    @Test fun exactFullNineCandidatePolicyIsRequired() {
        val candidate = buildJsonObject {
            for (field in listOf("implementationSha256", "artifactsSha256", "configurationSha256",
                "acceptanceSha256", "sitePolicySha256")) put(field, a)
            put("qualificationScope", "LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE")
            put("temporaryCredentialPolicy", "AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED")
            put("independentOffsiteCustodyVerified", false)
            put("offsiteCustodyStatus", "DEFERRED_UNVERIFIED")
        }
        val sha = NativeRestoredJourneys.canonicalCandidateSha256(candidate)
        assertEquals(64, sha.length)
        assertFails { NativeRestoredJourneys.canonicalCandidateSha256(
            JsonObject(candidate - "offsiteCustodyStatus")) }
        assertFails { NativeRestoredJourneys.canonicalCandidateSha256(
            JsonObject(candidate + ("independentOffsiteCustodyVerified" to JsonPrimitive(true)))) }
        assertFails { NativeRestoredJourneys.canonicalCandidateSha256(
            JsonObject(candidate + ("sitePolicySha256" to JsonPrimitive("not-a-digest")))) }
    }
    @Test fun acknowledgedEntryNeedsActorAndResult() {
        val acknowledged = zero().copy(state = MatrixHeadState.ACKNOWLEDGED_ENTRY,
            globalSequence = 1, lastActor = MatrixSessionUse.LiveKitCase(invocation),
            latestAccessSha256 = c, latestRefreshSha256 = c, lastResultSha256 = b)
        check(acknowledged)
        assertFails { check(acknowledged.copy(lastResultSha256 = null)) }
        assertFails { check(acknowledged.copy(lastActor = null)) }
        assertFails { check(acknowledged.copy(globalSequence = 129)) }
        assertFails { check(acknowledged.copy(sourceBundleSha256 = "foreign")) }
        assertFails { check(acknowledged.copy(principal = MatrixOriginalPrincipal.ORIGINAL_READER,
            androidActiveStep = 1)) }
    }
}
