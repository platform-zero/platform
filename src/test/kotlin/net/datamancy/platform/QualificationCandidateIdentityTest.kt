package net.datamancy.platform

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

/** Source-only tests: no controller process, artifact publication, build, or native device. */
class QualificationCandidateIdentityTest {
    private val a = "a".repeat(64)
    private val b = "b".repeat(64)
    private val c = "c".repeat(64)
    private val d = "d".repeat(64)
    private val e = "e".repeat(64)

    @Test fun `issuer emits acceptance canonical nine-field JSON and hash, not a five-field projection`() {
        val issued = QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, e)
        val serialized = """{"implementationSha256":"$a","artifactsSha256":"$b","configurationSha256":"$c","acceptanceSha256":"$d","sitePolicySha256":"$e","qualificationScope":"LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE","temporaryCredentialPolicy":"AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED","independentOffsiteCustodyVerified":false,"offsiteCustodyStatus":"DEFERRED_UNVERIFIED"}"""
        assertEquals(serialized, issued.candidate.toString())
        assertEquals(ReleaseLocks.sha256(serialized.encodeToByteArray()), issued.sha256)
        assertEquals(NativeRestoredJourneys.canonicalCandidateSha256(issued.candidate), issued.sha256)
        assertNotEquals(ReleaseLocks.sha256(Json.parseToJsonElement(serialized).jsonObject
            .filterKeys { it.endsWith("Sha256") }.toString().encodeToByteArray()), issued.sha256)
    }

    @Test fun `each selected closure changes the same frozen identity`() {
        val original = QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, e)
        val changes = listOf(
            QualificationCandidateIdentity.canonicalCandidate(e, b, c, d, e),
            QualificationCandidateIdentity.canonicalCandidate(a, e, c, d, e),
            QualificationCandidateIdentity.canonicalCandidate(a, b, e, d, e),
            QualificationCandidateIdentity.canonicalCandidate(a, b, c, e, e),
            QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, a),
        )
        changes.forEach { assertNotEquals(original.sha256, it.sha256) }
        assertEquals(5, changes.map { it.sha256 }.toSet().size)
        assertEquals(original, QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, e))
    }

    @Test fun `canonicalizer refuses malformed digests and cannot promote offsite or credential policy`() {
        for (bad in listOf("label-platform", "A".repeat(64), "a".repeat(63), "0".repeat(65))) {
            assertFailsWith<IllegalArgumentException> {
                QualificationCandidateIdentity.canonicalCandidate(bad, b, c, d, e)
            }
        }
        val issued = QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, e)
        assertEquals(JsonPrimitive(false), issued.candidate.getValue("independentOffsiteCustodyVerified"))
        assertEquals(JsonPrimitive("DEFERRED_UNVERIFIED"), issued.candidate.getValue("offsiteCustodyStatus"))
        assertEquals(JsonPrimitive("AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED"),
            issued.candidate.getValue("temporaryCredentialPolicy"))
        assertEquals(9, issued.candidate.size)
    }

    @Test fun `definition closure includes exact declared case metadata and refuses foreign or unsafe names`() {
        val manifest = """{"schemaVersion":2,"cases":[{"runner":"scripts/qualified-runner.py","adapter":"runners/adapter.py","runnerFiles":["cases/official-clients.json","cases/android-apps.json"]}]}"""
        val selected = sortedMapOf("cases/android-apps.json" to a, "cases/official-clients.json" to b,
            "runners/adapter.py" to c, "scripts/qualified-runner.py" to d)
        fun verify(text: String, hashes: Map<String, String>) = QualificationCandidateIdentity
            .selectedDefinitionSources(text.encodeToByteArray(), JsonObject(hashes.mapValues { JsonPrimitive(it.value) }))
        assertEquals(selected, verify(manifest, selected))
        for (foreign in listOf(selected - "cases/android-apps.json", selected + ("cases/extra.json" to e),
                selected + ("cases/android-apps.json" to "bad"), selected.toList().reversed().toMap())) {
            assertFailsWith<IllegalArgumentException> { verify(manifest, foreign) }
        }
        for (unsafe in listOf("cases/../android-apps.json", "cases/./android-apps.json", "/cases/android-apps.json",
                "foreign/android-apps.json", "cases/a/b/c/d/e/f/g/android-apps.json")) {
            assertFailsWith<IllegalArgumentException> {
                verify(manifest.replace("cases/android-apps.json", unsafe),
                    ((selected - "cases/android-apps.json") + (unsafe to a)).toSortedMap())
            }
        }
    }

    @Test fun `accurate incomplete definition is an engineering identity but not qualification readiness`() {
        val reported = """{"schemaVersion":1,"definitionSha256":"$d","coverageGapCount":2,"coverageGaps":["missing phase INSTALL","missing phase RESTORE"],"qualificationEvidenceProduced":false}"""
        val gaps = QualificationCandidateIdentity.preflightGaps(1, reported, d)
        assertEquals(listOf("missing phase INSTALL", "missing phase RESTORE"), gaps)
        val engineering = QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, e)
            .copy(coverageGaps = gaps)
        assertEquals(9, engineering.candidate.size)
        assertEquals(JsonPrimitive(d), engineering.candidate.getValue("acceptanceSha256"))
        assertEquals(QualificationCandidateIdentity.canonicalCandidate(a, b, c, d, e).sha256, engineering.sha256)
        assertEquals(false, engineering.coverageGaps.isEmpty()) // BEGIN independently requires zero gaps.
        val readyDefinition = """{"schemaVersion":1,"definitionSha256":"$d","coverageGapCount":0,"coverageGaps":[],"qualificationEvidenceProduced":false}"""
        assertEquals(emptyList(), QualificationCandidateIdentity.preflightGaps(0, readyDefinition, d))
        assertNotEquals(gaps, QualificationCandidateIdentity.preflightGaps(0, readyDefinition, d))
    }

    @Test fun `missing or foreign preflight digest and non-coverage failures remain refused`() {
        fun result(digest: String, count: Int, gaps: String, evidence: Boolean = false) =
            """{"schemaVersion":1,"definitionSha256":$digest,"coverageGapCount":$count,"coverageGaps":$gaps,"qualificationEvidenceProduced":$evidence}"""
        val genuine = result("\"$d\"", 1, "[\"missing phase\"]")
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(2, genuine, d) }
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(1, result("null", 1, "[\"missing phase\"]"), d) }
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(1, result("\"$e\"", 1, "[\"missing phase\"]"), d) }
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(1, result("\"$d\"", 2, "[\"missing phase\"]"), d) }
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(1, result("\"$d\"", 0, "[]"), d) }
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(0, genuine, d) }
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.preflightGaps(1, result("\"$d\"", 1, "[\"missing phase\"]", true), d) }
    }

    @Test fun `arbitrary artifacts path cannot masquerade as an immutable published closure`() {
        val selection = QualificationCandidateSelection(
            artifacts = ActivationInput("/tmp/platform.json", a),
            acquiredImages = ActivationInput("/tmp/images.json", b),
            products = ActivationInput("/tmp/products.json", c),
            manifest = ActivationInput("/tmp/manifest.json", d),
            definition = ActivationInput("/tmp/definition-v2.json", e),
            sitePolicy = ActivationInput("/tmp/policy.json", a),
        )
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.issue(selection) }
        val foreign = IssuedQualificationCandidate(JsonObject(mapOf("implementationSha256" to JsonPrimitive(a))), a)
        assertFailsWith<IllegalArgumentException> { QualificationCandidateIdentity.verify(selection, foreign) }
    }
}
