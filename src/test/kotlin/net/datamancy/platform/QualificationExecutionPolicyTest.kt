package net.datamancy.platform

import kotlin.test.*

class QualificationExecutionPolicyTest {
    private val policy = QualificationExecutionPolicy
    private fun definition(id: String, surface: String = "HEADLESS", variant: String = "NATIVE") =
        """{"serviceId":"$id","surface":"$surface","variant":"$variant","journey":"workflow","runner":"scripts/qualified-runner.py","adapter":"runners/$id-native.py"}"""
    private fun manifest(vararg rows: String) = """{"schemaVersion":2,"cases":[${rows.joinToString(",")}]}""".encodeToByteArray()

    @Test fun `only exact selected native definitions pick an execution mode`() {
        for ((id, mode) in mapOf("opensearch" to QualificationExecutionMode.HOST_NATIVE,
            "node-exporter" to QualificationExecutionMode.HOST_NATIVE, "loki" to QualificationExecutionMode.HOST_NATIVE_WITH_DENIAL_PROBE,
            "alloy" to QualificationExecutionMode.HOST_NATIVE_WITH_DENIAL_PROBE, "seafile" to QualificationExecutionMode.QCLIENT_RUNNER,
            "grafana" to QualificationExecutionMode.QCLIENT_RUNNER, "mastodon" to QualificationExecutionMode.QCLIENT_RUNNER)) {
            val row = definition(id)
            assertEquals(mode, policy.select(manifest(row), id, "HEADLESS", "NATIVE", "workflow"))
            assertFails { policy.select(manifest(row, row), id, "HEADLESS", "NATIVE", "workflow") }
            assertFails { policy.select(manifest(row), id, "HEADLESS", "NATIVE", "other") }
            for ((surface, variant) in listOf("OTHER" to "NATIVE", "HEADLESS" to "OTHER")) {
                val foreign = manifest(definition(id, surface, variant))
                assertFails { policy.recordedMode(foreign, id, surface, variant, "workflow") }
                assertFails { policy.select(foreign, id, surface, variant, "workflow") }
            }
        }
        assertFails { policy.select(manifest(definition("unknown")), "unknown", "HEADLESS", "NATIVE", "workflow") }
    }

    @Test fun `consumers without an independent evidence source cannot launch`() {
        for (id in listOf("keykeeper", "human-agent-authorization", "keycloak", "identity-onboarding", "huly", "jupyterhub", "jupyter-notebook", "onlyoffice")) {
            assertFails { policy.select(manifest(definition(id)), id, "HEADLESS", "NATIVE", "workflow") }
        }
    }

    @Test fun `native predecessor and restore custody remain mandatory`() {
        for (id in listOf("worklane", "tuios")) {
            assertTrue(policy.managedSourceLaneRequired(id, "HEADLESS", "NATIVE", "workflow", "RESTORE"))
            assertFalse(policy.managedSourceLaneRequired(id, "HEADLESS", "NATIVE", "workflow", "INSTALL"))
            assertFalse(policy.managedSourceLaneRequired(id, "OTHER", "NATIVE", "workflow", "RESTORE"))
            assertFalse(policy.managedSourceLaneRequired(id, "HEADLESS", "NATIVE", "other", "RESTORE"))
            assertEquals(QualificationExecutionPolicy.Predecessor("pi", "HEADLESS", "NATIVE", emptySet()),
                policy.predecessor(id, "HEADLESS", "NATIVE"))
        }
        assertEquals(QualificationExecutionPolicy.Predecessor("alloy", "HEADLESS", "NATIVE", setOf(
            "alloySourceOracleFile", "alloySourceOracleSha256", "alloySourceObservationFile", "alloySourceObservationSha256")),
            policy.predecessor("loki", "HEADLESS", "NATIVE"))
        assertEquals(null, policy.predecessor("seafile", "HEADLESS", "NATIVE"))
    }
}
