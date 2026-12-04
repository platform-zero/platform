package net.datamancy.acceptance

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class QualificationExecutionPolicyTest {
    private fun selected(service: String, surface: Surface = Surface.HEADLESS,
        variant: CaseVariant = CaseVariant.NATIVE) = FunctionalCase(service, surface, "fixture",
        "scripts/qualified-runner.py", assertions = setOf("original"), journey = "workflow",
        variant = variant, adapter = "runners/${service}-native.py")
    @Test fun `fixed mode ignores context and never routes private native to a second client`() {
        assertEquals(QualificationMode.HOST_NATIVE, QualificationExecutionPolicy.mode(selected("opensearch")))
        assertEquals(QualificationMode.HOST_NATIVE, QualificationExecutionPolicy.mode(selected("crowdsec")))
        assertEquals(QualificationMode.HOST_NATIVE, QualificationExecutionPolicy.mode(selected("node-exporter")))
        for (probe in listOf("alloy", "loki"))
            assertEquals(QualificationMode.HOST_NATIVE_WITH_DENIAL_PROBE, QualificationExecutionPolicy.mode(selected(probe)))
        assertEquals(QualificationMode.HOST_NATIVE, QualificationExecutionPolicy.mode(selected("onlyoffice")))
        for (public in listOf("mastodon", "sogo", "seafile", "homeassistant", "jellyfin",
            "qbittorrent", "searxng", "grafana", "prometheus", "alertmanager"))
            assertEquals(QualificationMode.QCLIENT_RUNNER, QualificationExecutionPolicy.mode(selected(public)), public)
        for ((surface, variant) in listOf(Surface.WEB to CaseVariant.BROWSER, Surface.ANDROID to CaseVariant.API34,
            Surface.ANDROID to CaseVariant.API36)) assertFailsWith<IllegalArgumentException> {
            QualificationExecutionPolicy.mode(selected("seafile", surface, variant))
        }
        assertFailsWith<Exception> { QualificationExecutionPolicy.mode(selected("unknown")) }
        assertFailsWith<Exception> { QualificationExecutionPolicy.mode(selected("opensearch", Surface.HEADLESS, CaseVariant.API34)) }
    }
    @Test fun `native consumers cannot run without their original browser predecessor`() {
        for (service in listOf("keycloak", "identity-onboarding", "onlyoffice", "huly", "jupyterhub", "jupyter-notebook")) {
            val native = selected(service)
            assertEquals(Surface.WEB, requireNotNull(QualificationExecutionPolicy.predecessor(native)).surface)
            assertFailsWith<IllegalArgumentException> { QualificationExecutionPolicy.order(listOf(native)) }
        }
    }
    @Test fun `managed cases require completed Pi predecessor without projecting Pi inputs`() {
        val pi = selected("pi")
        for (service in listOf("worklane", "tuios")) {
            val consumer = selected(service)
            val edge = requireNotNull(QualificationExecutionPolicy.predecessor(consumer))
            assertEquals("pi", edge.service)
            assertEquals(Surface.HEADLESS, edge.surface)
            assertEquals(CaseVariant.NATIVE, edge.variant)
            assertTrue(edge.installFields.isEmpty() && edge.restoreOriginalFields.isEmpty())
            assertEquals(listOf(pi, consumer), QualificationExecutionPolicy.order(listOf(consumer, pi)))
            assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(consumer)) }
        }
    }
    @Test fun `Loki requires exactly one completed Alloy case`() {
        val loki = selected("loki")
        val alloy = selected("alloy")
        assertEquals(listOf(alloy, loki), QualificationExecutionPolicy.order(listOf(loki, alloy)))
        assertFailsWith<IllegalArgumentException> { QualificationExecutionPolicy.order(listOf(loki)) }
        assertFailsWith<IllegalArgumentException> { QualificationExecutionPolicy.order(listOf(alloy, alloy)) }
    }
}
