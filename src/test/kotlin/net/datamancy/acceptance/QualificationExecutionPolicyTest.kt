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
        assertEquals(QualificationMode.QCLIENT_RUNNER, QualificationExecutionPolicy.mode(
            selected("grafana", Surface.WEB, CaseVariant.BROWSER)))
        assertEquals(QualificationMode.QCLIENT_RUNNER, QualificationExecutionPolicy.mode(
            selected("element", Surface.ANDROID, CaseVariant.API34)))
        assertFailsWith<Exception> { QualificationExecutionPolicy.mode(selected("unknown")) }
        assertFailsWith<Exception> { QualificationExecutionPolicy.mode(selected("opensearch", Surface.HEADLESS, CaseVariant.API34)) }
    }
    @Test fun `original identity browser first-use must precede native token consumer`() {
        for (service in listOf("keycloak", "identity-onboarding")) {
            val browser = selected(service, Surface.WEB, CaseVariant.BROWSER)
            val native = selected(service)
            val edge = requireNotNull(QualificationExecutionPolicy.predecessor(native))
            val four = setOf("browserSourceOracleFile", "browserSourceOracleSha256",
                "browserSourceObservationFile", "browserSourceObservationSha256")
            assertEquals(four,edge.installFields)
            assertEquals(four,edge.restoreOriginalFields)
            if (service == "identity-onboarding") {
                val keycloak = selected("keycloak", Surface.WEB, CaseVariant.BROWSER)
                val prior = requireNotNull(QualificationExecutionPolicy.predecessor(browser))
                assertEquals("keycloak",prior.service)
                assertEquals(four,prior.installFields)
                val keycloakNative = selected("keycloak")
                val ordered = QualificationExecutionPolicy.order(listOf(native,browser,keycloak,keycloakNative))
                assertEquals(4,ordered.size)
                kotlin.test.assertTrue(ordered.indexOf(keycloak) < ordered.indexOf(browser))
                kotlin.test.assertTrue(ordered.indexOf(keycloak) < ordered.indexOf(keycloakNative))
                kotlin.test.assertTrue(ordered.indexOf(browser) < ordered.indexOf(native))
                kotlin.test.assertTrue(ordered.indexOf(keycloakNative) < ordered.indexOf(native))
                assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(native,browser,keycloak)) }
                assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(native,browser,keycloakNative)) }
            } else assertEquals(listOf(browser,native),
                QualificationExecutionPolicy.order(listOf(native,browser)))
            assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(native)) }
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
    @Test fun `ntfy GROUP login is in its own WEB case after original Keycloak first use`() {
        val keycloak = selected("keycloak",Surface.WEB,CaseVariant.BROWSER)
        val ntfy = selected("ntfy",Surface.WEB,CaseVariant.BROWSER)
        val edge = requireNotNull(QualificationExecutionPolicy.predecessor(ntfy))
        assertEquals("keycloak",edge.service)
        assertEquals(Surface.WEB,edge.surface)
        assertEquals(CaseVariant.BROWSER,edge.variant)
        assertTrue(edge.installFields.isEmpty() && edge.restoreOriginalFields.isEmpty())
        assertEquals(listOf(keycloak,ntfy),QualificationExecutionPolicy.order(listOf(ntfy,keycloak)))
        assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(ntfy)) }
    }
    @Test fun `actual adapter source reads determine complete ordered predecessor edges`() {
        val officeWeb = selected("onlyoffice", Surface.WEB, CaseVariant.BROWSER)
        val officeNative = selected("onlyoffice")
        val seafileNative = selected("seafile")
        val seafileWeb = selected("seafile", Surface.WEB, CaseVariant.BROWSER)
        val seafileAndroid34 = selected("seafile", Surface.ANDROID, CaseVariant.API34)
        val seafileAndroid36 = selected("seafile", Surface.ANDROID, CaseVariant.API36)
        val officeAndroid = selected("onlyoffice", Surface.ANDROID, CaseVariant.API34)
        val mastodonNative = selected("mastodon")
        val mastodonWeb = selected("mastodon", Surface.WEB, CaseVariant.BROWSER)
        val homeNative = selected("homeassistant")
        val homeWeb = selected("homeassistant", Surface.WEB, CaseVariant.BROWSER)
        val jellyNative = selected("jellyfin")
        val jellyAndroid = selected("jellyfin", Surface.ANDROID, CaseVariant.API36)
        val hulyWeb = selected("huly", Surface.WEB, CaseVariant.BROWSER)
        val hulyNative = selected("huly")
        val hubWeb = selected("jupyterhub", Surface.WEB, CaseVariant.BROWSER)
        val hubNative = selected("jupyterhub")
        val notebookNative = selected("jupyter-notebook")
        val notebookWeb = selected("jupyter-notebook",Surface.WEB,CaseVariant.BROWSER)
        val loki = selected("loki")
        val alloy = selected("alloy")
        val grafanaWeb = selected("grafana", Surface.WEB, CaseVariant.BROWSER)
        val grafanaNative = selected("grafana")
        val homeBrowserNative = listOf("alertmanager", "prometheus", "qbittorrent").map { selected(it) }
        val homeBrowserWeb = homeBrowserNative.map { selected(it.serviceId, Surface.WEB, CaseVariant.BROWSER) }
        val ordered = QualificationExecutionPolicy.order(listOf(officeNative, officeWeb, officeAndroid, seafileWeb,
            seafileAndroid34, seafileAndroid36, seafileNative, mastodonWeb, mastodonNative,
            homeWeb, homeNative, jellyAndroid, jellyNative, hulyNative, hulyWeb, hubNative, notebookNative, notebookWeb, hubWeb, loki, alloy,
            grafanaWeb, grafanaNative) + homeBrowserWeb + homeBrowserNative)
        for ((source, consumer) in listOf(officeWeb to officeNative, officeWeb to officeAndroid,
            mastodonNative to mastodonWeb, homeNative to homeWeb, jellyNative to jellyAndroid,
            seafileNative to seafileWeb,
            seafileNative to seafileAndroid34, seafileNative to seafileAndroid36, hulyWeb to hulyNative, hubWeb to hubNative, hubWeb to notebookNative, hubWeb to notebookWeb,
            alloy to loki, grafanaNative to grafanaWeb) + homeBrowserNative.zip(homeBrowserWeb))
            assertTrue(ordered.indexOf(source) < ordered.indexOf(consumer), "$source -> $consumer")
        for (consumer in listOf(hubNative,notebookNative,notebookWeb)) {
            val edge = requireNotNull(QualificationExecutionPolicy.predecessor(consumer))
            assertEquals(setOf("hubBrowserSourceOracleFile","hubBrowserSourceOracleSha256",
                "hubBrowserSourceObservationFile","hubBrowserSourceObservationSha256"),edge.installFields)
            assertEquals(edge.installFields,edge.restoreOriginalFields)
        }
        // Office WEB's original Seafile document is produced inside its own browser journey.
        assertEquals(listOf(officeWeb), QualificationExecutionPolicy.order(listOf(officeWeb)))
        for (consumer in listOf(officeNative, officeAndroid, mastodonWeb, homeWeb, jellyAndroid,
            seafileWeb, seafileAndroid34, seafileAndroid36,
            hulyNative, hubNative, notebookNative, notebookWeb, loki, grafanaWeb) + homeBrowserWeb)
            assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(consumer)) }
        for (webCase in homeBrowserWeb) {
            val edge = requireNotNull(QualificationExecutionPolicy.predecessor(webCase))
            assertEquals(setOf("sourceNativeOracleFile", "sourceNativeOracleSha256",
                "sourceNativeObservationFile", "sourceNativeObservationSha256"), edge.installFields)
            assertEquals(edge.installFields,edge.restoreOriginalFields)
        }
        assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(alloy, alloy)) }
        assertFailsWith<Exception> { QualificationExecutionPolicy.order(listOf(officeWeb,
            officeWeb.copy(journey = "second"))) } // Distinct evidence key, same selector is ambiguous.
    }
}
