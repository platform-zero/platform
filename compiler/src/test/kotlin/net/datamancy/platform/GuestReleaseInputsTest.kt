package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GuestReleaseInputsTest {
    private fun selected() = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        .jsonObject.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }.associateWith { ref ->
            GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
        }

    @Test fun `release payloads belong to the selected owner and do not materialize site state`() {
        val assets = selected().flatMap { (ref, graph) ->
            val current = GuestReleaseInputs.forFragment(ref, graph)
            assertEquals(current, GuestReleaseInputs.forFragment(ref, graph))
            assertTrue(current.keys.all { file -> graph.inputs.any { it.owner == graph.product && it.name == file } })
            current.entries.map { it.key to it.value }
        }.toMap()
        assertTrue(assets.keys.none { it.endsWith(".pem") || it.endsWith(".token") })
        for (file in listOf("identity-runtime.env", "caddy.json", "grafana-runtime.env", "forgejo-runtime.ini",
                "fixture-terms.md", "valkey.acl", "mastodon-rss-tokens.json", "finance-subjectboundary.php",
                "finance-importersubjects.php", "finance-initialize-policy.php", "finance-native-api.caddyfile")) {
            assertFalse(file in assets, "site-owned $file shipped")
        }
        assertTrue(setOf("alertmanager.yml", "loki.yml", "config.alloy", "ntfy-config.yml").none { it in assets })
        assertEquals(Files.readString(Path.of("graph/resources/fragments/v3/prometheus/r3/prometheus.yml")), assets["prometheus.yml"])
        assertContains(assets.getValue("grafana-vm.json"), "p0_container_cpu_seconds_total")
        assertEquals(Files.readString(Path.of("graph/resources/fragments/v3/firefly-iii/r5/manualfilepolicy.php")), assets["finance-manualfilepolicy.php"])
        for (file in listOf("seafile-process-init.py", "erp-process-init.py", "onlyoffice-process-init.py"))
            assertEquals(Files.readString(Path.of("compiler/src/main/resources/runtime/process-init.py")), assets[file])
    }

    @Test fun `fresh-env uses the existing Grafana config and carries no site values`() {
        val f = GuestReleaseInputs.privateEnvironmentTemplates("v3/grafana/r3").getValue("grafana-runtime.env")
        val marker = "{{P0_NEW_HEX32}}"
        assertEquals(3, f.split(marker).size)
        assertEquals(CanonicalLocalServiceInputs.grafanaEnvironment("password-A", "key-B"),
            f.replaceFirst(marker, "password-A").replaceFirst(marker, "key-B"))
        assertContains(f, "GF_AUTH_ANONYMOUS_ENABLED=false")
        assertTrue(GuestReleaseInputs.privateEnvironmentTemplates("v3/grafana/r1").isEmpty())
    }
}
