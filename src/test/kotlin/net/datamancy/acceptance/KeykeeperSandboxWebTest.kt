package net.datamancy.acceptance

import com.microsoft.playwright.Playwright
import com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import java.net.URI
import java.util.UUID
import kotlin.test.assertEquals

/** Black-box component journey; a loopback test Bao and test identities must be started separately.
 * This is NOT a real-domain/SSO/restore journey and cannot count toward the 2/2 gate.
 */
@Tag("sandbox-web")
class KeykeeperSandboxWebTest {
    private fun required(key: String): String = System.getenv(key)?.takeIf(String::isNotBlank)
        ?: error("Sandbox prerequisite missing: $key")

    @Test fun `human shares a fake value with an agent then revokes it in the web vault`() {
        check(System.getProperty("p0v3.acceptance.liveOptIn") == "true" &&
            System.getProperty("p0v3.acceptance.liveContext") == "sandbox-web") {
            "Live sandbox test requires p0v3.acceptance.liveOptIn=true and p0v3.acceptance.liveContext=sandbox-web"
        }
        val base = URI(required("KEYKEEPER_SANDBOX_URL"))
        require(base.scheme == "http" && base.host in setOf("127.0.0.1", "localhost", "::1") &&
            base.rawUserInfo == null && base.rawQuery == null && base.rawFragment == null && base.path in setOf("", "/")) {
            "Only a disposable loopback Keykeeper test instance is allowed"
        }
        val ownerToken = required("KEYKEEPER_SANDBOX_OWNER_TOKEN")
        val agentToken = required("KEYKEEPER_SANDBOX_AGENT_TOKEN")
        val issuer = required("KEYKEEPER_SANDBOX_ISSUER")
        val agentSubject = required("KEYKEEPER_SANDBOX_AGENT_SUBJECT")
        val fakeValue = "test-only-${UUID.randomUUID()}"
        Playwright.create().use { playwright ->
            playwright.chromium().launch().use { browser ->
                val owner = browser.newPage()
                owner.navigate(base.toString())
                owner.locator("#token").fill(ownerToken)
                owner.locator("#connect").click()
                assertThat(owner.locator("#status")).hasText("Done")
                owner.locator("#newValue").fill(fakeValue)
                val created = owner.waitForResponse({ it.url().endsWith("/api/items") && it.request().method() == "POST" },
                    { owner.locator("#create").click() })
                assertEquals(200, created.status())
                val id = Json.parseToJsonElement(created.text()).jsonObject.getValue("id").jsonPrimitive.content
                assertThat(owner.locator("#items option[value='$id']")).hasCount(1)
                owner.locator("#items").selectOption(id)
                val read = owner.waitForResponse({ it.url().endsWith("/api/items/$id") && it.request().method() == "GET" },
                    { owner.locator("#read").click() })
                assertEquals(200, read.status())
                assertThat(owner.locator("#value")).hasText(fakeValue)

                owner.locator("#issuer").fill(issuer)
                owner.locator("#subject").fill(agentSubject)
                owner.locator("#kind").selectOption("AGENT")
                val shared = owner.waitForResponse({ it.url().endsWith("/api/items/$id/share") },
                    { owner.locator("#share").click() })
                assertEquals(200, shared.status())

                val agent = browser.newPage()
                agent.navigate(base.toString())
                agent.locator("#token").fill(agentToken)
                agent.locator("#connect").click()
                assertThat(agent.locator("#items option[value='$id']")).hasCount(1)
                agent.locator("#items").selectOption(id)
                agent.locator("#read").click()
                assertThat(agent.locator("#value")).hasText(fakeValue)

                val revoked = owner.waitForResponse({ it.url().endsWith("/api/items/$id/revoke") },
                    { owner.locator("#revoke").click() })
                assertEquals(200, revoked.status())
                agent.locator("#token").fill(agentToken)
                agent.locator("#connect").click() // Refresh as the agent after revocation.
                assertThat(agent.locator("#items option[value='$id']")).hasCount(0)
            }
        }
    }
}
