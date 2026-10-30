package net.datamancy.acceptance

import com.microsoft.playwright.Playwright
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Diagnostic only: this does not count toward any of the 89 service journeys. */
@Tag("real-domain")
class RealDomainIngressTest {
    @Test fun `Cloudflare route reaches a working v3 origin`() {
        Playwright.create().use { playwright ->
            playwright.chromium().launch().use { browser ->
                val page = browser.newPage()
                val response = page.navigate("https://datamancy.net/")
                assertNotNull(response, "The domain must return a real page response")
                assertTrue(response.status() in 200..399,
                    "The real domain must reach v3, not an edge/origin error: HTTP ${response.status()}")
            }
        }
    }
}
