package net.datamancy.acceptance

import com.microsoft.playwright.Playwright
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Live ingress diagnostic only; never a qualification journey or a default unit test. */
@Tag("real-domain")
class RealDomainIngressTest {
    @Test fun `Cloudflare route reaches a working v3 origin`() {
        val origin = "https://datamancy.net/"
        Playwright.create().use { playwright ->
            playwright.chromium().launch().use { browser ->
                val page = browser.newPage()
                val response = page.navigate(origin)
                assertNotNull(response, "The domain must return a real page response")
                assertTrue(response.status() in 200..399,
                    "The real domain must reach v3, not an edge/origin error: HTTP ${response.status()}")
            }
        }
    }
}
