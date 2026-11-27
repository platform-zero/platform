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
        check(System.getProperty("p0v3.acceptance.liveOptIn") == "true" &&
            System.getProperty("p0v3.acceptance.liveContext") == "real-domain") {
            "Live ingress test requires p0v3.acceptance.liveOptIn=true and p0v3.acceptance.liveContext=real-domain"
        }
        val origin = System.getProperty("p0v3.acceptance.realWebOrigin") ?: ""
        check(origin == "https://datamancy.net/") {
            "Live ingress test requires p0v3.acceptance.realWebOrigin=https://datamancy.net/ (exact diagnostic target)"
        }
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
