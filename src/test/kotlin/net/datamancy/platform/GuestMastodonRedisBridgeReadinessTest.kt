package net.datamancy.platform

import kotlin.test.*

class GuestMastodonRedisBridgeReadinessTest {
    private val fragment = requireNotNull(javaClass.getResourceAsStream("/fragments/v3/mastodon/r5/fragment.yaml"))
        .use { GraphFragment.lint(it.readAllBytes()) }

    @Test fun `guest probe preserves the pinned native daemon shape and rejects a different shape`() {
        val manifest = "sha256:054c7c4ce1d27b6d8540b26e29884566dad9edaa1d181d1e6d2db2d7f472faa9"
        val image = AcquiredImage("erpnext", "oci-archive", "erpnext.oci", "localhost/erpnext@$manifest",
            "4f81a4ebc448bd8a33890190146b5fe84b24ab5d9ad191793ec83f5e4ca0b78e", emptyList(), manifest, "amd64", "linux")
        val declaration = fragment.processes.single { it.id == "mastodon-redis-bridge" }
        val original = declaration.bind(image, fragment.install.dependencies.getValue(declaration.id))
        val projected = GuestMastodonRedisBridgeReadiness.project(original)
        assertEquals(original, projected.copy(readiness = original.readiness))
        assertEquals(listOf(requireNotNull(original.entrypoint)) + original.command.dropLast(1) +
            listOf("--check-ready", original.command.last()), projected.readiness)
        for (unreviewed in listOf(original.copy(userId = 0), original.copy(readiness = emptyList()),
            declaration.bind(image, fragment.restore.dependencies.getValue(declaration.id)))) {
            assertFailsWith<IllegalArgumentException> { GuestMastodonRedisBridgeReadiness.project(unreviewed) }
        }
    }

    @Test fun `guest Rails supplies the native SSL mode and scoped Sidekiq identity`() {
        val files = GuestSocialSiteInputs.forSelection(listOf(fragment))
        for (name in listOf("mastodon.env", "mastodon-migrate.env")) {
            val lines = files.getValue(name).lines()
            assertEquals(listOf("DB_SSLMODE=verify-full"), lines.filter { it.startsWith("DB_SSLMODE=") })
            assertEquals(listOf("DYNO=p0v3-mastodon-${GuestCoreSiteInputs.MASTODON_GENERATION}"),
                lines.filter { it.startsWith("DYNO=") })
        }
    }
}
