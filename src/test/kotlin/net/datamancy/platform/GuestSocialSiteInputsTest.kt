package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.*

class GuestSocialSiteInputsTest {
    private fun fragment(ref: String): GraphFragment =
        requireNotNull(javaClass.getResourceAsStream("/fragments/$ref/fragment.yaml"))
            .use { GraphFragment.lint(it.readAllBytes()) }

    private fun env(text: String) = text.lineSequence().filter { it.isNotEmpty() }
        .associate { it.substringBefore('=') to it.substringAfter('=') }

    @Test fun `off-guest rendering uses only declared inputs and leaves native outputs alone`() {
        val mastodon = fragment("v3/mastodon/r5")
        val publisher = fragment("v3/mastodon-rss-publisher/r1")
        val chosen = listOf(mastodon, publisher)
        val files = GuestSocialSiteInputs.forSelection(chosen)
        assertEquals(setOf("mastodon-db-admin.env", "mastodon.env", "mastodon-migrate.env", "mastodon-streaming.env",
            "mastodon-nginx.conf", "mastodon-fresh-users.rb", "rss-accounts.json", "rss-bootstrap.rb", "mastodon-rss-config.json"), files.keys)
        val issuer = files.getValue("rss-bootstrap.rb")
        assertTrue("Account.find_local('rss_observer')" in issuer && "Follow.create!" in issuer)
        assertTrue("scopes: 'read:accounts', expires_in: nil" in issuer && "'publicationEnabled' => false" in issuer)
        assertFalse("mastodon-rss-tokens.json" in files)
        assertEquals(files, GuestSocialSiteInputs.forSelection(chosen.reversed()))
        assertEquals(files - setOf("rss-bootstrap.rb", "mastodon-rss-config.json"), GuestSocialSiteInputs.forSelection(listOf(mastodon)))
        assertTrue(GuestSocialSiteInputs.forSelection(listOf(fragment("v3/mastodon/r4"))).isEmpty())
        assertFailsWith<IllegalArgumentException> { GuestSocialSiteInputs.forSelection(listOf(mastodon, mastodon)) }
        assertFailsWith<IllegalArgumentException> {
            GuestSocialSiteInputs.forSelection(listOf(mastodon.copy(inputs = mastodon.inputs.filterNot { it.name == "rss-accounts.json" })))
        }
        val nginx = files.getValue("mastodon-nginx.conf")
        assertContains(nginx, "server_name social.p0.home.arpa;")
        assertContains(nginx, "proxy_set_header Host \$mastodon_host;")
        assertEquals(listOf(
            "default \$http_host;",
            "\"~^GET:social:8443:/api/v1/accounts/verify_credentials\$\" social.p0.home.arpa;"
        ), nginx.substringAfter("map \"\$request_method:\$http_host:\$request_uri\" \$mastodon_host {")
            .substringBefore('}').lineSequence().map(String::trim).filter(String::isNotEmpty).toList())
        assertContains(MastodonRuntime.nginxConfig(), "proxy_set_header Host \$http_host;")
        assertFalse("\$mastodon_host" in MastodonRuntime.nginxConfig())
        val catalog = Json.parseToJsonElement(files.getValue("rss-accounts.json")).jsonArray
        assertEquals(47, catalog.size)
        assertEquals(RssPacks.load().map { it.feed.account }, catalog.map { it.jsonObject.getValue("account").jsonPrimitive.content })
        assertTrue(catalog.all { it.jsonObject.keys == setOf("account", "feedId", "pack", "displayName", "source", "url") })
    }

    @Test fun `no publisher means no issuer job ledger or dangling dependency`() {
        val m = fragment("v3/mastodon/r5")
        val publisher = fragment("v3/mastodon-rss-publisher/r1")
        val original = listOf(m, publisher)
        assertSame(original, GuestSocialSiteInputs.wire(original))
        val wired = GuestSocialSiteInputs.wire(listOf(m)).single()
        assertEquals(m.restore, wired.restore)
        assertEquals(m.install.processes - "mastodon-rss-feature", wired.install.processes)
        assertEquals(listOf("mastodon-fresh-users"), wired.install.dependencies.getValue("mastodon-db-finalize"))
        assertTrue(wired.inputs.none { it.name.startsWith("rss-") })
        assertTrue(GuestSiteRender.plan(listOf(wired)).none { it.name.startsWith("rss-") })
    }

    @Test fun `streaming uses the scoped DB role and authenticates to the front of the bridge`() {
        val files = GuestSocialSiteInputs.forSelection(listOf(fragment("v3/mastodon/r5")))
        val admin = env(files.getValue("mastodon-db-admin.env"))
        assertEquals(mapOf("PGPASSWORD" to "{{p0:hex:postgres-admin}}",
            "MASTODON_MIGRATION_PASSWORD" to "{{p0:hex:mastodon-db-migration}}",
            "MASTODON_RUNTIME_PASSWORD" to "{{p0:hex:mastodon-db-runtime}}"), admin)
        val stream = env(files.getValue("mastodon-streaming.env"))
        assertEquals("mastodon", stream.getValue("DB_NAME"))
        assertEquals("mastodon_runtime", stream.getValue("DB_USER"))
        assertEquals(admin.getValue("MASTODON_RUNTIME_PASSWORD"), stream.getValue("DB_PASS"))
        assertEquals("verify-full", stream.getValue("PGSSLMODE"))
        assertEquals("/run/secrets/postgres-ca.pem", stream.getValue("PGSSLROOTCERT"))
        assertEquals(stream.getValue("PGSSLROOTCERT"), stream.getValue("NODE_EXTRA_CA_CERTS"))
        assertEquals("mastodon-redis-bridge", stream.getValue("REDIS_HOST"))
        assertEquals("mastodon", stream.getValue("REDIS_USER"))
        assertEquals("{{p0:hex:valkey-mastodon-front}}", stream.getValue("REDIS_PASSWORD"))
        assertTrue(admin.values.none { it == stream.getValue("REDIS_PASSWORD") })
    }

    @Test fun `Rails runtime and migration share site crypto but use distinct database roles`() {
        val files = GuestSocialSiteInputs.forSelection(listOf(fragment("v3/mastodon/r5")))
        val runtime = env(files.getValue("mastodon.env"))
        val migration = env(files.getValue("mastodon-migrate.env"))
        val admin = env(files.getValue("mastodon-db-admin.env"))
        val stream = env(files.getValue("mastodon-streaming.env"))
        assertEquals(runtime + mapOf("DB_USER" to "mastodon_migration",
            "DB_PASS" to admin.getValue("MASTODON_MIGRATION_PASSWORD"),
            "P0V3_GENERATION" to GuestCoreSiteInputs.MASTODON_GENERATION), migration)
        assertFalse("P0V3_GENERATION" in runtime)
        for (key in listOf("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASS", "REDIS_HOST", "REDIS_PORT",
            "REDIS_USER", "REDIS_PASSWORD", "PGSSLMODE", "PGSSLROOTCERT")) {
            assertEquals(stream.getValue(key), runtime.getValue(key), key)
        }
        val expectedRails = mapOf(
            "RAILS_ENV" to "production", "LOCAL_DOMAIN" to "social.p0.home.arpa", "WEB_DOMAIN" to "social.p0.home.arpa",
            "STREAMING_API_BASE_URL" to "wss://social.p0.home.arpa", "LIMITED_FEDERATION_MODE" to "true",
            "AUTHORIZED_FETCH" to "true", "VAPID_PRIVATE_KEY" to "{{p0:vapid-private:mastodon}}",
            "VAPID_PUBLIC_KEY" to "{{p0:vapid-public:mastodon}}", "SMTP_SERVER" to "127.0.0.1", "SMTP_PORT" to "9",
            "SMTP_FROM_ADDRESS" to "fixture@localhost.invalid", "EMAIL_DOMAIN_ALLOWLIST" to "localhost.invalid")
        assertEquals(expectedRails, runtime.filterKeys { it in expectedRails })
        val secretKeys = listOf("SECRET_KEY_BASE", "ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY",
            "ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY", "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT")
        val slots = secretKeys.map(runtime::getValue) + admin.values + stream.getValue("REDIS_PASSWORD")
        assertEquals(8, slots.toSet().size)
        assertTrue(slots.all { it.matches(Regex("\\{\\{p0:hex:[a-z][a-z0-9-]+}}")) })
        assertTrue("rss-bootstrap.rb" !in files)
        assertTrue(files.filterKeys { it.endsWith(".env") }.values.none { "mastodon-owner-password" in it })
    }

    @Test fun `Mastodon commissioning is one scoped native owner job separate from RSS`() {
        val mastodon = fragment("v3/mastodon/r5")
        val job = mastodon.processes.single { it.id == "mastodon-fresh-users" }
        assertTrue(job.oneShot)
        assertEquals("/run/secrets/mastodon-fresh-users.rb", job.command.last())
        val render = GuestSiteRender.plan(listOf(mastodon)).single { it.name == "mastodon-fresh-users.rb" }
        assertEquals("991:991", render.owner)
        assertEquals("0400", render.mode)
        assertEquals(FragmentInputPurpose.BOOTSTRAP, render.purpose)
        val script = render.text
        assertContains(script, "'{{p0:policy:owner-login}}'")
        assertContains(script, "'{{p0:policy:owner-email}}'")
        assertContains(script, "'{{p0:hex:mastodon-owner-password}}'")
        assertContains(script, "login.tr('-', '_')")
        assertContains(script, "!username.start_with?('rss_')")
        assertContains(script, "Account.find_local(username) || User.exists?")
        assertContains(script, "Setting.registrations_mode == 'none'")
        assertContains(script, "user.save!(context: :p0_commission_owner)")
        assertContains(script, "native.role.everyone? && native.functional? && native.valid_password?(password)")
        assertFalse("agreement:" in script || "puts" in script || "Mastodon::CLI" in script)
    }

    @Test fun `Sidekiq heartbeat expects just the selected worker version`() {
        val manifest = "sha256:645998ff36f073dae35ac876816897bb3e0c2b4af5341a0e94a91a67be31dae0"
        val ref = "ghcr.io/mastodon/mastodon@$manifest"
        val image = AcquiredImage("mastodon", "upstream", ref, ref,
            "d19245006a8797489a87d2b8f6170d2eab751876da765499a751cbfe1a2f0755", emptyList(), manifest, "amd64", "linux")
        assertTrue(MastodonRedisBridgeSource.isRefreshed(image))
        assertFalse(MastodonRedisBridgeSource.isRefreshed(image.copy(imageId = "0".repeat(64))))
        assertFalse(MastodonRedisBridgeSource.isRefreshed(image.copy(architecture = "arm64")))
        val worker = RuntimeProcess("sidekiq", ref, image.imageId, 991, entrypoint = "/usr/bin/tini",
            command = listOf("--", "/usr/local/bundle/bin/bundle", "exec", "sidekiq", "-c", "2"),
            readiness = listOf("/bin/sh", "-ec", "test -f /opt/mastodon/tmp/sidekiq-ready"))
        val before = GuestMastodonSidekiqReadiness.project(worker, false).readiness.last()
        val refreshed = GuestMastodonSidekiqReadiness.project(worker, true).readiness.last()
        assertEquals(2, Regex("sidekiq 8\\.1\\.6 ").findAll(before).count())
        assertEquals(before.replace("sidekiq 8.1.6 ", "sidekiq 8.1.8 "), refreshed)
        assertContains(refreshed, "timestamp >= marker.mtime.to_f && age >= 0 && age <= 25")
    }

    @Test fun `native publisher has exactly the disabled schema and no selection or ledger`() {
        val files = GuestSocialSiteInputs.forSelection(listOf(fragment("v3/mastodon-rss-publisher/r1")))
        assertEquals(mapOf("mastodon-rss-config.json" to
            """{"schemaVersion":1,"origin":"https://social:8443","mode":"disabled","feeds":[]}""" + "\n"), files)
    }
}
