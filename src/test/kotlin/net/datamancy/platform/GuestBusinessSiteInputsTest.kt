package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GuestBusinessSiteInputsTest {
    private val refs = listOf("v3/firefly-iii/r5", "v3/bookstack/r4", "v3/erpnext/r1")
    private val issuer = "https://auth.p0.home.arpa/realms/p0v3"
    private fun load(ref: String) = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
    private fun outputs() = GuestBusinessSiteInputs.forSelection(refs.map(::load))

    @Test fun `business templates are deterministic selected site inputs only`() {
        val fragments = refs.map(::load)
        val actual = outputs()
        assertEquals(actual, GuestBusinessSiteInputs.forSelection(fragments.reversed()))
        assertEquals(emptyMap(), GuestBusinessSiteInputs.forSelection(emptyList()))
        assertEquals(emptyMap(), GuestBusinessSiteInputs.forSelection(listOf(load("v3/firefly-iii/r4"))))
        assertFailsWith<IllegalArgumentException> { GuestBusinessSiteInputs.forSelection(fragments + fragments.first()) }
        for ((ref, owner) in refs.zip(fragments)) {
            val site = GuestBusinessSiteInputs.forSelection(listOf(owner))
            assertTrue(site.isNotEmpty())
            assertTrue(site.keys.all { file -> owner.inputs.any { it.name == file && it.owner == owner.product } })
            assertTrue(site.keys.intersect(GuestReleaseInputs.forFragment(ref, owner).keys).isEmpty())
        }
        val marker = Regex("\\{\\{p0:(hex|b64|b64url|uuid):[a-z][a-z0-9-]*}}")
        assertTrue(actual.keys.none { it.endsWith(".pem") })
        for ((file, text) in actual) {
            assertFalse("datamancy.net" in text, file)
            assertFalse("{{" in text.replace(marker, ""), file)
        }
    }

    @Test fun `finance keeps app database permissions distinct and private browser and importer policy aligned`() {
        val site = outputs()
        val origin = "https://firefly.p0.home.arpa"
        val importer = "https://firefly-importer.p0.home.arpa"
        val admin = site.getValue("firefly-db-admin.env")
        assertContains(admin, "PGPASSWORD={{p0:hex:postgres-admin}}\n")
        assertContains(admin, "PGSSLROOTCERT=/run/secrets/postgres-ca.pem\n")
        val postgres = GuestDatabaseInputs.forSelection(listOf(load("v2/postgres/r1"), load(refs.first())))
        assertEquals("POSTGRES_PASSWORD={{p0:hex:postgres-admin}}\n", postgres.getValue("postgres-bootstrap.env"))
        assertContains(postgres.getValue("postgres-hba.conf"), "hostssl firefly firefly_runtime,firefly_migration ")
        for (role in listOf("runtime", "migration")) {
            val app = site.getValue("firefly-$role.env")
            assertContains(app, "DB_USERNAME=firefly_$role\nDB_PASSWORD={{p0:hex:firefly-$role}}\n")
            assertContains(admin, "FIREFLY_${role.uppercase()}_PASSWORD={{p0:hex:firefly-$role}}\n")
            assertContains(app, "APP_KEY=base64:{{p0:b64:firefly-app-key}}=\n")
            assertContains(app, "APP_URL=$origin\n")
            assertContains(app, "PGSSLMODE=verify-full\n")
            assertContains(app, "AUTHENTICATION_GUARD_HEADER=HTTP_X_FORWARDED_USER\n")
            assertFalse("postgres-admin" in app)
        }
        for ((service, browser) in listOf("firefly" to origin, "firefly-importer" to importer)) {
            val sso = site.getValue("$service-sso.env")
            assertContains(sso, "OAUTH2_PROXY_OIDC_ISSUER_URL=$issuer\n")
            assertContains(sso, "OAUTH2_PROXY_REDIRECT_URL=$browser/oauth2/callback\n")
            assertContains(sso, "OAUTH2_PROXY_CLIENT_SECRET={{p0:hex:oidc-$service}}\n")
            assertContains(sso, "OAUTH2_PROXY_COOKIE_SECRET={{p0:b64url:oidc-$service-cookie}}\n")
            assertContains(sso, "OAUTH2_PROXY_SKIP_AUTH_STRIP_HEADERS=false\n")
            assertContains(sso, "OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256\n")
        }
        val env = site.getValue("firefly-importer.env")
        assertContains(env, "APP_URL=$importer\n")
        assertContains(env, "FIREFLY_III_URL=$origin\n")
        assertContains(env, "FIREFLY_III_CLIENT_ID={{p0:uuid:firefly-passport-client}}\n")
        assertContains(site.getValue("firefly-users.php"), "\$client->redirect_uris = ['$importer/callback'];")
        assertContains(env, "FIREFLY_III_ACCESS_TOKEN=\nCAN_POST_AUTOIMPORT=false\nCAN_POST_FILES=false\n")
        assertContains(env, "P0_GUEST_IMPORTER_GENERATION_SEED={{p0:hex:firefly-importer-generation}}\n")
        val init = site.getValue("finance-initialize-policy.php")
        assertContains(init, "P0_GUEST_IMPORTER_GENERATION_SEED")
        assertContains(init, "RestoreAccessReset::plan")
        assertContains(init, "config('importer.url') !== '$origin'")
        assertContains(site.getValue("finance-importersubjects.php"), "\$issuer !== '$issuer'")
        assertContains(site.getValue("finance-subjectboundary.php"), "\$issuer !== '$issuer'")
        assertContains(site.getValue("finance-subjectboundary.php"), "http://firefly-native-api:8081/api/v1/about/user")
        assertContains(site.getValue("finance-native-api.caddyfile"), "header_up X-Forwarded-Host firefly.p0.home.arpa")
        assertContains(site.getValue("finance-native-api.caddyfile"), "request_header -Cookie")
    }

    @Test fun `office templates match provider grants and omit actor or generation approvals`() {
        val site = outputs()
        val books = site.getValue("bookstack-runtime.env")
        assertContains(books, "DB_USERNAME=bookstack_runtime\nDB_PASSWORD={{p0:hex:mariadb-bookstack}}\n")
        assertContains(books, "OIDC_CLIENT_SECRET={{p0:hex:oidc-bookstack}}\nOIDC_ISSUER=$issuer\n")
        assertContains(site.getValue("bookstack-fpm.conf"), "openssl.cafile] = /run/secrets/identity-ca.pem\n")
        assertContains(site.getValue("erp-maria-client.cnf"), "user=p0_erp\npassword={{p0:hex:mariadb-erp-migration}}\n")
        assertContains(site.getValue("erp-maria-client.cnf"), "ssl-verify-server-cert\n")
        val maria = GuestDatabaseInputs.forSelection(listOf(load("v3/mariadb/r2")))
        assertContains(maria.getValue("mariadb-bookstack-grants.env"),
            "BOOKSTACK_RUNTIME_PASSWORD={{p0:hex:mariadb-bookstack}}\n")
        assertContains(maria.getValue("mariadb-erp-grants.env"), "ERP_MIGRATION_PASSWORD={{p0:hex:mariadb-erp-migration}}\n")
        assertContains(site.getValue("erp-bridge.env"), "ERP_PROVIDER_PASSWORD={{p0:hex:valkey-erp}}\n")
        assertContains(site.getValue("erp-common-site.json"), "redis://erp-app:{{p0:hex:erp-bridge-client}}@erp-redis-bridge:6379/0")
        assertContains(site.getValue("erp-bridge.env"), "ERP_CLIENT_PASSWORD={{p0:hex:erp-bridge-client}}\n")
        assertContains(site.getValue("erp-nginx.conf"), "server_name erp.p0.home.arpa;")
        assertEquals(ErpNextRuntime.releaseNativeSiteSource(), site.getValue("erp-native-site-install.py"))
        for (file in listOf("firefly-onboarding.env", "bookstack-migration.env", "bookstack-admin.php", "bookstack-api.php",
            "erp-site-bootstrap.env", "erp-maria-cutover.env", "mariadb-bookstack-grants.env", "mariadb-erp-grants.env")) {
            assertFalse(file in site, file)
        }
    }
}
