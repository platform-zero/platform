package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class SeafileProviderInputsTest {
    private val inputs = SeafileRuntime.guestSiteInputs("files.p0.home.arpa", "office.p0.home.arpa") {
        "{{p0:hex:$it}}"
    }

    @Test fun `native server and Go fileserver enable verified MariaDB TLS with their INI keys`() {
        val database = inputs.getValue("seafile-seafile.conf").substringAfter("[database]\n")
            .lineSequence().filter(String::isNotBlank).associate { it.substringBefore('=') to it.substringAfter('=') }
        assertEquals(mapOf("use_ssl" to "true", "skip_verify" to "false",
            "ca_path" to "/run/secrets/mariadb-ca.pem"), database)
        val settings = inputs.getValue("seafile-seahub-settings.py")
        assertContains(settings, "'ssl':{'ca':'/run/secrets/mariadb-ca.pem'},'ssl_mode':'VERIFY_IDENTITY'")
        assertContains(settings, "'USER':'seafile_runtime'")
        assertFalse("mariadb-seafile-migration" in settings)
        assertContains(inputs.getValue("seafile-schema.py"), "ssl_verify_cert=True,ssl_verify_identity=True")
    }

    @Test fun `Office middleware uses PYTHONPATH without corrupting Seafile's config directory`() {
        val env = inputs.getValue("seafile-app.env").lineSequence().filter(String::isNotBlank)
            .associate { it.substringBefore('=') to it.substringAfter('=') }
        assertEquals("/state/conf", env.getValue("SEAFILE_CENTRAL_CONF_DIR"))
        assertEquals(listOf("/state/conf", "/run/secrets"), env.getValue("PYTHONPATH").split(':').takeLast(2))
        assertContains(inputs.getValue("seafile-seahub-settings.py"), "office_callback_guard.OfficeCallbackGuard")
    }

    @Test fun `Seahub rate cache uses the scoped Valkey grant while Constance keeps SQL as authority`() {
        val settings = inputs.getValue("seafile-seahub-settings.py")
        assertContains(settings, "'username':os.environ['REDIS_USERNAME']")
        assertContains(settings, "'KEY_PREFIX':os.environ['CACHE_KEY_PREFIX']")
        assertContains(settings, "CONSTANCE_DATABASE_CACHE_BACKEND=None")
        assertContains(inputs.getValue("seafile-app.env"), "REDIS_USERNAME=seafile\nCACHE_KEY_PREFIX=app:seafile:\n")
        assertFalse("REDIS_" in inputs.getValue("seafile-migration.env"))
    }
}
