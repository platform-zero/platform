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

class GuestAppSiteInputsTest {
    private fun selection(profile: String = "full") = Json.parseToJsonElement(
        Files.readString(Path.of("release/p0-canonical-$profile.json")))
        .jsonObject.getValue("fragments").jsonArray.associate { ref ->
            val path = ref.jsonPrimitive.content
            path to GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$path/fragment.yaml")))
        }

    @Test fun `templates cover both purposes in the current selection without replacing sourced inputs`() {
        val full = selection()
        assertEquals(36, full.size)
        val fragments = full.values.toList()
        val result = GuestAppSiteInputs.forSelection(fragments)
        assertEquals(result, GuestAppSiteInputs.forSelection(fragments.reversed()))
        assertTrue(GuestAppSiteInputs.forSelection(selection("pair").values.toList()).isEmpty())
        val apps = setOf("jupyterhub", "jupyter-notebook", "seafile", "onlyoffice")
        val static = full.flatMap { (ref, fragment) -> GuestReleaseInputs.forFragment(ref, fragment).keys +
            GuestReleaseInputs.privateEnvironmentTemplates(ref).keys }.toSet()
        val owned = fragments.filter { it.product in apps }.flatMap { f -> f.inputs.filter { it.owner == f.product } }
        val unresolved = owned.filterNot { it.name.endsWith(".pem") || it.name in static }
        assertEquals(unresolved.map { it.name }.toSet(), result.keys)
        assertEquals(FragmentInputPurpose.entries.toSet(), owned.filter { it.name in result }.map { it.purpose }.toSet())
        val slot = Regex("\\{\\{p0:(?:hex:[a-z][a-z0-9]*(?:-[a-z0-9]+)*|policy:owner-email)}}")
        for ((name, text) in result) {
            assertFalse("{{p0:" in text.replace(slot, ""), name)
            assertFalse(Regex("[a-f0-9]{64}|\\.datamancy\\.net|localhost\\.invalid|-----BEGIN ").containsMatchIn(text), name)
        }
        assertEquals(mapOf("jupyter-notebook-notebook.env" to
            "HOME=/home/jovyan\nP0V3_NOTEBOOK_TOKEN={{p0:hex:jupyter-notebook-token}}\n"),
            GuestAppSiteInputs.forSelection(fragments.filter { it.product == "jupyter-notebook" }))
    }

    @Test fun `Huly uses native bootstrap and the same service credentials at runtime`() {
        val fragment = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/v3/huly/r1/fragment.yaml")))
        val inputs = GuestAppSiteInputs.forSelection(listOf(fragment))
        assertEquals(HulyRuntime.canonicalRedpandaYaml(), inputs.getValue("huly-redpanda.yaml"))
        val account = inputs.getValue("huly-account.env")
        for ((daemon, port) in listOf("huly-cockroach" to 8080, "huly-elastic" to 9200)) {
            val before = fragment.processes.single { it.id == daemon }.readiness
            val after = HulyRuntime.guestProbe(daemon, before).last()
            assertContains(after, "--cacert "); assertContains(after, "https://$daemon:$port/")
        }
        assertContains(account, "DISABLE_SIGNUP=true\n")
        assertContains(account, "QUEUE_CONFIG=127.0.0.1:9092\n")
        assertContains(account, "HULY_KAFKA_BRIDGE=v2\n")
        assertContains(account, "@huly-cockroach:26257/huly?sslmode=verify-full")
        assertContains(inputs.getValue("huly-database.sql"), "PASSWORD '{{p0:hex:huly-db}}'")
        assertContains(inputs.getValue("huly-kvs.env"), "{{p0:hex:huly-db}}@127.0.0.1:26257")
        assertContains(inputs.getValue("huly-objects.env"), "MINIO_ROOT_PASSWORD={{p0:hex:huly-objects}}")
        assertContains(inputs.getValue("huly-front.env"), "secretKey={{p0:hex:huly-objects}}")
        val es = Json.parseToJsonElement(inputs.getValue("huly-search-bootstrap.json")).jsonObject
        assertContains(inputs.getValue("huly-elastic-bootstrap.env"), "ES_BOOTSTRAP_PASSWORD=${es.getValue("bootstrap").jsonPrimitive.content}\n")
        assertContains(inputs.getValue("huly-fulltext.env"), ":${es.getValue("application").jsonPrimitive.content}@huly-elastic:9200")
        assertContains(inputs.getValue("huly-huly-search-init.js"), "hostname: 'huly-elastic'")
        assertContains(inputs.getValue("huly-caddyfile"), "not header Origin https://work.p0.home.arpa")
        val bootstrap = inputs.getValue("huly-huly-bootstrap.js")
        assertEquals("[]\n", inputs["huly-bootstrap-users.json"])
        assertContains(bootstrap, "method: 'getRegionInfo'")
        assertContains(bootstrap, "DISABLE_SIGNUP: 'true'")
        assertContains(bootstrap, "Native bootstrap shutdown failed")
        assertFalse("signUp" in bootstrap || "DISABLE_SIGNUP: 'false'" in bootstrap)
    }

    @Test fun `Hub assigns fixed worker endpoints but admits no human logins`() {
        val inputs = GuestAppSiteInputs.forSelection(selection().values.filter { it.product == "jupyterhub" })
        val settings = Json.parseToJsonElement(inputs.getValue("jupyterhub-hub-settings.json")).jsonObject
        assertTrue(settings.getValue("passwords").jsonObject.isEmpty())
        val workers = settings.getValue("servers").jsonObject
        assertEquals(setOf("alice", "bob"), workers.keys)
        for ((worker, payload) in workers) {
            val credentials = payload.jsonObject
            val token = credentials.getValue("serverToken").jsonPrimitive.content
            assertEquals(credentials.getValue("controlKey").jsonPrimitive.content + "\n", inputs["jupyterhub-$worker-control"])
            val env = inputs.getValue("jupyterhub-$worker.env")
            assertContains(env, "JUPYTERHUB_API_TOKEN=$token\n")
            assertContains(env, "JUPYTERHUB_API_URL=https://hub:8443/hub/api\n")
            assertContains(env, "JUPYTERHUB_SERVICE_URL=https://$worker:8888\n")
            assertContains(env, "JUPYTERHUB_OAUTH_CALLBACK_URL=/user/$worker/oauth_callback\n")
        }
        val config = inputs.getValue("jupyterhub-hub-config.py")
        assertContains(config, "c.Authenticator.allow_all = False")
        assertContains(config, "c.Authenticator.allow_existing_users = False")
        assertContains(config, "class ClosedAuthenticator(Authenticator):\n    async def authenticate(self, handler, data):\n        return None")
        assertFalse("FixtureAuthenticator" in config || "notebookGeneration" in config)
        assertContains(config, "if 'hubPeople' not in settings and 'edgeProof' not in settings:\n        return")
        assertContains(config, "c.ConfigurableHTTPProxy.command = ['configurable-http-proxy', '--change-origin']")
        assertFalse("--insecure" in config)
        val kernel = GuestStaticFederation.inputs("jupyterhub", 1).getValue("jupyterhub-notebook.py")
        assertEquals(JupyterHubRuntime.workerNotebookConfig() +
            "c.ServerApp.allow_origin = \"https://notebooks.p0.home.arpa\"\n", kernel)
        assertContains(kernel, "c.ServerApp.disable_check_xsrf = False")
        assertContains(kernel, "c.ServerApp.allow_unauthenticated_access = False")
        assertContains(config, "return 'https://' + self.user.name + ':8888'")
        assertContains(config, "':8444/' + action")
        val agent = inputs.getValue("jupyterhub-hub-agent.py")
        assertContains(agent, "socket.gethostbyname('hub-controller')")
        assertContains(agent, "Control peer denied")
        assertContains(agent, "if not self.authorized():")
    }

    @Test fun `Seafile commissions only its owner and keeps the executable independent of site policy`() {
        val seafile = selection().getValue("v3/seafile/r2")
        val inputs = GuestAppSiteInputs.forSelection(listOf(seafile))
        val job = seafile.processes.single { it.id == "seafile-users-init" }
        assertTrue(job.oneShot)
        assertEquals("/run/secrets/users.py", job.command.last())
        val owner = Json.parseToJsonElement(inputs.getValue("seafile-users.json")).jsonObject
            .mapValues { it.value.jsonPrimitive.content }
        assertEquals(mapOf("email" to "{{p0:policy:owner-email}}", "password" to "{{p0:hex:seafile-owner-password}}"), owner)
        assertTrue(inputs.filterKeys { it != "seafile-users.json" }.values.none { "seafile-owner-password" in it || "p0:policy:" in it })
        val script = inputs.getValue("seafile-users.py")
        assertFalse("{{p0:" in script)
        assertContains(script, "api.add_emailuser(email, password, 0, 1)")
        assertContains(script, "api.validate_emailuser(email, password) != 0")
        val render = GuestSiteRender.plan(listOf(seafile)).single { it.name == "seafile-users.json" }
        assertEquals("1000:1000", render.owner)
        assertEquals("0400", render.mode)
        assertEquals(FragmentInputPurpose.BOOTSTRAP, render.purpose)
    }

    @Test fun `Seafile and OnlyOffice share scoped credentials and preserve native guards`() {
        val inputs = GuestAppSiteInputs.forSelection(selection().values.filter { it.product in setOf("seafile", "onlyoffice") })
        val runtime = inputs.getValue("seafile-app.env")
        val migration = inputs.getValue("seafile-migration.env")
        assertContains(runtime, "SEAFILE_MYSQL_DB_PASSWORD={{p0:hex:mariadb-seafile}}\n")
        assertContains(runtime, "REDIS_PASSWORD={{p0:hex:valkey-seafile}}\n")
        assertContains(runtime, "REDIS_USERNAME=seafile\nCACHE_KEY_PREFIX=app:seafile:\n")
        assertContains(migration, "SEAFILE_MYSQL_DB_USER=seafile_migrate\nSEAFILE_MYSQL_DB_PASSWORD={{p0:hex:mariadb-seafile-migration}}\n")
        assertFalse("mariadb-seafile-migration" in runtime || "valkey-seafile" in migration)
        assertContains(inputs.getValue("seafile-schema.py"), "ssl_verify_cert=True,ssl_verify_identity=True")
        assertContains(inputs.getValue("seafile-schema.py"), "Existing database retained; refusing schema replay")
        val seahub = inputs.getValue("seafile-seahub-settings.py")
        val database = seahub.lines().single { it.startsWith("DATABASES=") }
        assertEquals(1, Regex("'OPTIONS':").findAll(database).count())
        assertContains(database, "'ssl':{'ca':'/run/secrets/mariadb-ca.pem'},'ssl_mode':'VERIFY_IDENTITY'")
        assertContains(seahub, "'OPTIONS':{'username':os.environ['REDIS_USERNAME']}")
        assertContains(seahub, "ONLYOFFICE_JWT_SECRET='{{p0:hex:seafile-office-jwt}}'")
        assertContains(seahub, "https://office.p0.home.arpa/web-apps/")
        val office = inputs.getValue("onlyoffice-office.json")
        assertEquals(3, Regex(Regex.escape("{{p0:hex:seafile-office-jwt}}")).findAll(office).count())
        assertContains(office, "\"rejectUnauthorized\":true")
        assertContains(office, "\"address\":\"files.p0.home.arpa\"")
        assertContains(office, "{{p0:hex:onlyoffice-storage}}")
        assertContains(inputs.getValue("onlyoffice-office-nginx.conf"), "{{p0:hex:onlyoffice-storage}}")
        val guard = inputs.getValue("seafile-office-callback-guard.py")
        assertContains(guard, "url.netloc not in ('onlyoffice-front:8443','office.p0.home.arpa')")
        assertContains(guard, "Callback body not bound to signature")
        assertContains(guard, "Wrong JWT purpose")
    }
}
