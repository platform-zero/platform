package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*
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
    private fun env(text: String) = text.lineSequence().filter { it.isNotEmpty() }
        .map { it.substringBefore('=') to it.substringAfter('=') }.toList().let { rows ->
            rows.toMap().also { assertEquals(rows.size, it.size) }
        }
    private val ownerLogin = "{{p0:policy:owner-login}}"
    private val ownerEmail = "{{p0:policy:owner-email}}"
    private val ownerSub = "{{p0:uuid:site-owner-sub}}"
    private val generation = "q-{{p0:hex12:site-generation}}"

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
        val marker = Regex("\\{\\{p0:(hex|hex12|hex32|b64|b64url|uuid|policy):[a-z][a-z0-9-]*}}")
        assertTrue(actual.keys.none { it.endsWith(".pem") })
        for ((file, text) in actual) {
            assertFalse("datamancy.net" in text, file)
            assertFalse("{{" in text.replace(marker, ""), file)
            assertFalse(listOf("owner@localhost.invalid", "outsider@localhost.invalid", "fixture@localhost.invalid").any { it in text }, file)
        }
        for (file in listOf("bookstack-admin.php", "bookstack-api.php", "firefly-users.php",
            "erp-native-site-install.py", "erp-maria-cutover.py")) {
            val source = actual.getValue(file)
            assertFalse(marker.containsMatchIn(source), file) // executable is release-owned, data comes from env
            assertFalse(Regex("outsider", RegexOption.IGNORE_CASE).containsMatchIn(source), file)
            if (file.endsWith(".php")) assertTrue(source.startsWith("<?php\n"), file)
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
        val nginx = GuestStaticApps.inputs("firefly-iii", 5).getValue("firefly-nginx.conf")
        assertEquals(1, nginx.lines().count { it.trim() == "fastcgi_param HTTPS on;" })
        assertContains(nginx.substringAfter("location = /index.php {"), "fastcgi_param HTTPS on;")
        for ((service, browser) in listOf("firefly" to origin, "firefly-importer" to importer)) {
            val sso = site.getValue("$service-sso.env")
            assertContains(sso, "OAUTH2_PROXY_OIDC_ISSUER_URL=$issuer\n")
            assertContains(sso, "OAUTH2_PROXY_REDIRECT_URL=$browser/oauth2/callback\n")
            assertContains(sso, "OAUTH2_PROXY_SCOPE=openid groups\n")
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

    @Test fun `importer config follows the inspected image and keeps only file enabled`() {
        val ref = "v3/firefly-iii/r5"
        val original = load(ref)
        val name = "finance-importer.php"
        val legacy = Files.readString(Path.of("graph/resources/fragments/$ref/importer.php"))
        fun inventory(lock: String): AcquiredInventory {
            val images = Json.parseToJsonElement(Files.readString(Path.of("release", lock))).jsonObject.getValue("images").jsonArray
            val id = images.single { it.jsonObject.getValue("product").jsonPrimitive.content == "firefly-importer" }
                .jsonObject.getValue("imageId").jsonPrimitive.content
            val image = AcquiredImage("firefly-importer", "oci-archive", "firefly-importer.oci", "", id, emptyList(), "", "amd64", "linux")
            return AcquiredInventory(1, "acquired", listOf(image))
        }
        val previous = inventory("canonical-vm-support-images.json")
        val refreshed = inventory("upstream-refresh-2026-12-11.json")
        for (mode in GuestAuthGraph.Mode.entries) {
            val guest = GuestFireflyImporterWiring.project(GuestFireflyImporterWiring.auth(original, mode))
            assertEquals(legacy, GuestReleaseInputs.forBundle(ref, guest, previous).getValue(name))
            val config = GuestReleaseInputs.forBundle(ref, guest, refreshed).getValue(name)
            // Tagged v2.3.12 config/importer.php with only the six non-file true flags disabled.
            assertEquals("49a1188c2e6c9eea458161ca2e1404a8ba14238f63a5c0c54b4556a647248c83",
                ReleaseLocks.sha256(config.encodeToByteArray()))
            assertContains(config, "'6.7.12'")
            assertEquals(1, config.lines().count { "'enabled'" in it && "true" in it })
            assertContains(config.substringAfter("'file'      => [").substringBefore("],"), "'enabled'                   => true")
        }
        assertFailsWith<IllegalArgumentException> { GuestFireflyImporterWiring.importerConfig(legacy, "0".repeat(64)) }
        assertFailsWith<IllegalArgumentException> { GuestFireflyImporterWiring.importerConfig(legacy + "\n", refreshed.images.single().imageId) }
    }

    @Test fun `importer keeps original service identity and stores generated supervision state only in tmpfs`() {
        val ref = "v3/firefly-iii/r5"
        val original = load(ref); val guest = GuestFireflyImporterWiring.project(original)
        val before = original.processes.single { it.id == "firefly-importer" }
        assertEquals(before.copy(tmpfs = listOf("/tmp", "/run"), files = before.files + RuntimeFile("finance-importer-nginx.conf", "/etc/nginx/nginx.conf")),
            guest.processes.single { it.id == before.id })
        assertEquals(original.install, guest.install); assertEquals(original.restore, guest.restore)
        val release = GuestReleaseInputs.forFragment(ref, guest)
        assertContains(release.getValue("finance-bootstrap-hook.sh"), "#!/bin/sh\n")
        assertContains(release.getValue("finance-importer-nginx.conf"), "access_log off;")
        assertContains(release.getValue("finance-bootstrap-app.php"), "set('app.key', env('APP_KEY'))")
        val site = GuestBusinessSiteInputs.forSelection(listOf(guest))
        assertContains(site.getValue("firefly-importer.env"), "S6_READ_ONLY_ROOT=1\nAPP_CONFIG_CACHE=/run/firefly-importer-config.php\n")
        assertContains(site.getValue("finance-importersubjects.php"), "!== (\$provider === 'file')")
    }

    @Test fun `importer saves retain subject checks and publish complete native job files`() {
        val ref = "v3/firefly-iii/r5"
        val original = load(ref)
        val source = Files.readString(Path.of("graph/resources/fragments/$ref/importjobrepository.php"))
        assertFailsWith<IllegalArgumentException> { GuestFireflyImporterWiring.bindJobFile(source + "\n") }
        for (mode in GuestAuthGraph.Mode.entries) {
            val guest = GuestFireflyImporterWiring.project(GuestFireflyImporterWiring.auth(original, mode))
            val rendered = GuestReleaseInputs.forFragment(ref, guest).getValue("finance-importjobrepository.php")
            assertEquals(source.substringBefore("public function saveToDisk("), rendered.substringBefore("public function saveToDisk("))
            val save = rendered.substringAfter("public function saveToDisk(").substringBefore("public function markAs(")
            assertContains(save, "ImporterSubjects::assertOwner(\$importJob->identifier);")
            assertContains(save, "GuestJobFile::save(\$disk->path(\$path), \$importJob);")
            assertFalse("\$disk->put(" in save)
            assertContains(rendered, "rename(\$temp, \$path)")
            assertContains(rendered, "fsync(\$dir)")
        }
    }

    @Test fun `office templates match provider grants and keep script and source evidence separate`() {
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
        for (file in listOf("erp-source-attestation.json", "mariadb-bookstack-grants.env", "mariadb-erp-grants.env")) {
            assertFalse(file in site, file)
        }
    }

    @Test fun `commissioned finance subject and issuer are the exact realm and proxy binding`() {
        val site = outputs()
        val realmFile = GuestIdentitySiteInputs.forSelection(listOf(load("v3/keycloak/r3")) + refs.map(::load))
            .getValue("identity-realm.json")
        val realm = Json.parseToJsonElement(realmFile).jsonObject
        val owner = realm.getValue("users").jsonArray.single().jsonObject
        assertEquals(ownerSub, owner.getValue("id").jsonPrimitive.content)
        assertEquals(ownerLogin, owner.getValue("username").jsonPrimitive.content)
        assertEquals(ownerEmail, owner.getValue("email").jsonPrimitive.content)
        val onboard = env(site.getValue("firefly-onboarding.env"))
        assertEquals(ownerSub, onboard.getValue("P0V3_OWNER_SUB"))
        assertEquals(issuer, onboard.getValue("P0V3_OWNER_ISSUER"))
        assertEquals(issuer.substringAfterLast('/'), realm.getValue("realm").jsonPrimitive.content)
        assertEquals(issuer, env(site.getValue("firefly-sso.env")).getValue("OAUTH2_PROXY_OIDC_ISSUER_URL"))
        assertEquals(ownerEmail, onboard.getValue("SITE_OWNER"))
        assertEquals(generation, onboard.getValue("P0V3_ORIGINAL_GENERATION"))
        assertEquals(env(site.getValue("firefly-importer.env")).getValue("FIREFLY_III_CLIENT_ID"),
            onboard.getValue("P0V3_IMPORTER_CLIENT_ID"))
        assertEquals(env(site.getValue("firefly-migration.env")).getValue("DB_PASSWORD"), onboard.getValue("DB_PASSWORD"))
        assertFalse(onboard.keys.any { it.contains("OWNER_PASSWORD") || it.contains("OUTSIDER") })
        val source = site.getValue("firefly-users.php")
        assertContains(source, "\$issuer !== '$issuer'")
        assertContains(source, "\$ownerEmail = \$ownerSub;")
        assertContains(source, "\$repository->count() !== 1")
        assertTrue(source.indexOf("\$repository->store(") < source.indexOf("->hasRole('owner')"))
        assertContains(source, "->hasSpecificRoleInGroup(")
        assertTrue(source.indexOf("\$client->save()") < source.indexOf("\$client->confidential()"))
        assertContains(source, "\$client->skipsAuthorization(\$owner, [])")
        assertTrue(source.indexOf("\$client->confidential()") < source.indexOf("fopen(\$receipt, 'x')"))
    }

    @Test fun `bookstack binds one oidc admin and issues a separate bounded ingress principal`() {
        val site = outputs()
        val migrate = env(site.getValue("bookstack-migration.env"))
        val provider = env(GuestDatabaseInputs.forSelection(listOf(load("v3/mariadb/r2")))
            .getValue("mariadb-bookstack-grants.env"))
        assertEquals("bookstack_migrate", migrate.getValue("DB_USERNAME"))
        assertEquals(provider.getValue("BOOKSTACK_MIGRATION_PASSWORD"), migrate.getValue("DB_PASSWORD"))
        assertEquals(issuer, migrate.getValue("OIDC_ISSUER"))
        assertEquals(ownerSub, migrate.getValue("P0V3_OWNER_SUB"))
        assertEquals(ownerLogin, migrate.getValue("P0V3_OWNER_LOGIN"))
        assertEquals(ownerEmail, migrate.getValue("P0V3_OWNER_EMAIL"))
        assertEquals(generation, migrate.getValue("P0V3_GENERATION"))
        assertEquals("p0v3-{{p0:hex32:bookstack-api-id}}", migrate.getValue("P0V3_BOOKSTACK_API_ID"))
        assertEquals("{{p0:hex:bookstack-api-secret}}", migrate.getValue("P0V3_BOOKSTACK_API_SECRET"))
        assertTrue(migrate.getValue("APP_CONFIG_CACHE").startsWith("/tmp/"))
        assertFalse(env(site.getValue("bookstack-runtime.env")).keys.any { it.startsWith("P0V3_") || it == "APP_CONFIG_CACHE" })
        assertTrue(site.values.none { "{{p0:hex:bookstack-internal}}" in it }) // edge-only credential
        val admin = site.getValue("bookstack-admin.php")
        assertTrue(admin.indexOf("\$initial->hasSystemRole('admin')") < admin.indexOf("bookstack:create-admin"))
        assertContains(admin, "\$owner->id !== \$initial->id")
        assertFalse("'--password'" in admin)
        val api = site.getValue("bookstack-api.php")
        assertContains(api, "\$db::transaction(")
        assertTrue(api.indexOf("Native commissioned owner absent") < api.indexOf("\$db::transaction("))
        assertTrue(api.indexOf("fopen(\$intent, 'x')") < api.indexOf("\$db::transaction("))
        assertContains(api, "\$apiUser->id === \$owner->id")
        assertContains(api, "\$effective !== \$names")
        assertTrue(api.indexOf("Native machine principal scope refused") < api.indexOf("fopen(\$receipt, 'x')"))
    }

    @Test fun `erp local owner uses a distinct credential and native cutover gets the identical db pair`() {
        val site = outputs()
        val install = env(site.getValue("erp-site-bootstrap.env"))
        val cutover = env(site.getValue("erp-maria-cutover.env"))
        val provider = env(GuestDatabaseInputs.forSelection(listOf(load("v3/mariadb/r2"))).getValue("mariadb-erp-grants.env"))
        for (name in listOf("ERP_MIGRATION_PASSWORD", "ERP_RUNTIME_PASSWORD")) {
            assertEquals(provider.getValue(name), install.getValue(name))
            assertEquals(provider.getValue(name), cutover.getValue(name))
        }
        assertEquals(provider.getValue("ERP_CUTOVER_PASSWORD"), cutover.getValue("ERP_CUTOVER_PASSWORD"))
        assertEquals(generation, install.getValue("ERP_GENERATION"))
        assertEquals(generation, cutover.getValue("ERP_GENERATION"))
        assertEquals(ownerLogin, install.getValue("ERP_OWNER_LOGIN"))
        assertEquals(ownerEmail, install.getValue("ERP_OWNER_EMAIL"))
        assertEquals("{{p0:hex:erp-owner-password}}", install.getValue("ERP_OWNER_PASSWORD"))
        assertEquals("{{p0:hex:erp-administrator}}", install.getValue("ERP_ADMIN_PASSWORD"))
        assertFalse("ERP_CUTOVER_PASSWORD" in install || "ERP_OWNER_PASSWORD" in cutover || "ERP_ADMIN_PASSWORD" in cutover)
        val source = site.getValue("erp-native-site-install.py")
        assertContains(source, "setup_db=False")
        assertContains(source, "--defaults-extra-file=")
        assertContains(source, "'Journal Entry': ('read', 'create', 'write', 'submit')")
        assertContains(source, "not {'System Manager', 'Accounts Manager'} & native_roles")
        assertTrue(source.indexOf("exclusive(INTENT,") < source.indexOf("new_site.callback("))
        assertTrue(source.indexOf("check_password(owner_email, owner_password)") < source.indexOf("exclusive(RECEIPT,"))
        val cutoverSource = site.getValue("erp-maria-cutover.py")
        assertContains(cutoverSource, "ALTER USER 'p0_erp'@'%%' IDENTIFIED BY %s\", (runtime,)")
        assertContains(cutoverSource, "'oldMigrationDenied': True")
    }

    @Test fun `only the disposable ERP workshop commissions an empty company before Desk admission`() {
        val site = outputs()
        assertFalse("ERP_DESK_FIXTURE" in site.getValue("erp-site-bootstrap.env"))
        assertFalse("Private Workshop" in ErpNextRuntime.releaseNativeSiteSource())
        val source = site.getValue("erp-native-site-install.py")
        val branch = source.substringAfter("\n    if visitor:\n").substringBefore("        email = visitor_email")
        assertContains(branch, "not frappe.is_setup_complete() and not frappe.db.count('Company')")
        assertContains(branch, "outcome = setup_complete(dict(company_name=company")
        assertContains(branch, "enable_telemetry=0, setup_demo=0")
        assertFalse("email=" in branch || "password=" in branch)
        assertContains(branch, "outcome == {'status':'ok'} and frappe.is_setup_complete()")
        assertContains(branch, "get_single_value('Global Defaults','default_company') == company")
        assertContains(source, "'Customer': ('read', 'create')")
        assertTrue(source.indexOf("exclusive(INTENT,") in 0 until source.indexOf("outcome = setup_complete("))
    }

    @Test fun `desk writer bootstrap admits only explicit disjoint workshop or pending operator setup`() {
        val scope = outputs()
        val bootstrap = scope.getValue("erp-site-bootstrap.env") + "ERP_OWNER_SUB=$ownerSub\n"
        val files = mapOf("erp-site-bootstrap.env" to bootstrap, "erp-oidc.json" to "{}")
        val operator = env(GuestBusinessSiteInputs.erpOperator(files).getValue("erp-site-bootstrap.env"))
        assertEquals(env(bootstrap) + ("ERP_SITE_PROFILE" to "operator-pending-setup-v1"), operator)
        for (unsafe in listOf("ERP_DESK_FIXTURE=workshop-v1", "ERP_VISITOR_SUB=$ownerSub",
                "ERP_OWNER_SUB=$ownerSub", "ERP_SITE_PROFILE=workshop-with-writer-v1")) {
            assertFailsWith<IllegalArgumentException> {
                GuestBusinessSiteInputs.erpOperator(files + ("erp-site-bootstrap.env" to "$bootstrap$unsafe\n"))
            }
        }
        val source = ErpNextRuntime.guestInputs("https://erp.p0.home.arpa", "db", "client", "provider",
            subjectSso = true, deskWriter = true).getValue("erp-native-site-install.py")
        val process = ProcessBuilder("/usr/bin/python3", "-IB", "-c", """
            import ast, sys, types
            tree = ast.parse(sys.stdin.read())
            main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
            def key(node):
                return node.targets[0].id if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) else ''
            start = next(i for i,n in enumerate(main.body) if key(n) == 'visitor')
            assert [key(n) for n in main.body[start:start+3]] == ['visitor','profile','workshop']
            select = compile(ast.Module(body=main.body[start:start+4], type_ignores=[]),'erp-choice','exec')
            def require(condition, reason):
                if not condition: raise ValueError(reason)
            pref = 'ERP_SITE_PROFILE'
            workshop = dict(ERP_DESK_FIXTURE='workshop-v1', ERP_VISITOR_LOGIN='erpvisitor',
                ERP_VISITOR_PASSWORD='synthetic', ERP_VISITOR_SUB='synthetic', ERP_CUSTOMER_WRITER_SUB='synthetic')
            owner = {pref:'operator-pending-setup-v1'}
            test = {pref:'workshop-with-writer-v1', **workshop}
            for settings in (owner, test):
                scope = dict(os=types.SimpleNamespace(environ=settings), require=require)
                exec(select,scope)
                assert scope['visitor'] == settings.get('ERP_DESK_FIXTURE')
            for settings in ({}, workshop, {pref:'bogus'}, {**owner,**workshop},
                {pref:test[pref]}, {k:v for k,v in test.items() if k!='ERP_VISITOR_SUB'},
                *({**owner, k:v} for k,v in workshop.items())):
                try: exec(select,dict(os=types.SimpleNamespace(environ=settings), require=require))
                except ValueError: pass
                else: raise AssertionError('mixed or partial ERP profile accepted')
            assert 'Operator ERP setup must remain pending until supervised first use' in ast.unparse(main)
            map_owner, = [n for n in main.body if isinstance(n, ast.If) and
                any(isinstance(x, ast.Constant) and x.value=='@p0.home.arpa' for x in ast.walk(n)) and
                isinstance(n.body[0],ast.Assign) and key(n.body[0])=='owner_email']
            alias = compile(ast.Module(body=[map_owner], type_ignores=[]),'erp-desk-address','exec')
            mailbox='caseowner@p0.invalid'
            def mapped(profile_name,visitor=None,visitor_email=None,owner_email=mailbox,refreshed=True):
                ctx=dict(assert_owner='caseowner',profile=profile_name,visitor=visitor,refreshed=refreshed,
                         owner_email=owner_email,visitor_email=visitor_email,require=require)
                exec(alias,ctx)
                return ctx['owner_email']
            assert mapped(owner[pref])=='caseowner@p0.home.arpa'
            assert mapped(test[pref],'workshop-v1','visitor@p0.home.arpa')=='caseowner@p0.home.arpa'
            assert mapped('foreign')==mailbox and mapped(owner[pref],owner_email='other@p0.invalid')=='other@p0.invalid'
            assert mapped(owner[pref],refreshed=False)==mailbox
            try: mapped(test[pref],'workshop-v1','caseowner@p0.home.arpa')
            except ValueError: pass
            else: raise AssertionError('lab owner alias overlaps another native actor')
        """.trimIndent()).redirectErrorStream(true).start()
        process.outputStream.bufferedWriter().use { it.write(source) }
        assertTrue(process.waitFor(20, TimeUnit.SECONDS))
        assertEquals(0, process.exitValue(), process.inputStream.bufferedReader().readText())
    }

    @Test fun `erp guest bootstrap scopes native assets eviction and uses the public permission ABI`() {
        val source = outputs().getValue("erp-native-site-install.py")
        val binding = source.indexOf("    bind_bootstrap_cache(refreshed)")
        assertTrue(source.indexOf("pinned_image()  # Reads only") in 0 until binding)
        assertTrue(binding in 0 until source.indexOf("new_site.callback("))
        assertFalse("bind_bootstrap_cache" in ErpNextRuntime.releaseNativeSiteSource())
        val process = ProcessBuilder("/usr/bin/python3", "-IB", "-c", """
            import ast, sys, types
            class RedisWrapper:
                def make_key(self, key, user=None, shared=False):
                    if shared: return key
                    return f'p0_erp|{key}'.encode() if user is None else (key, user)
            frappe = types.SimpleNamespace(local=types.SimpleNamespace(site='erp.private.invalid'),
                                           conf=types.SimpleNamespace(db_name='p0_erp'))
            sys.modules['frappe'] = frappe
            sys.modules['frappe.utils.redis_wrapper'] = types.SimpleNamespace(RedisWrapper=RedisWrapper)
            sys.modules['pymysql'] = types.SimpleNamespace()
            tree = ast.parse(sys.stdin.read())
            calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and
                     isinstance(n.func, ast.Attribute) and n.func.attr == 'has_permission']
            actors = [kw.value.id for call in calls for kw in call.keywords if kw.arg == 'user']
            assert len(calls) == 3 and sorted(actors) == ['email', 'owner_email', 'owner_email']
            for call in calls:
                assert {kw.arg: ast.literal_eval(kw.value) for kw in call.keywords if kw.arg != 'user'} == {'throw': False}
            namespace = {'__name__': 'erp_cache_probe'}
            exec(compile(tree, 'erp-native-site-install.py', 'exec'), namespace)
            cache = RedisWrapper()
            native = RedisWrapper.make_key
            namespace['bind_bootstrap_cache'](False)
            assert cache.make_key('assets_json', shared=True) == b'p0_erp|p0v3-bench|assets_json'
            assert cache.make_key('assets_json') == b'p0_erp|assets_json'
            assert cache.make_key('prefs', user=True) == ('prefs', True)
            def must_reject(key='assets_json', **kwargs):
                try: cache.make_key(key, shared=True, **kwargs)
                except RuntimeError as failure: assert str(failure) == 'Foreign ERP bootstrap shared cache key'
                else: raise AssertionError('unrelated shared cache shape accepted')
            must_reject('foreign-key')
            must_reject(user=True)
            raw = b'p0_erp|document_cache::System Settings::Fixture'
            must_reject(raw)
            RedisWrapper.make_key = native
            namespace['bind_bootstrap_cache'](True)
            scoped = cache.make_key('document_cache::System Settings::Fixture')
            assert scoped == raw and isinstance(scoped, bytes)
            assert cache.make_key(scoped, shared=True) is scoped
            assets = cache.make_key('assets_json', shared=True)
            assert cache.make_key(assets, shared=True) is assets
            must_reject(raw)
            must_reject(scoped, user=True)
            must_reject(b'other|document_cache')
            frappe.local.site = 'another-site'
            must_reject()
            must_reject(scoped)
            frappe.local.site = 'erp.private.invalid'
            frappe.conf.db_name = 'foreign-db'
            must_reject()
        """.trimIndent()).redirectErrorStream(true).start()
        try {
            process.outputStream.bufferedWriter().use { it.write(source) }
            assertTrue(process.waitFor(10, TimeUnit.SECONDS), "ERP cache probe hung")
            assertEquals(0, process.exitValue(), process.inputStream.bufferedReader().use { it.readText() })
        } finally {
            process.destroyForcibly()
        }
    }

    @Test fun `erp bootstrap rejects bad commissioned data before any db connection`() {
        val source = outputs().getValue("erp-native-site-install.py")
        val process = ProcessBuilder("/usr/bin/python3", "-IB", "-c", """
            import ast, os, sys, types
            def unexpected_connection(**kwargs):
                raise AssertionError('database connection reached')
            sys.modules['pymysql'] = types.SimpleNamespace(connect=unexpected_connection)
            tree = ast.parse(sys.stdin.read())
            namespace = {'__name__': 'business_probe'}
            exec(compile(tree, 'erp-native-site-install.py', 'exec'), namespace)
            proof = []
            namespace['pinned_image'] = lambda: proof.append('source verified')
            valid = {
                'ERP_MIGRATION_PASSWORD': 'a'*64, 'ERP_RUNTIME_PASSWORD': 'b'*64,
                'ERP_ADMIN_PASSWORD': 'c'*64, 'ERP_OWNER_PASSWORD': 'd'*64,
                'ERP_GENERATION': 'q-0123456789ab', 'ERP_OWNER_LOGIN': 'test-owner',
                'ERP_OWNER_EMAIL': 'native-owner@example.test',
            }
            for patch, expected in (
                ({'ERP_OWNER_LOGIN':'administrator'}, 'Foreign ERP commissioned owner'),
                ({'ERP_OWNER_EMAIL':'bad address'}, 'Foreign ERP commissioned owner'),
                ({'ERP_OWNER_PASSWORD':'c'*64}, 'Foreign sealed ERP site credential or generation'),
                ({'ERP_GENERATION':'q-not-a-generation'}, 'Foreign sealed ERP site credential or generation'),
            ):
                os.environ.update(valid | patch)
                try: namespace['main']()
                except RuntimeError as failure: assert str(failure) == expected, repr(failure)
                else: raise AssertionError('malformed commissioning accepted')
            assert proof == ['source verified'] * 4
        """.trimIndent()).redirectErrorStream(true).start()
        try {
            process.outputStream.bufferedWriter().use { it.write(source) }
            assertTrue(process.waitFor(10, TimeUnit.SECONDS), "ERP probe hung")
            assertEquals(0, process.exitValue(), process.inputStream.bufferedReader().use { it.readText() })
        } finally {
            process.destroyForcibly()
        }
    }
}
