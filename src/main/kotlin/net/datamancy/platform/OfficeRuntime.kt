package net.datamancy.platform

import java.nio.file.Path

/** Private CE 10 memory-first editor plus native Seafile storage. No active-session durability claim. */
internal data class CanonicalOfficeInputPair(val seafile: Map<String, String>, val onlyoffice: Map<String, String>)

internal object OfficeRuntime {
    const val IMAGE = "localhost/p0v3-onlyoffice@sha256:48011079cf6ea448bf71cd88cd8f6e750750638163a3fa0f9ef541e625ede0cf"
    const val IMAGE_ID = "f6e0ea5288868f314c57a0dd67af7a2d32955ed67876e889df36858be359acf8"
    const val ROOT = "/var/www/onlyoffice/documentserver"
    const val GUEST_API = "onlyoffice-api.js"
    const val GUEST_API_MOUNT = "/run/secrets/$GUEST_API"

    private const val GUEST_FONTS = "/state/font-assets"

    /** The pinned DS 10 image builds these assets at first use. Run only the
     * font tool, as ds, and write only into the private Office volume. */
    fun withGuestFonts(command: List<String>): List<String> {
        require(command.size == 2 && command.first() == "-ec" && command.last().endsWith("/state/logs; sync"))
        return listOf("-ec", command.last() + "\n" + """
            mkdir -m 700 $GUEST_FONTS $GUEST_FONTS/fonts $GUEST_FONTS/images
            $ROOT/server/tools/allfontsgen --input=$ROOT/core-fonts \
              --allfonts-web=$GUEST_FONTS/AllFonts.js --allfonts=$GUEST_FONTS/AllFonts-server.js \
              --images=$GUEST_FONTS/images --selection=$GUEST_FONTS/font_selection.bin \
              --output-web=$GUEST_FONTS/fonts --use-system=true --use-system-user-fonts=false
            test -s $GUEST_FONTS/AllFonts.js
            test -s $GUEST_FONTS/font_selection.bin
            test -s $GUEST_FONTS/fonts/000
            sync
        """.trimIndent())
    }

    fun withGuestAssets(config: String): String {
        val anchor = "    proxy_read_timeout 600s;\n"
        require(config.indexOf(anchor) >= 0 && config.indexOf(anchor) == config.lastIndexOf(anchor) && GUEST_API_MOUNT !in config)
        return config.replace(anchor, anchor + """
                location ~ "^/(?:10\.0\.0-[0-9a-f]{16}/)?web-apps/apps/api/documents/api\.js${'$'}" {
                  alias $GUEST_API_MOUNT;
                  add_header Cache-Control "no-store";
                  add_header X-Content-Type-Options "nosniff";
                }
                location ~ "^/(?:10\.0\.0-[0-9a-f]{16}/)?sdkjs/common/AllFonts\.js${'$'}" {
                  alias $GUEST_FONTS/AllFonts.js;
                }
                location ~ "^/(?:10\.0\.0-[0-9a-f]{16}/)?fonts/([0-9]{3,5})${'$'}" {
                  alias $GUEST_FONTS/fonts/${'$'}1;
                }
                location ~ "^/(?:10\.0\.0-[0-9a-f]{16}/)?sdkjs/common/Images/(fonts_thumbnail(?:_ea)?(?:@[0-9.]+x)?\.png(?:\.bin)?)${'$'}" {
                  alias $GUEST_FONTS/images/${'$'}1;
                }
        """.trimIndent().prependIndent("    ") + "\n")
    }

    fun withGuestCallbackDiagnostics(settings: String): String {
        val suppressed = "LOGGING['handlers']['office_null']={'class':'logging.NullHandler'}\n" +
            "LOGGING['loggers']['onlyoffice']={'handlers':['office_null'],'propagate':False,'level':'CRITICAL'}"
        require(settings.indexOf(suppressed) >= 0 && settings.indexOf(suppressed) == settings.lastIndexOf(suppressed))
        return settings.replace(suppressed, suppressed.replace("logging.NullHandler", "office_callback_guard.OfficeNativeDiagnostic")
            .replace("'CRITICAL'", "'WARNING'") + "\nP0_OFFICE_CALLBACK_DIAGNOSTICS=True")
    }

    fun spec(inventory: AcquiredInventory, name: String = "files-office"): PrivateDeploymentSpec {
        val source = SeafileRuntime.spec(inventory, name)
        val office = RuntimeProcess("docservice", IMAGE, IMAGE_ID, 1000, entrypoint = "/bin/sh", environmentFile = "office.env", memoryMiB = 2048,
            volumes = listOf(RuntimeMount("office", "/state")), apparmorProfile = "p0v3-private-v1",
            files = listOf(RuntimeFile("office.json", "/run/office/local.json"), RuntimeFile("office-log.json", "/run/office/log.json"), RuntimeFile("ca.pem", "/run/secrets/ca.pem"), RuntimeFile("process-init.py", "/run/secrets/process-init.py")))
        val processes = source.processes.map { p -> if (p.id == "backend") p.copy(files = p.files + listOf(RuntimeFile("office-callback-guard.py", "/run/secrets/office_callback_guard.py"), RuntimeFile("office-ca-bundle.pem", "/run/secrets/office-ca-bundle.pem"))) else p } + listOf(
            office.copy(id = "office-state-init", oneShot = true, command = listOf("-ec", "test -z \"${'$'}(ls -A /state)\"; umask 077; mkdir -p /state/cache/files /state/logs; sync")),
            office.copy(dependencies = listOf("office-state-init"), command = listOf("-ec", "cd $ROOT/server/DocService; exec /usr/bin/python3 /run/secrets/process-init.py $ROOT/server/DocService/docservice"), readinessHttpPort = 8000, readinessHttpPath = "/healthcheck"),
            office.copy(id = "office", dependencies = listOf("docservice"), environmentFile = null, entrypoint = "/usr/sbin/nginx", command = listOf("-c", "/run/secrets/office-nginx.conf", "-g", "daemon off;"),
                files = listOf("office-nginx.conf", "office-ca.pem", "office-web.pem", "office-web-key.pem").map { RuntimeFile(it, "/run/secrets/$it") }, readinessHttpPort = 8080, readinessHttpPath = "/healthcheck")
        )
        return source.copy(volumes = source.volumes + RuntimeVolume("office", 1000), processes = processes).also { PrivateDeployment.validate(it) }
    }
    /** Office plus native Seafile, with SQL/cache supplied exactly once by the canonical compiler. */
    fun applicationSpec(inventory: AcquiredInventory, name: String = "files-office"): PrivateDeploymentSpec {
        val source = spec(inventory, name)
        val providers = setOf("mariadb-init", "mariadb", "cache")
        return source.copy(volumes = source.volumes.filterNot { it.id in setOf("mariadb", "cache") },
            processes = source.processes.filterNot { it.id in providers }.map { p ->
                p.copy(dependencies = p.dependencies.filterNot { it in providers })
            }).also { PrivateDeployment.validate(it) }
    }

    /** ONLYOFFICE shares the single Seafile storage cohort; it contributes no duplicate SQL/cache or Seafile daemon. */
    fun canonicalFragment(inventory: AcquiredInventory, name: String): CanonicalProviderFragment {
        val legacy = spec(inventory, name)
        val names = mapOf("office-state-init" to "onlyoffice-state-init", "docservice" to "onlyoffice-docservice",
            "office" to "onlyoffice-front")
        val owned = legacy.processes.filter { it.id in names }.map { p -> p.copy(id = names.getValue(p.id),
            dependencies = p.dependencies.map(names::getValue),
            volumes = p.volumes.map { it.copy(volume = "onlyoffice-${it.volume}") },
            files = p.files.map { it.copy(file = "onlyoffice-${it.file}") },
            environmentFile = p.environmentFile?.let { "onlyoffice-$it" },
            networks = if (p.id == "office-state-init") listOf("office-data") else
                listOf("office-data", "onlyoffice-web")) }
        val fragment = legacy.copy(store = RuntimeStore.CANONICAL_V2, volumes = listOf(RuntimeVolume("onlyoffice-office", 1000)),
            processes = owned, networks = listOf("office-data", "onlyoffice-web"))
        PrivateDeployment.validate(fragment)
        return CanonicalProviderFragment("onlyoffice", fragment, webNetworks = setOf("onlyoffice-web"))
    }

    /** One shared JWT, original Seafile identities, and distinct Office state/TLS. No future inputs on restore. */
    fun canonicalInputs(migrationPassword: String, runtimePassword: String, cachePassword: String, mariaCa: String,
        pki: (String) -> Map<String, String> = { PrivateWebPki.generate(
            if (it == "files") "seafile-files" else "onlyoffice-front",
            dnsNames = if (it == "files") listOf("seafile-files", "files.datamancy.net") else
                listOf("onlyoffice-front", "office.datamancy.net")) },
        routes: PortablePrivateRoutes? = null,
        materializers: PortableGraphMaterializers? = null): CanonicalOfficeInputPair {
        require((routes == null) == (materializers == null))
        if (routes != null) requireNotNull(materializers).requireContext(routes)
        val selectedPki: (String) -> Map<String,String> = if (materializers == null) pki else { role ->
            when (role) {
                "files" -> materializers.tls("seafile-files", "files")
                "office" -> materializers.tls("onlyoffice-front", "office")
                else -> error("Unexpected Office TLS role")
            }
        }
        return renderPaired(migrationPassword,runtimePassword,cachePassword,mariaCa,routes,selectedPki)
    }

    /** Source-only detached check of the actual pair renderer with separately generated TLS.
     * Production calls canonicalInputs and derives both leaves from the selected materializer. */
    internal fun renderDetachedPair(context: PortableInstallContext, migrationPassword: String, runtimePassword: String,
        cachePassword: String,mariaCa: String,tls: Map<String,Map<String,String>>): CanonicalOfficeInputPair {
        require(context.detachedFixture && tls.keys == setOf("files","office"))
        return renderPaired(migrationPassword,runtimePassword,cachePassword,mariaCa,
            PortablePrivateRoutes.from(context)) { tls.getValue(it) }
    }

    private fun renderPaired(migrationPassword: String,runtimePassword: String,cachePassword: String,mariaCa: String,
        routes: PortablePrivateRoutes?,selectedPki: (String) -> Map<String,String>): CanonicalOfficeInputPair {
        val files = routes?.host("files") ?: "files.datamancy.net"
        val generated = inputs(selectedPki)
        if (routes != null) CanonicalPrivateIngressTrust.requireTlsMaterial(generated.getValue("office-ca.pem"),
            generated.getValue("office-web.pem"),generated.getValue("office-web-key.pem"),
            setOf("onlyoffice-front",routes.host("office")))
        val seafile = SeafileRuntime.canonicalInputs(migrationPassword, runtimePassword, cachePassword,
            mariaCa, office = generated, routes=routes) { error("Office must supply shared Seafile PKI once") }
        val office = setOf("office.env", "office-log.json", "office.json", "office-nginx.conf", "office-ca.pem",
            "office-web.pem", "office-web-key.pem", "process-init.py", "ca.pem")
            .associate { file -> "onlyoffice-$file" to generated.getValue(file) }
            .toMutableMap()
        office["onlyoffice-office.json"] = canonicalOfficeConfig(office.getValue("onlyoffice-office.json"), files)
        office["onlyoffice-office-nginx.conf"] = canonicalNginxConf(office.getValue("onlyoffice-office-nginx.conf"))
        return CanonicalOfficeInputPair(seafile, office)
    }

    fun coldRestoreFragment(fresh: CanonicalProviderFragment): CanonicalProviderFragment {
        require(fresh.product == "onlyoffice" && fresh.spec.processes.map { it.id }.toSet() ==
            setOf("onlyoffice-state-init", "onlyoffice-docservice", "onlyoffice-front") &&
            fresh.spec.processes.single { it.id == "onlyoffice-state-init" }.oneShot)
        val active = fresh.spec.processes.filterNot { it.oneShot }.map { p ->
            if (p.id != "onlyoffice-docservice") p else {
                require(p.entrypoint == "/bin/sh" && p.command.size == 2 && p.command.first() == "-ec")
                p.copy(dependencies = emptyList(), command = listOf("-ec",
                    "test -d /state/cache/files; test ! -L /state/cache/files; " + p.command[1]))
            }
        }
        return fresh.copy(spec = fresh.spec.copy(processes = active)).also { PrivateDeployment.validate(it.spec) }
    }

    fun applicationInputs(databasePassword: String, cachePassword: String,
        pki: (String) -> Map<String, String> = { PrivateWebPki.generate(it) }): Map<String, String> {
        require(listOf(databasePassword, cachePassword).all { it.matches(Regex("[a-f0-9]{64}")) } && databasePassword != cachePassword)
        val files = inputs(pki).toMutableMap()
        files.remove("mariadb.env"); files.remove("cache.conf")
        files["app.env"] = files.getValue("app.env").lineSequence().filter { it.isNotEmpty() }.joinToString("\n", postfix = "\n") {
            when {
                it.startsWith("SEAFILE_MYSQL_DB_PASSWORD=") -> "SEAFILE_MYSQL_DB_PASSWORD=$databasePassword"
                it.startsWith("REDIS_PASSWORD=") -> "REDIS_PASSWORD=$cachePassword"
                else -> it
            }
        }
        return files
    }

    /** Retire only known bootstrap jobs; preserve callback uncertainty and saved document/cache state. */
    fun coldRestoreSpec(compiled: PrivateDeploymentSpec): PrivateDeploymentSpec {
        val officeIds = setOf("office-state-init", "docservice", "office")
        require(compiled.processes.filter { it.id in officeIds }.map { it.id }.toSet() == officeIds)
        require(compiled.processes.single { it.id == "office-state-init" }.oneShot)
        val storage = SeafileRuntime.coldRestoreSpec(compiled.copy(
            processes = compiled.processes.filterNot { it.id in officeIds },
            volumes = compiled.volumes.filterNot { it.id == "office" }))
        val editor = compiled.processes.filter { it.id in setOf("docservice", "office") }.map { p ->
            require(!p.oneShot)
            if (p.id == "docservice") {
                require(p.entrypoint == "/bin/sh" && p.command.size == 2 && p.command.first() == "-ec")
                p.copy(dependencies = p.dependencies.filterNot { it == "office-state-init" },
                    command = listOf("-ec", "test -d /state/cache/files; test ! -L /state/cache/files; " + p.command[1]))
            } else p
        }
        return compiled.copy(processes = storage.processes + editor,
            databaseAccess = storage.databaseAccess).also { PrivateDeployment.validate(it) }
    }

    fun prepare(inventory: AcquiredInventory, base: Path = PrivateDeployment.BASE, name: String = "files-office", store: RuntimeStore = RuntimeStore.LEGACY): Path = RuntimePreparation.prepare(spec(inventory, name).copy(store = store), base) { inputs() }
    fun serviceEnv(): String = "NODE_ENV=production-linux\nNODE_CONFIG_DIR=/etc/onlyoffice/documentserver:/run/office\nNODE_DISABLE_COLORS=1\nNODE_EXTRA_CA_CERTS=/run/secrets/ca.pem\nHOME=/tmp\nPKG_NATIVE_CACHE_PATH=/tmp/pkg\nLD_LIBRARY_PATH=$ROOT/server/FileConverter/bin\nPYTHONDONTWRITEBYTECODE=1\n"

    fun logJson(): String = """{"appenders":{"console":{"type":"console"}},"categories":{"default":{"appenders":["console"],"level":"WARN"}}} """

    fun inputs(pki: (String) -> Map<String, String> = { PrivateWebPki.generate(it) }): Map<String, String> {
        val seafile = SeafileRuntime.inputs { pki("files") }
        val tls = pki("office")
        val jwt = RuntimePreparation.password(); val storage = RuntimePreparation.password(); val session = RuntimePreparation.password()
        return configureSeafile(seafile, jwt) + tls.mapKeys { (file, _) -> "office-$file" } + mapOf(
            "office-ca-bundle.pem" to (seafile.getValue("ca.pem") + tls.getValue("ca.pem")),
            "office.env" to serviceEnv(), "office-log.json" to logJson(),
            "office.json" to officeConfig(jwt, storage, session), "office-nginx.conf" to nginxConf(storage))
    }

    fun guestSiteInputs(filesHost: String, hex: (String) -> String): Map<String, String> {
        val storage = hex("onlyoffice-storage")
        return mapOf(
            "onlyoffice-office.json" to canonicalOfficeConfig(
                officeConfig(hex("seafile-office-jwt"), storage, hex("onlyoffice-session")), filesHost),
            "onlyoffice-office-nginx.conf" to canonicalNginxConf(nginxConf(storage)))
    }

    private fun canonicalOfficeConfig(content: String, filesHost: String): String = content
        .replace("\"address\":\"files\"", "\"address\":\"$filesHost\"")
        .replace("\"address\":\"office\"", "\"address\":\"onlyoffice-front\"")

    private fun canonicalNginxConf(content: String): String = content
        .replace("server_name office;", "server_name onlyoffice-front;")
        .replace("server docservice:8000", "server onlyoffice-docservice:8000")

    internal fun configureSeafile(original: Map<String, String>, jwt: String): Map<String, String> {
        val files = original.toMutableMap()
        files["app.env"] = files.getValue("app.env").replace("/state/conf\n", "/state/conf:/run/secrets\n") + "REQUESTS_CA_BUNDLE=/run/secrets/office-ca-bundle.pem\n"
        files["seahub-settings.py"] = files.getValue("seahub-settings.py").replace("ENABLE_ONLYOFFICE=False", "ENABLE_ONLYOFFICE=True") + """
            ONLYOFFICE_APIJS_URL='https://office:8443/web-apps/apps/api/documents/api.js'
            ONLYOFFICE_JWT_SECRET='$jwt'
            ONLYOFFICE_FORCE_SAVE=True
            VERIFY_ONLYOFFICE_CERTIFICATE=True
            from seahub.settings import MIDDLEWARE as DEFAULT_MIDDLEWARE, LOGGING as DEFAULT_LOGGING
            import copy
            MIDDLEWARE=['office_callback_guard.OfficeCallbackGuard']+list(DEFAULT_MIDDLEWARE)
            LOGGING=copy.deepcopy(DEFAULT_LOGGING)
            LOGGING['handlers']['office_null']={'class':'logging.NullHandler'}
            LOGGING['loggers']['onlyoffice']={'handlers':['office_null'],'propagate':False,'level':'CRITICAL'}
        """.trimIndent() + "\n"
        // Create the replay ledger with the existing Seahub schema grant. The serving
        // callback uses a separate connection so Django request rollback cannot undo an intent.
        val schema = files.getValue("schema.py")
        val commit = "    conn.commit();conn.close()"
        require(schema.split(commit).size == 2)
        files["schema.py"] = schema.replace(commit,
            "    if name == 'seahub_db':\n" +
            "        with conn.cursor() as cursor:\n" +
            "            cursor.execute(\"CREATE TABLE p0_office_callbacks(operation_key VARCHAR(83) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY, expires BIGINT NOT NULL, state ENUM('pending','done') NOT NULL) ENGINE=InnoDB\")\n" + commit)
        files["office-callback-guard.py"] = resource("office-callback-guard.py")
        return files
    }

    private fun officeConfig(jwt: String, storage: String, session: String): String = """
            {"aiSettings":{"enable":false,"allowBrowserProxy":false},"statsd":{"useMetrics":false},
             "log":{"filePath":"/run/office/log.json"},"runtimeConfig":{"filePath":"/state/runtime.json"},
             "storage":{"fs":{"folderPath":"/state/cache/files","secretString":"$storage"}},
             "openpgpjs":{"encrypt":{"passwords":["$session"]},"decrypt":{"passwords":["$session"]}},"aesEncrypt":{"secret":"$session"},
             "services":{"CoAuthoring":{
               "server":{"host":"0.0.0.0","port":8000,"workerpercpu":0.01,"docbuilderEnable":false,"healthcheckfilepath":"$ROOT/server/DocService/public/healthcheck.docx"},
               "requestDefaults":{"rejectUnauthorized":true},
               "request-filtering-agent":{"allowPrivateIPAddress":true,"allowMetaIPAddress":false},
               "ipfilter":{"useforrequest":false,"rules":[{"address":"files","allowed":true},{"address":"office","allowed":true},{"address":"*","allowed":false}]},
               "secret":{"browser":{"string":"$jwt"},"inbox":{"string":"$jwt"},"outbox":{"string":"$jwt"},"session":{"string":"$session"}},
               "token":{"enable":{"browser":true,"request":{"inbox":true,"outbox":true}},"outbox":{"inBody":false,"expires":"5m"}},
               "callbackBackoffOptions":{"retries":0}}},
             "FileConverter":{"converter":{"maxprocesscount":0.01,"maxDownloadBytes":10485760,"downloadAttemptMaxCount":1}}}
        """.trimIndent() + "\n"

    private fun nginxConf(storage: String): String = """
            worker_processes 1;
            pid /tmp/office-nginx.pid;
            error_log /tmp/office-nginx-error.log warn;
            events { worker_connections 512; }
            http {
              include /etc/nginx/mime.types;
              access_log off;
              client_body_temp_path /tmp/body;
              proxy_temp_path /tmp/proxy;
              fastcgi_temp_path /tmp/fastcgi;
              uwsgi_temp_path /tmp/uwsgi;
              scgi_temp_path /tmp/scgi;
              map ${'$'}http_upgrade ${'$'}connection_upgrade { default upgrade; '' close; }
              upstream docservice { server docservice:8000; }
              server { listen 8080; location = /healthcheck { proxy_pass http://docservice/healthcheck; } location / { return 404; } }
              server {
                listen 8443 ssl;
                server_name office;
                ssl_certificate /run/secrets/office-web.pem;
                ssl_certificate_key /run/secrets/office-web-key.pem;
                ssl_protocols TLSv1.2 TLSv1.3;
                client_max_body_size 10m;
                proxy_http_version 1.1;
                proxy_set_header Host ${'$'}http_host;
                proxy_set_header X-Forwarded-Host ${'$'}http_host;
                proxy_set_header X-Forwarded-Proto https;
                proxy_set_header Upgrade ${'$'}http_upgrade;
                proxy_set_header Connection ${'$'}connection_upgrade;
                proxy_read_timeout 600s;
                location ~ ^/(?:[0-9]+\.[0-9]+\.[0-9]+[.-][\w]+/)?(?:internal|info|ai-proxy)(?:/|${'$'}) { return 403; }
                location ~ ^/(?:[0-9]+\.[0-9]+\.[0-9]+[.-][\w]+/)?(web-apps|sdkjs|sdkjs-plugins|fonts|dictionaries)(/.*)${'$'} { alias $ROOT/${'$'}1${'$'}2; }
                location ~ ^(/cache/files.*)(/.*) {
                  alias /state${'$'}1;
                  secure_link ${'$'}arg_md5,${'$'}arg_expires;
                  secure_link_md5 "${'$'}secure_link_expires${'$'}{uri}$storage";
                  if (${'$'}secure_link = "") { return 403; }
                  if (${'$'}secure_link = "0") { return 410; }
                }
                location ~ ^/[0-9]+\.[0-9]+\.[0-9]+[.-][\w]+/(?<unversioned>.*)${'$'} { proxy_pass http://docservice/${'$'}unversioned${'$'}is_args${'$'}args; }
                location / { proxy_pass http://docservice; }
              }
            }
        """.trimIndent() + "\n"

    private fun resource(name: String) = OfficeRuntime::class.java.getResource("/runtime/$name")!!.readText()
}
