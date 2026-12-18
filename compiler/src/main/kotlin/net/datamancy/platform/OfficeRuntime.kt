package net.datamancy.platform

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

    fun serviceEnv(): String = "NODE_ENV=production-linux\nNODE_CONFIG_DIR=/etc/onlyoffice/documentserver:/run/office\nNODE_DISABLE_COLORS=1\nNODE_EXTRA_CA_CERTS=/run/secrets/ca.pem\nHOME=/tmp\nPKG_NATIVE_CACHE_PATH=/tmp/pkg\nLD_LIBRARY_PATH=$ROOT/server/FileConverter/bin\nPYTHONDONTWRITEBYTECODE=1\n"

    fun logJson(): String = """{"appenders":{"console":{"type":"console"}},"categories":{"default":{"appenders":["console"],"level":"WARN"}}} """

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
