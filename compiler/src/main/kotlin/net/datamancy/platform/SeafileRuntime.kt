package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** Native CE filesystem storage; legacy fixture identities are separate from guest commissioning. */
internal object SeafileRuntime {
    const val ROOT = "/opt/seafile/seafile-server-13.0.28"

    /** A live RPC socket can return a DB error sentinel without throwing; an empty, working DB is valid. */
    fun guestProbe(id: String, probe: List<String>): List<String> {
        if (id != "seafile-server") return probe
        val native = "from seaserv import ccnet_api; ccnet_api.get_emailusers('DB',0,1)"
        require(probe == listOf("/usr/bin/python3", "-c", native)) { "Unexpected Seafile r2 server probe" }
        return probe.dropLast(1) + "$native; n=ccnet_api.count_emailusers('DB'); raise SystemExit(0 if type(n) is int and n >= 0 else 1)"
    }

    private fun canonicalServiceInputs(originalFiles: Map<String, String>, migrationPassword: String, runtimePassword: String,
        cachePassword: String, filesHost: String, officeHost: String): Map<String, String> {
        val files = originalFiles.toMutableMap()
        val original = files.getValue("app.env")
        // The username and prefix configure Seahub only. In 13.0.28 the Go size scheduler
        // writes sizes to SQL, then attempts LPUSH on literal repo_size_task using password-only
        // AUTH. The HTTP notification-server path is for repo updates, not size tasks. Leave
        // size-task notification unsupported on the shared named-user ACL.
        val runtime = original.lineSequence().filter { it.isNotBlank() }.joinToString("\n", postfix = "\n") { line ->
            when (line.substringBefore('=')) {
                // Only PYTHONPATH is a search path. The Office middleware is already on it.
                "SEAFILE_CENTRAL_CONF_DIR" -> "SEAFILE_CENTRAL_CONF_DIR=/state/conf"
                "SEAFILE_MYSQL_DB_USER" -> "SEAFILE_MYSQL_DB_USER=seafile_runtime"
                "SEAFILE_MYSQL_DB_PASSWORD" -> "SEAFILE_MYSQL_DB_PASSWORD=$runtimePassword"
                "SEAFILE_MYSQL_DB_HOST" -> "SEAFILE_MYSQL_DB_HOST=mariadb"
                "REDIS_HOST" -> "REDIS_HOST=valkey"
                "REDIS_PASSWORD" -> "REDIS_PASSWORD=$cachePassword"
                "SEAFILE_SERVER_HOSTNAME" -> "SEAFILE_SERVER_HOSTNAME=$filesHost"
                "SEAFILE_SERVER_PROTOCOL" -> "SEAFILE_SERVER_PROTOCOL=https"
                else -> line
            }
        } + "REDIS_USERNAME=seafile\nCACHE_KEY_PREFIX=app:seafile:\nMARIADB_SSL_CA=/run/secrets/mariadb-ca.pem\n"
        val migration = runtime.lineSequence().filter { line -> line.substringBefore('=') in setOf(
            "PYTHONDONTWRITEBYTECODE", "HOME", "PYTHONPATH", "LD_LIBRARY_PATH", "SEAFILE_MYSQL_DB_HOST",
            "SEAFILE_MYSQL_DB_PORT", "SEAFILE_MYSQL_DB_USER", "SEAFILE_MYSQL_DB_PASSWORD", "MARIADB_SSL_CA") }
            .joinToString("\n", postfix = "\n")
            .replace("SEAFILE_MYSQL_DB_USER=seafile_runtime", "SEAFILE_MYSQL_DB_USER=seafile_migrate")
            .replace("SEAFILE_MYSQL_DB_PASSWORD=$runtimePassword", "SEAFILE_MYSQL_DB_PASSWORD=$migrationPassword")
        require(migration != runtime && !runtime.contains(migrationPassword))
        files["app.env"] = runtime
        files["migration.env"] = migration
        files["schema.py"] = files.getValue("schema.py")
            .replace("user='seafile',password=", "user='seafile_migrate',password=")
            .replace("password=os.environ['SEAFILE_MYSQL_DB_PASSWORD'],database=name)",
                // With the explicit verification flags PyMySQL rebuilds its SSL dict from ssl_ca.
                "password=os.environ['SEAFILE_MYSQL_DB_PASSWORD'],database=name,ssl_ca='/run/secrets/mariadb-ca.pem',ssl_verify_cert=True,ssl_verify_identity=True)")
        files["seahub-settings.py"] = files.getValue("seahub-settings.py")
            .replace("'USER':'seafile'", "'USER':'seafile_runtime'")
            .replace("https://office:8443/", "https://$officeHost/")
            .replace("'OPTIONS':{'charset':'utf8mb4'}",
                "'OPTIONS':{'charset':'utf8mb4','ssl':{'ca':'/run/secrets/mariadb-ca.pem'},'ssl_mode':'VERIFY_IDENTITY'}")
            .replace("ENABLE_SIGNUP=False", """
                CACHES={'default':{'OPTIONS':{'username':os.environ['REDIS_USERNAME']},'KEY_PREFIX':os.environ['CACHE_KEY_PREFIX']}}
                # Keep Constance on its authoritative SQL backend. Its cache autofill uses
                # bulk transactions that the scoped Valkey grant intentionally does not allow.
                CONSTANCE_DATABASE_CACHE_BACKEND=None
                ENABLE_SIGNUP=False
            """.trimIndent())
            .replace("ALLOWED_HOSTS=['files','backend','127.0.0.1']", "ALLOWED_HOSTS=['$filesHost','seafile-files','seafile-backend','127.0.0.1']")
            .replace("CSRF_TRUSTED_ORIGINS=['https://files:8443']", "CSRF_TRUSTED_ORIGINS=['https://$filesHost']")
        files["seafile.conf"] = files.getValue("seafile.conf") +
            // Both seaf-server (C) and fileserver (Go) read these native INI keys.
            "\n[database]\nuse_ssl=true\nskip_verify=false\nca_path=/run/secrets/mariadb-ca.pem\n"
        files["office-callback-guard.py"]?.let { guard ->
            files["office-callback-guard.py"] = guard
                .replace("url.netloc!='office:8443'", "url.netloc not in ('onlyoffice-front:8443','$officeHost')")
        }
        return files
    }

    fun guestSiteInputs(filesHost: String, officeHost: String, hex: (String) -> String): Map<String, String> {
        val migration = hex("mariadb-seafile-migration")
        val runtime = hex("mariadb-seafile")
        val cache = hex("valkey-seafile")
        val paired = OfficeRuntime.configureSeafile(serviceInputs(runtime, cache, hex("seafile-api-jwt"),
            hex("seafile-django")), hex("seafile-office-jwt"))
        val commissionedOwner = buildJsonObject {
            put("email", "{{p0:policy:owner-email}}")
            put("password", hex("seafile-owner-password"))
        }
        return (canonicalServiceInputs(paired, migration, runtime, cache, filesHost, officeHost) + mapOf(
            "users.py" to requireNotNull(javaClass.getResource("/runtime/seafile-commission-owner.py")).readText(),
            "users.json" to "$commissionedOwner\n"
        )).mapKeys { (file, _) -> "seafile-$file" }
    }

    private fun serviceInputs(db: String, cache: String, jwt: String, djangoKey: String) = mapOf(
            "app.env" to """
                PYTHONDONTWRITEBYTECODE=1
                HOME=/tmp
                PYTHON=/usr/bin/python3
                PYTHONPATH=$ROOT/seafile/lib/python3/site-packages:$ROOT/seafile/lib64/python3/site-packages:$ROOT/seahub:$ROOT/seahub/thirdpart:/state/conf
                LD_LIBRARY_PATH=$ROOT/seafile/lib:$ROOT/seafile/lib64
                MARIADB_PLUGIN_DIR=$ROOT/seafile/lib/plugin
                CCNET_CONF_DIR=/state/ccnet
                SEAFILE_CENTRAL_CONF_DIR=/state/conf
                SEAFILE_DATA_DIR=/state/seafile-data
                SEAFILE_RPC_PIPE_PATH=/rpc
                SEAHUB_DIR=$ROOT/seahub
                SEAHUB_LOG_DIR=/state/logs
                DJANGO_SETTINGS_MODULE=seahub.settings
                SEAFILE_MYSQL_DB_HOST=mariadb
                SEAFILE_MYSQL_DB_PORT=3306
                SEAFILE_MYSQL_DB_USER=seafile
                SEAFILE_MYSQL_DB_PASSWORD=$db
                SEAFILE_MYSQL_DB_CCNET_DB_NAME=ccnet_db
                SEAFILE_MYSQL_DB_SEAFILE_DB_NAME=seafile_db
                SEAFILE_MYSQL_DB_SEAHUB_DB_NAME=seahub_db
                SEAFILE_SERVER_HOSTNAME=files:8443
                SEAFILE_SERVER_PROTOCOL=https
                JWT_PRIVATE_KEY=$jwt
                CACHE_PROVIDER=redis
                REDIS_HOST=cache
                REDIS_PORT=6379
                REDIS_PASSWORD=$cache
                ENABLE_GO_FILESERVER=true
                ENABLE_SEADOC=false
                ENABLE_SEAFDAV=false
                ENABLE_SEAFILE_AI=false
            """.trimIndent() + "\n",
            "seafile.conf" to "[fileserver]\nhost=0.0.0.0\nport=8082\nuse_go_fileserver=true\nmax_upload_size=10\n",
            "schema.py" to """
                if not __debug__: raise SystemExit('Optimized Python refused')
                import os,shutil,pymysql
                from pathlib import Path
                os.umask(0o077)
                state=Path('/state')
                if list(state.iterdir()): raise SystemExit('Existing or interrupted state retained')
                for name in ('conf','ccnet','logs','seafile-data','seahub-data'): (state/name).mkdir()
                for source,dest in (('seafile.conf','seafile.conf'),('seahub-settings.py','seahub_settings.py')): shutil.copyfile('/run/secrets/'+source,state/'conf'/dest)
                (state/'conf'/'seafdav.conf').write_text('[WEBDAV]\nenabled=false\n')
                # Same shipped schemas and statement splitting as the pinned native installer;
                # avoid its import-time attempt to create /opt/seafile/conf on the immutable root.
                schemas={'ccnet_db':'sql/mysql/ccnet.sql','seafile_db':'sql/mysql/seafile.sql','seahub_db':'seahub/sql/mysql.sql'}
                connections={name:pymysql.connect(host='mariadb',port=3306,user='seafile',password=os.environ['SEAFILE_MYSQL_DB_PASSWORD'],database=name) for name in schemas}
                for conn in connections.values():
                    with conn.cursor() as cursor:
                        cursor.execute('SHOW TABLES')
                        if cursor.fetchall(): raise SystemExit('Existing database retained; refusing schema replay')
                for name,path in schemas.items():
                    conn=connections[name]
                    with conn.cursor() as cursor:
                        for statement in Path('$ROOT',path).read_text().split(';'):
                            if statement.strip(): cursor.execute(statement.strip())
                    conn.commit();conn.close()
                os.sync()
            """.trimIndent() + "\n",
            "seahub-settings.py" to """
                import os
                SECRET_KEY='$djangoKey'
                DATABASES={'default':{'ENGINE':'django.db.backends.mysql','NAME':'seahub_db','USER':'seafile','PASSWORD':os.environ['SEAFILE_MYSQL_DB_PASSWORD'],'HOST':'mariadb','PORT':'3306','OPTIONS':{'charset':'utf8mb4'}}}
                ALLOWED_HOSTS=['files','backend','127.0.0.1']
                CSRF_TRUSTED_ORIGINS=['https://files:8443']
                SECURE_PROXY_SSL_HEADER=('HTTP_X_FORWARDED_PROTO','https')
                SESSION_COOKIE_SECURE=True
                CSRF_COOKIE_SECURE=True
                ENABLE_SIGNUP=False
                ENABLE_SETTINGS_VIA_WEB=False
                EMAIL_BACKEND='django.core.mail.backends.dummy.EmailBackend'
                SEND_EMAIL_ON_ADDING_SYSTEM_MEMBER=False
                SEND_EMAIL_ON_RESETTING_USER_PASSWD=False
                AVATAR_FILE_STORAGE='seahub.base.database_storage.DatabaseStorage'
                ENABLE_SEADOC=False
                ENABLE_ONLYOFFICE=False
                TIME_ZONE='UTC'
            """.trimIndent() + "\n")

    fun webSource(): String = SeafileRuntime::class.java.getResource("/runtime/seafile-web.py")!!.readText()

    fun canonicalNginxConf(original: String = nginxConf()): String = original
        .replace("server_name files;", "server_name seafile-files;")
        .replace("backend:8082", "seafile-backend:8082").replace("backend:8000", "seafile-backend:8000")

    private fun nginxConf(): String = """
                worker_processes 1;
                pid /tmp/nginx.pid;
                error_log /tmp/nginx-error.log warn;
                events { worker_connections 512; }
                http {
                    include /etc/nginx/mime.types;
                    access_log off;
                    client_body_temp_path /tmp/body;
                    proxy_temp_path /tmp/proxy;
                    fastcgi_temp_path /tmp/fastcgi;
                    uwsgi_temp_path /tmp/uwsgi;
                    scgi_temp_path /tmp/scgi;
                    server { listen 8080; location = /healthz { return 200 'ready'; } location / { return 404; } }
                    server {
                        listen 8443 ssl;
                        server_name files;
                        ssl_certificate /run/secrets/web.pem;
                        ssl_certificate_key /run/secrets/web-key.pem;
                        ssl_protocols TLSv1.2 TLSv1.3;
                        client_max_body_size 10m;
                        location /media/ { alias $ROOT/seahub/media/; }
                        location /seafhttp/ {
                            proxy_pass http://backend:8082/;
                            proxy_set_header Host ${'$'}http_host;
                            proxy_set_header X-Forwarded-Proto https;
                        }
                        location / {
                            proxy_pass http://backend:8000;
                            proxy_set_header Host ${'$'}http_host;
                            proxy_set_header X-Forwarded-Proto https;
                        }
                    }
                }
            """.trimIndent() + "\n"
}

internal fun processInitSource(): String =
    SeafileRuntime::class.java.getResource("/runtime/process-init.py")!!.readText()
