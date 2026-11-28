package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.Base64
import java.util.HexFormat
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.readBounded

/** Independently authenticated local BookStack. Do not supply an OIDC issuer or publish its listener. */
internal object BookStackSite {
    private const val marker = "bookstack-local-v1\n"
    private const val uid = SiteCustody.SERVICE_UID
    private val consumer = MariaSite.Consumer.BOOKSTACK
    private val mounts = listOf("config" to "/config", "storage" to "/app/www/storage", "cache" to "/app/www/bootstrap/cache")
    private val directories = listOf("config", "config/backups", "config/log", "config/log/bookstack", "config/www",
        "config/www/files", "config/www/images", "config/www/uploads", "config/www/themes", "config/www/framework",
        "config/www/framework/cache", "config/www/framework/cache/data", "config/www/framework/purifier",
        "config/www/framework/sessions", "config/www/framework/views", "storage", "storage/app", "storage/clockwork",
        "storage/fonts", "storage/fonts/dompdf", "storage/fonts/dompdf/cache", "storage/framework", "storage/logs", "storage/uploads", "cache")
    private val links = mapOf("storage/backups" to "/config/backups", "storage/framework/cache" to "/config/www/framework/cache",
        "storage/framework/purifier" to "/config/www/framework/purifier", "storage/framework/sessions" to "/config/www/framework/sessions",
        "storage/framework/views" to "/config/www/framework/views", "storage/logs/laravel.log" to "/config/log/bookstack/laravel.log",
        "storage/uploads/files" to "/config/www/files", "storage/uploads/images" to "/config/www/images")
    private val web = mapOf(
        "run" to """
            set -eu
            /usr/sbin/php-fpm85 --fpm-config /p0/web/fpm.conf
            exec /usr/sbin/nginx -e stderr -c /p0/web/nginx.conf -g 'daemon off;'
        """.trimIndent(),
        "fpm.conf" to """
            [global]
            daemonize = yes
            pid = /tmp/bookstack-php.pid
            error_log = /dev/stderr
            [app]
            listen = 127.0.0.1:9000
            pm = static
            pm.max_children = 2
            clear_env = yes
            chdir = /app/www
            php_admin_value[memory_limit] = 96M
            php_admin_flag[display_errors] = off
        """.trimIndent(),
        "nginx.conf" to """
            worker_processes 1;
            error_log stderr;
            pid /tmp/bookstack-nginx.pid;
            events { worker_connections 64; }
            http {
                access_log off;
                include /etc/nginx/mime.types;
                client_body_temp_path /tmp/p0-client;
                fastcgi_temp_path /tmp/p0-fastcgi;
                proxy_temp_path /tmp/p0-proxy;
                uwsgi_temp_path /tmp/p0-uwsgi;
                scgi_temp_path /tmp/p0-scgi;
                server {
                    listen 127.0.0.1:8088;
                    server_name localhost;
                    root /app/www/public;
                    client_max_body_size 2m;
                    location / { try_files ${'$'}uri ${'$'}uri/ /index.php?${'$'}query_string; }
                    location = /index.php {
                        include /etc/nginx/fastcgi_params;
                        fastcgi_param SCRIPT_FILENAME /app/www/public/index.php;
                        fastcgi_pass 127.0.0.1:9000;
                    }
                    location ~ \.php${'$'} { return 404; }
                    location ~ /\. { deny all; }
                }
            }
        """.trimIndent(),
        "migrate.php" to """
            <?php
            require '/app/www/vendor/autoload.php';
            ${'$'}app = require '/app/www/bootstrap/app.php';
            ${'$'}app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
            ${'$'}pdo = Illuminate\Support\Facades\DB::connection()->getPdo();
            ${'$'}cipher = ${'$'}pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_NUM);
            if (empty(${'$'}cipher[1]) || ${'$'}pdo->query('SELECT CURRENT_USER()')->fetchColumn() !== 'bookstack_migrate@%') exit(2);
            if (Illuminate\Support\Facades\Artisan::call('migrate', ['--force'=>true, '--no-interaction'=>true]) !== 0) exit(3);
            ${'$'}status = Illuminate\Support\Facades\Artisan::call('bookstack:create-admin', [
                '--initial'=>true, '--email'=>'fixture@localhost.invalid', '--name'=>'Private fixture',
                '--password'=>file_get_contents('/p0/admin-password'), '--no-interaction'=>true
            ]);
            if (${'$'}status !== 0 || BookStack\Users\Models\User::where('email', 'admin@admin.com')->exists()) exit(4);
        """.trimIndent(),
    )

    private fun env(user: String, password: String, appKey: String) = """
        APP_ENV=production
        APP_DEBUG=false
        APP_KEY=base64:$appKey
        APP_URL=http://localhost:8088
        DB_HOST=mariadb
        DB_PORT=3306
        DB_DATABASE=bookstack
        DB_USERNAME=$user
        DB_PASSWORD=$password
        MYSQL_ATTR_SSL_CA=/p0/ca.pem
        MAIL_DRIVER=array
        STORAGE_TYPE=local_secure_restricted
        LOG_CHANNEL=stderr
        AUTH_METHOD=standard
        SESSION_SECURE_COOKIE=false
        APP_TIMEZONE=UTC
    """.trimIndent() + "\n"

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { root ->
        directories.forEach { SiteCustody.owner(Files.createDirectory(root.resolve(it)), uid, "rwx------") }
        links.forEach { (where, target) -> Files.createSymbolicLink(root.resolve(where), Path.of(target)) }
        SiteCustody.owner(Files.createDirectory(root.resolve("web")), 0, "rwxr-xr-x")
        for ((name, contents) in web) readonly(root.resolve("web/$name"), "$contents\n")
        val key = Base64.getEncoder().encodeToString(HexFormat.of().parseHex(SiteCustody.randomHex(32)))
        readonly(root.resolve("migration.env"), env(consumer.migrateUser, SiteCustody.randomHex(32), key))
        readonly(root.resolve("runtime.env"), env(consumer.runtimeUser, SiteCustody.randomHex(32), key))
        readonly(root.resolve("admin-password"), SiteCustody.randomHex(32))
    }

    private fun readonly(path: Path, contents: String) {
        SiteCustody.secretFile(path, contents)
        SiteCustody.owner(path, uid, "r--------")
    }

    private fun validate(root: Path) {
        SiteCustody.initialized(root, marker)
        directories.forEach { SiteCustody.checkPath(root.resolve(it), uid, "rwx------", dir = true) }
        links.forEach { (where, target) -> require(Files.readSymbolicLink(root.resolve(where)) == Path.of(target)) }
        SiteCustody.checkPath(root.resolve("web"), 0, "rwxr-xr-x", dir = true)
        web.forEach { (name, text) ->
            val path = root.resolve("web/$name")
            SiteCustody.checkPath(path, uid, "r--------")
            require(readBounded(path, 4096).decodeToString() == "$text\n")
        }
        SiteCustody.checkPath(root.resolve("admin-password"), uid, "r--------")
        require(readBounded(root.resolve("admin-password"), 64).decodeToString().matches(Regex("[a-f0-9]{64}")))
        val migrate = credentials(root, "migration", consumer.migrateUser)
        val runtime = credentials(root, "runtime", consumer.runtimeUser)
        require(migrate.first != runtime.first && migrate.second == runtime.second)
    }

    private fun credentials(root: Path, role: String, user: String): Pair<String, String> {
        val path = root.resolve("$role.env")
        SiteCustody.checkPath(path, uid, "r--------")
        val raw = readBounded(path, 1024).decodeToString()
        val password = requireNotNull(Regex("(?m)^DB_PASSWORD=([0-9a-f]{64})$").find(raw)).groupValues[1]
        val key = requireNotNull(Regex("(?m)^APP_KEY=base64:([A-Za-z0-9+/]{43}=)$").find(raw)).groupValues[1]
        require(raw == env(user, password, key)) { "invalid BookStack role config" }
        return password to key
    }

    private fun mark(root: Path, label: String) {
        SiteCustody.secretFile(root.resolve(label), "$label\n")
        check(SiteCustody.quietCommand(listOf("/usr/bin/sync", "-f", "$root"), 25) != null) { "BookStack marker sync failed" }
    }

    private fun marked(root: Path, label: String): Boolean {
        val path = root.resolve(label)
        if (!Files.exists(path, NOFOLLOW_LINKS)) return false
        SiteCustody.checkPath(path, 0, "rw-------")
        require(readBounded(path, 32).decodeToString() == "$label\n")
        return true
    }

    fun migrate(root: Path) {
        validate(root)
        val owned = marked(root, "schema-owned")
        if (marked(root, "migrated")) {
            require(owned) { "BookStack migration marker without schema custody" }
            return
        }
        MariaSite.ready(root.parent.resolve("mariadb")) // The migration actually uses the authenticated database.
        if (!owned) {
            MariaSite.register(consumer, credentials(root, "migration", consumer.migrateUser).first,
                credentials(root, "runtime", consumer.runtimeUser).first)
            mark(root, "schema-owned")
        }
        val ca = root.parent.resolve("mariadb/tls/ca.pem")
        MariaSite.withMigration(consumer) {
            val command = listOf("/usr/bin/podman", "run", "--rm", "--pull=never", "--timeout=100", "--user=$uid:$uid",
                "--network=p0-slice-db", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
                "--pids-limit=128", "--memory=512m", "--memory-swap=512m", "--image-volume=ignore", "--unsetenv-all", "--log-driver=none") +
                mounts.map { (file, target) -> "--volume=$root/$file:$target:rw" } +
                listOf("--volume=$root/migration.env:/config/www/.env:ro", "--volume=$root/web:/p0/web:ro",
                    "--volume=$root/admin-password:/p0/admin-password:ro", "--volume=$ca:/p0/ca.pem:ro",
                    "--workdir=/app/www", "--entrypoint=/usr/bin/php", ApplianceSelection.BOOKSTACK_IMAGE, "/p0/web/migrate.php")
            check(SiteCustody.quietCommand(command, 106) != null) { "BookStack TLS migration and local enrollment failed" }
        }
        mark(root, "migrated")
    }
}
