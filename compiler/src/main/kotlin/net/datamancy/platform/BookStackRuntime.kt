package net.datamancy.platform

/** Private BookStack with an isolated MariaDB and native initial-admin replacement before web startup. */
internal object BookStackRuntime {

    /** The OIDC owner and API machine principal are separate. Binding the token to
     * the human admin would give it implicit, unrestricted BookStack permissions. */
    internal fun guestInputs(origin: String, issuer: String, appKey: String, oidcClientSecret: String,
        runtimePassword: String, migrationPassword: String, login: String, email: String, subject: String,
        generation: String, apiId: String, apiSecret: String): Map<String, String> = mapOf(
        "bookstack-runtime.env" to releaseAppEnv(origin, issuer, appKey, oidcClientSecret,
            "bookstack_runtime", runtimePassword),
        "bookstack-fpm.conf" to releaseFpmConf(identityCa = true),
        // The graph invokes config:cache in the migration job. Never leave a
        // migration-credential cache in the volume mounted by the runtime PHP.
        "bookstack-migration.env" to releaseAppEnv(origin, issuer, appKey, oidcClientSecret,
            "bookstack_migrate", migrationPassword) + "APP_CONFIG_CACHE=/tmp/p0-bookstack-migration-config.php\n" +
            "P0V3_OWNER_LOGIN=$login\nP0V3_OWNER_EMAIL=$email\nP0V3_OWNER_SUB=$subject\n" +
            "P0V3_GENERATION=$generation\n" + FreshBookstackApiSource.grantEnvironment(apiId, apiSecret),
        "bookstack-admin.php" to adminSource(siteOwner = true),
        "bookstack-api.php" to FreshBookstackApiSource.siteSource())

    private fun adminSource(siteOwner: Boolean): String {
        val d = '$'
        return """
            <?php
            ${if (siteOwner) """
            declare(strict_types=1);
            error_reporting(0); ini_set('display_errors', '0'); ob_start();
            try {
                ${d}login = getenv('P0V3_OWNER_LOGIN');
                ${d}email = getenv('P0V3_OWNER_EMAIL');
                ${d}sub = getenv('P0V3_OWNER_SUB');
                if (!preg_match('/^[a-z0-9][a-z0-9-]*${d}/D', ${d}login) ||
                    !filter_var(${d}email, FILTER_VALIDATE_EMAIL) || strcasecmp(${d}email, 'admin@admin.com') === 0 ||
                    !preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}${d}/D', ${d}sub)) exit(1);
            """.trimIndent() else ""}
            require '/app/www/vendor/autoload.php';
            ${d}app = require '/app/www/bootstrap/app.php';
            ${d}app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
            ${if (siteOwner) """
            ${d}users = BookStack\Users\Models\User::query();
            ${d}initial = (clone ${d}users)->where('email', 'admin@admin.com')->sole();
            if (!${d}initial->hasSystemRole('admin') || (clone ${d}users)->where('external_auth_id', ${d}sub)->exists() ||
                (clone ${d}users)->where('email', ${d}email)->exists() || (clone ${d}users)->count() !== 2) exit(1);
            """.trimIndent() else ""}
            ${d}code = Illuminate\Support\Facades\Artisan::call('bookstack:create-admin', [
                '--initial' => true, ${if (siteOwner) "'--email' => ${d}email, '--name' => 'Site owner ' . ${d}login," else
                    "'--email' => 'owner@localhost.invalid', '--name' => 'Original owner',"}
                '--external-auth-id' => getenv('P0V3_OWNER_SUB'),
                ${if (siteOwner) "// Native OIDC-only enrollment sets an undisclosed random local password." else
                    "'--password' => getenv('P0V3_INITIAL_ADMIN_PASSWORD'),"}
                '--no-interaction' => true
            ]);
            if (${d}code !== 0 || BookStack\Users\Models\User::where('email', 'admin@admin.com')->exists()) exit(1);
            ${if (siteOwner) """
                ${d}owner = (clone ${d}users)->where('external_auth_id', ${d}sub)->sole();
                if (${d}owner->id !== ${d}initial->id || ${d}owner->email !== ${d}email ||
                    !${d}owner->hasSystemRole('admin') || !${d}owner->email_confirmed ||
                    config('auth.method') !== 'oidc' || config('oidc.external_id_claim') !== 'sub') exit(1);
            } catch (Throwable ${d}error) { exit(1); }
            """.trimIndent() else ""}
        """.trimIndent().trimStart() + "\n"
    }

    private fun releaseFpmConf(identityCa: Boolean): String = FireflyRuntime.fpmConf() + (if (!identityCa) "" else
        "php_admin_value[curl.cainfo] = /run/secrets/identity-ca.pem\n" +
            "php_admin_value[openssl.cafile] = /run/secrets/identity-ca.pem\n")

    private fun releaseAppEnv(origin: String, issuer: String, appKey: String, oidcClientSecret: String,
        username: String, password: String): String = """
            APP_ENV=production
            APP_DEBUG=false
            APP_KEY=$appKey
            APP_URL=$origin
            DB_HOST=mariadb
            DB_PORT=3306
            DB_DATABASE=bookstack
            DB_USERNAME=$username
            DB_PASSWORD=$password
            MYSQL_ATTR_SSL_CA=/run/secrets/mariadb-ca.pem
            MAIL_DRIVER=array
            STORAGE_TYPE=local_secure_restricted
            LOG_CHANNEL=stderr
            AUTH_METHOD=oidc
            OIDC_NAME=Platform Zero
            OIDC_CLIENT_ID=bookstack
            OIDC_CLIENT_SECRET=$oidcClientSecret
            OIDC_ISSUER=$issuer
            OIDC_ISSUER_DISCOVER=true
            OIDC_USER_TO_GROUPS=false
            OIDC_FETCH_AVATAR=false
            OIDC_DUMP_USER_DETAILS=false
            APP_THEME=p0v3-closed
            SESSION_SECURE_COOKIE=true
            APP_TIMEZONE=UTC
        """.trimIndent() + "\n"

    fun closedRegistrationPhp(): String = """
        <?php
        use BookStack\Facades\Theme;
        use BookStack\Theming\ThemeEvents;
        Theme::listen(ThemeEvents::AUTH_PRE_REGISTER, function () { return false; });
    """.trimIndent() + "\n"

    private fun nginxConf(): String = FireflyRuntime.nginxConf()
        .replace("/var/www/html/public", "/app/www/public")
        .replace("server_name firefly", "server_name bookstack")

    fun releaseNginxConf(): String = nginxConf().replace("php:9000", "bookstack-php:9000")

}
