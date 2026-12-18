package net.datamancy.platform

/** Private Firefly III with PostgreSQL and separate non-root PHP/nginx, not a production SSO integration. */
internal object FireflyRuntime {

    internal fun appEnv(appKey: String, origin: String, siteOwner: String, databaseHost: String,
        dbUser: String, dbPassword: String, tls: Boolean, remoteSubjects: Boolean): String = """
        APP_ENV=production
        APP_DEBUG=false
        APP_KEY=$appKey
        APP_URL=$origin
        SITE_OWNER=$siteOwner
        DB_CONNECTION=pgsql
        DB_HOST=$databaseHost
        DB_PORT=5432
        DB_DATABASE=firefly
        DB_USERNAME=$dbUser
        DB_PASSWORD=$dbPassword
        PGSQL_SSL_MODE=${if (tls) "verify-full" else "disable"}
        CACHE_STORE=file
        SESSION_DRIVER=file
        COOKIE_SECURE=$tls
        COOKIE_SAMESITE=lax
        AUTHENTICATION_GUARD=${if (remoteSubjects) "remote_user_guard" else "web"}
        MAIL_MAILER=array
        LOG_CHANNEL=stderr
        APP_LOG_LEVEL=warning
        TZ=UTC
        DEFAULT_LANGUAGE=en_US
        DEFAULT_LOCALE=en_US
        FIREFLY_III_PATH=/var/www/html
    """.trimIndent() + "\n"

    fun healthPhp(): String = "<?php http_response_code(200); echo 'ready';\n"

    fun fpmConf(): String = """
                [global]
                pid = /tmp/php-fpm.pid
                error_log = /proc/self/fd/2
                daemonize = no
                [www]
                listen = 0.0.0.0:9000
                pm = ondemand
                pm.max_children = 5
                pm.process_idle_timeout = 10s
                clear_env = no
                catch_workers_output = yes
                php_admin_flag[log_errors] = on
                php_admin_value[error_log] = /proc/self/fd/2
            """.trimIndent() + "\n"

    fun nginxConf(): String = """
                worker_processes 1;
                pid /tmp/nginx.pid;
                error_log /tmp/nginx-error.log warn;
                events { worker_connections 512; }
                http {
                    include /etc/nginx/mime.types;
                    access_log off;
                    client_body_temp_path /tmp/client_body;
                    proxy_temp_path /tmp/proxy;
                    fastcgi_temp_path /tmp/fastcgi;
                    uwsgi_temp_path /tmp/uwsgi;
                    scgi_temp_path /tmp/scgi;
                    server {
                        listen 8080;
                        server_name firefly;
                        root /var/www/html/public;
                        index index.php;
                        client_max_body_size 10m;
                        location = /healthz {
                            include /etc/nginx/fastcgi_params;
                            fastcgi_param SCRIPT_FILENAME /run/secrets/health.php;
                            fastcgi_param HTTP_PROXY "";
                            fastcgi_pass php:9000;
                        }
                        location / { try_files ${'$'}uri ${'$'}uri/ /index.php?${'$'}query_string; }
                        location = /index.php {
                            include /etc/nginx/fastcgi_params;
                            fastcgi_param SCRIPT_FILENAME /var/www/html/public/index.php;
                            fastcgi_param HTTP_AUTHORIZATION ${'$'}http_authorization;
                            fastcgi_param HTTP_PROXY "";
                            fastcgi_pass php:9000;
                        }
                        location ~ \.php${'$'} { return 404; }
                        location ~ /\. { deny all; }
                    }
                }
            """.trimIndent() + "\n"

}
