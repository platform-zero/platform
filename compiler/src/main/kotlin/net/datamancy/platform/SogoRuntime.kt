package net.datamancy.platform

/** Native SQL-authenticated groupware; mail stays disabled unless a separate composite explicitly enables it. */
internal object SogoRuntime {

    fun webEnvironment(): String = "HOME=/tmp\nTZ=UTC\n"

    private fun databaseEnvironment(): String =
        "HOME=/home/sogo\nUSER=sogo\nLOGNAME=sogo\nTZ=UTC\nPGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/db-ca.pem\nLD_LIBRARY_PATH=/usr/local/lib/sogo:/usr/local/lib:/usr/lib\nLD_PRELOAD=/usr/lib/x86_64-linux-gnu/libssl.so.3\n"

    private const val directoryGrant = "GRANT SELECT ON users TO sogo;\n"

    private fun databaseSetup(fixturePgcrypto: Boolean = false): String = """
        CREATE ROLE sogo LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
        CREATE DATABASE sogo;
        REVOKE CONNECT ON DATABASE sogo FROM PUBLIC;
        GRANT CONNECT ON DATABASE sogo TO sogo;
        \connect sogo
    """.trimIndent() + "\n" + (if (fixturePgcrypto) "CREATE EXTENSION pgcrypto;\n" else "") + """
        GRANT USAGE, CREATE ON SCHEMA public TO sogo;
        CREATE TABLE users (c_uid varchar(64) PRIMARY KEY, c_name varchar(64) UNIQUE NOT NULL, c_password text NOT NULL, c_cn varchar(128) NOT NULL, mail varchar(128) NOT NULL);
    """.trimIndent() + "\n"

    internal fun siteInputs(postgresAdmin: String, password: String, domain: String, groupware: String): Map<String, String> =
        mapOf(
            "sogo-db-admin.env" to "PGHOST=postgres\nPGDATABASE=postgres\nPGUSER=postgres\nPGPASSWORD=$postgresAdmin\nPGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\nSOGO_PASSWORD=$password\n",
            "sogo-setup.sql" to "\\getenv app_password SOGO_PASSWORD\n" + databaseSetup() + directoryGrant,
            "sogo.env" to databaseEnvironment() + "SOGO_DB_PASSWORD=$password\n",
            "sogo.conf" to configuration(password, domain, mailEnabled = true, database = "postgres", cache = "memcached",
                webHost = groupware, directoryName = "Private directory"),
            "sogo-apache.conf" to apacheConfig(mailEnabled = true, siteHost = groupware))

    private fun configuration(password: String, domain: String, mailEnabled: Boolean, database: String = "database",
        cache: String = "cache", webHost: String = "groupware", directoryName: String = "Synthetic directory"): String = """
                {
                  SOGoTimeZone = "UTC";
                  SOGoLanguage = "English";
                  SOGoMailDomain = "$domain";
                  SOGoMailSpoolPath = "/home/sogo/spool";
                  SOGoLoginModule = "Calendar";
                  SOGoSuperUsernames = ();
                  SOGoPasswordChangeEnabled = NO;
                  SOGoTrustProxyAuthentication = NO;
                  SOGoXSRFValidationEnabled = YES;
                  SOGoAppointmentSendEMailNotifications = NO;
                  SOGoFoldersSendEMailNotifications = NO;
                  SOGoACLsSendEMailNotifications = NO;
                  SOGoGravatarEnabled = NO;
                  SOGoMailingMechanism = "smtp";
                  SOGoSMTPServer = "${if (mailEnabled) "smtps://mail:2465/?tlsVerifyMode=default" else "smtp://127.0.0.1:9"}";
                  SOGoIMAPServer = "${if (mailEnabled) "imaps://mail:2993/?tlsVerifyMode=default" else "imap://127.0.0.1:9"}";
                  SOGoSMTPAuthenticationType = PLAIN;
                  SOGoForceExternalLoginWithEmail = YES;
                  SOGoMailAuxiliaryUserAccountsEnabled = NO;
                  SOGoSieveScriptsEnabled = NO;
                  SOGoVacationEnabled = NO;
                  SOGoForwardEnabled = NO;
                  SOGoMemcachedHost = "$cache:11211";
                  SOGoProfileURL = "postgresql://sogo:$password@$database:5432/sogo/sogo_user_profile";
                  OCSFolderInfoURL = "postgresql://sogo:$password@$database:5432/sogo/sogo_folder_info";
                  OCSSessionsFolderURL = "postgresql://sogo:$password@$database:5432/sogo/sogo_sessions_folder";
                  OCSAdminURL = "postgresql://sogo:$password@$database:5432/sogo/sogo_admin";
                  SOGoUserSources = ({ type = sql; id = directory; displayName = "$directoryName"; viewURL = "postgresql://sogo:$password@$database:5432/sogo/users"; canAuthenticate = YES; isAddressBook = YES; userPasswordAlgorithm = crypt; });
                  WOPort = "0.0.0.0:20000";
                  WOHttpAllowHost = ("127.0.0.1", "$webHost");
                  WOWorkersCount = 1;
                  WOSessionTimeOut = 15;
                  SOGoMaximumPingInterval = 30;
                  SOGoMaximumSyncInterval = 30;
                  SOGoMaximumSyncResponseSize = 1024;
                }
            """.trimIndent() + "\n"

    private fun apacheConfig(mailEnabled: Boolean, siteHost: String? = null): String {
        val host = siteHost ?: "groupware"
        val authority = siteHost ?: "groupware:8443"
        val hostPattern = authority.replace(".", "[.]")
        // The fragment's native curl uses the internal name. Admit just the existing
        // SOGo readiness GET from this container, not a second browser origin.
        val hostChecks = if (siteHost == null) "RewriteCond %{HTTP_HOST} !^$hostPattern${'$'} [NC]\n" +
            "  RewriteRule ^ - [R=421,L]" else """
            RewriteCond %{HTTP_HOST} !^$hostPattern${'$'} [NC]
            RewriteCond %{HTTP_HOST} !^groupware:8443${'$'} [NC]
            RewriteRule ^ - [R=421,L]
            RewriteCond %{HTTP_HOST} ^groupware:8443${'$'} [NC]
            RewriteCond %{REMOTE_ADDR} !^127[.]0[.]0[.]1${'$'}
            RewriteCond %{REMOTE_ADDR}:%{SERVER_ADDR} !^(.+):\1${'$'}
            RewriteRule ^ - [R=421,L]
            RewriteCond %{HTTP_HOST} ^groupware:8443${'$'} [NC]
            RewriteCond %{REQUEST_METHOD}:%{REQUEST_URI}:%{QUERY_STRING}:%{HTTP:Origin} !^GET:/SOGo/::${'$'}
            RewriteRule ^ - [R=421,L]
        """.trimIndent().replace("\n", "\n  ")
        return """
                ServerRoot /etc/apache2
                DefaultRuntimeDir /tmp
                PidFile /tmp/apache.pid
                Listen 8443
                ServerName $authority
                LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
                LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
                LoadModule authz_host_module /usr/lib/apache2/modules/mod_authz_host.so
                LoadModule mime_module /usr/lib/apache2/modules/mod_mime.so
                LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so
                LoadModule alias_module /usr/lib/apache2/modules/mod_alias.so
                LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
                LoadModule socache_shmcb_module /usr/lib/apache2/modules/mod_socache_shmcb.so
                LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
                LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so
                LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
                LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
                User sogo
                Group sogo
                ErrorLog /dev/stderr
                LogLevel warn
                TypesConfig /etc/mime.types
                TraceEnable Off
                ServerTokens Prod
                ServerSignature Off
                LimitRequestBody 1048576
                SSLSessionCache shmcb:/tmp/ssl-cache(512000)
                <VirtualHost *:8443>
                  SSLEngine On
                  SSLProtocol -all +TLSv1.2 +TLSv1.3
                  SSLCertificateFile /run/secrets/web.pem
                  SSLCertificateKeyFile /run/secrets/web-key.pem
                  SSLStrictSNIVHostCheck On
                  RewriteEngine On
                  @@HOST_CHECKS@@
                  RewriteCond %{HTTP:Origin} !^${'$'}
                  RewriteCond %{HTTP:Origin} !^https://$hostPattern${'$'} [NC]
                  RewriteRule ^ - [F,L]
                  ${if (mailEnabled) "# Private authenticated mail is enabled in this separate composite only" else "RewriteRule ^/SOGo/so/[^/]+/Mail(?:/|${'$'}) - [R=503,L]"}
                  RedirectMatch ^/${'$'} /SOGo/
                  Header always set Referrer-Policy same-origin
                  Header always set X-Content-Type-Options nosniff
                  Header always edit Set-Cookie ^(.*)${'$'} "${'$'}1; Secure; SameSite=Lax"
                  ProxyRequests Off
                  ProxyPreserveHost On
                  ProxyPass /SOGo.woa/WebServerResources/ !
                  ProxyPass /SOGo/WebServerResources/ !
                  Alias /SOGo.woa/WebServerResources/ /usr/lib/GNUstep/SOGo/WebServerResources/
                  Alias /SOGo/WebServerResources/ /usr/lib/GNUstep/SOGo/WebServerResources/
                  <Directory /usr/lib/GNUstep/SOGo/WebServerResources>
                    Options None
                    AllowOverride None
                    Require all granted
                  </Directory>
                  RequestHeader unset x-webobjects-remote-user
                  RequestHeader set x-webobjects-server-port ${if (siteHost == null) 8443 else 443}
                  RequestHeader set x-webobjects-server-name $host
                  RequestHeader set x-webobjects-server-url https://$authority
                  RequestHeader set x-webobjects-server-protocol HTTP/1.0
                  ProxyPass /SOGo http://sogod:20000/SOGo retry=0 connectiontimeout=5 timeout=60
                  ProxyPassReverse /SOGo http://sogod:20000/SOGo
                </VirtualHost>
            """.trimIndent().replace("@@HOST_CHECKS@@", hostChecks).let { config ->
            if (siteHost == null) config else config
                .replace("<VirtualHost *:8443>\n", "<VirtualHost *:8443>\n  ServerAlias groupware\n")
                .replace("  ProxyPreserveHost On\n", "  ProxyPreserveHost On\n  RequestHeader set Host $host\n")
        } + "\n"
    }

}
