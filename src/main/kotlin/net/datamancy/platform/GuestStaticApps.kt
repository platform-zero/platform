package net.datamancy.platform

/** Site-independent inputs reused from the controller producers for the full release revisions. */
internal object GuestStaticApps {
    // Seahub issues absolute file tickets for its one configured FILE_SERVER_ROOT. SeaDroid
    // verifies transfers against its account hostname. Preserve the issued path/token and use
    // the existing native /seafhttp route for native GET ticket requests only (not web links).
    private fun seafileNginx(): String {
        val web = "files.${GuestIdentitySiteInputs.ZONE}"
        val native = "files-native.${GuestIdentitySiteInputs.ZONE}"
        val conf = SeafileRuntime.canonicalNginxConf()
        val proxy = """proxy_set_header Host ${'$'}http_host;
                |            proxy_set_header X-Forwarded-Proto https;""".trimMargin()
        return conf.replace("http {", """http {
            |    map "${'$'}request_method:${'$'}http_x_forwarded_host" ${'$'}transfer_host {
            |        default $web;
            |        "GET:$native" $native;
            |    }""".trimMargin()).replace("        location / {\n", """        location ~ ^/api2/repos/[0-9a-f-]+/(file|upload-link|update-link)/$ {
            |            proxy_pass http://seafile-backend:8000;
            |            $proxy
            |            proxy_set_header Accept-Encoding "";
            |            sub_filter_types application/json;
            |            sub_filter '"https://$web/seafhttp/' '"https://${'$'}transfer_host/seafhttp/';
            |        }
            |        location / {
            |""".trimMargin())
    }

    fun inputs(owner: String, revision: Int): Map<String, String> = when (owner to revision) {
        "bookstack" to 4 -> mapOf(
            "bookstack-closed-registration.php" to BookStackRuntime.closedRegistrationPhp(),
            "bookstack-health.php" to FireflyRuntime.healthPhp(),
            "bookstack-nginx.conf" to BookStackRuntime.releaseNginxConf(),
        )
        "firefly-iii" to 5 -> mapOf(
            "firefly-fpm.conf" to FireflyRuntime.fpmConf(),
            "firefly-health.php" to FireflyRuntime.healthPhp(),
            // Both guest application transports terminate public HTTPS before FPM. Laravel
            // must generate HTTPS redirects without trusting caller-supplied proxy headers.
            "firefly-nginx.conf" to FireflyCanonical.nginxConf().replace(
                "fastcgi_param HTTP_AUTHORIZATION", "fastcgi_param HTTPS on;\n            fastcgi_param HTTP_AUTHORIZATION"),
        )
        "erpnext" to 1 -> mapOf(
            "erp.env" to ErpNextRuntime.serviceEnv(),
            "erp-process-init.py" to processInitSource(),
            "erp-redis-bridge.py" to ErpNextRuntime.releaseRedisBridgeSource(),
        )
        "huly" to 1 -> mapOf(
            "huly-cockroach.env" to HulyRuntime.cockroachEnv(),
            "huly-elastic.env" to HulyRuntime.elasticEnv(),
            "huly-huly-kafka-bridge.cjs" to HulyRuntime.kafkaBridgeSource(),
            "huly-huly-kvs-proxy.cjs" to HulyRuntime.canonicalKvsProxySource(),
            "huly-huly-timers.cjs" to HulyRuntime.timersSource(),
            "huly-web.env" to HulyRuntime.webEnv(),
        )
        "seafile" to 2 -> mapOf(
            "seafile-nginx.conf" to seafileNginx(),
            "seafile-process-init.py" to processInitSource(),
            "seafile-seafile-web.py" to SeafileRuntime.webSource(),
        )
        "onlyoffice" to 1 -> mapOf(
            "onlyoffice-office.env" to OfficeRuntime.serviceEnv(),
            "onlyoffice-office-log.json" to OfficeRuntime.logJson(),
            "onlyoffice-process-init.py" to processInitSource(),
        )
        else -> emptyMap()
    }
}
