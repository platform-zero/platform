package net.datamancy.platform

/** Site-independent inputs reused from the controller producers for the full release revisions. */
internal object GuestStaticApps {
    fun inputs(owner: String, revision: Int): Map<String, String> = when (owner to revision) {
        "bookstack" to 4 -> mapOf(
            "bookstack-closed-registration.php" to BookStackRuntime.closedRegistrationPhp(),
            "bookstack-health.php" to FireflyRuntime.healthPhp(),
            "bookstack-nginx.conf" to BookStackRuntime.releaseNginxConf(),
        )
        "firefly-iii" to 5 -> mapOf(
            "firefly-fpm.conf" to FireflyRuntime.fpmConf(),
            "firefly-health.php" to FireflyRuntime.healthPhp(),
            "firefly-nginx.conf" to FireflyCanonical.nginxConf(),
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
            "huly-redpanda.yaml" to HulyRuntime.canonicalRedpandaYaml(),
            "huly-web.env" to HulyRuntime.webEnv(),
        )
        "seafile" to 2 -> mapOf(
            "seafile-nginx.conf" to SeafileRuntime.canonicalNginxConf(),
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
