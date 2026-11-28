package net.datamancy.appliance.contracts

import kotlinx.serialization.Serializable
import net.datamancy.platform.DependencyOrder

@Serializable enum class ProbeKind { HTTP_200, MEMCACHED_VERSION, MARIADB_TLS, OPENBAO_TLS, OPERATOR_TASK, QBITTORRENT_AUTH, VALKEY_ACL }
@Serializable enum class SiteInitializer { MARIADB_TLS_V1, DONETICK_LOCAL_V1, SEARXNG_CORPUS_V1, HOMEASSISTANT_LOCAL_V1, OPENBAO_RAFT_V1, KOPIA_REPOSITORY_V1, QBITTORRENT_LOCAL_V1, JUPYTER_NOTEBOOK_LOCAL_V1, VALKEY_CONSUMERS_V1, BOOKSTACK_LOCAL_V1, CROWDSEC_LOCAL_V1 }

@Serializable data class ServiceProbe(val kind: ProbeKind, val port: Int, val path: String = "/") {
    fun checked() = apply {
        require(kind == ProbeKind.OPERATOR_TASK || port in 1024..65535)
        require(when (kind) {
            ProbeKind.HTTP_200 -> path.matches(Regex("/[a-zA-Z0-9_./-]{0,100}")) && ".." !in path
            ProbeKind.MEMCACHED_VERSION -> path == "/"
            ProbeKind.MARIADB_TLS -> path == "/" && port == 3306
            ProbeKind.OPENBAO_TLS -> path == "/" && port == 8200
            ProbeKind.OPERATOR_TASK -> path == "/" && port == 0
            ProbeKind.VALKEY_ACL -> path == "/" && port == 6379
            ProbeKind.QBITTORRENT_AUTH -> path == "/api/v2/app/preferences" && port == 8088
        }) { "unsupported health probe" }
    }
}

/** Inputs for the appliance service renderer. */
@Serializable data class ApplianceProcess(
    val entrypoint: String,
    val arguments: List<String>,
    val memoryMiB: Int,
    val probe: ServiceProbe,
    val config: List<String> = emptyList(),
    val state: Boolean = false,
    val network: String? = null,
    val inheritImageEnvironment: Boolean = true,
    val initializer: SiteInitializer? = null,
)

/** A null process denotes a legacy template-backed service. */
@Serializable data class SelectedService(
    val graphId: String, val revision: Int, val dependencies: List<String>, val process: ApplianceProcess? = null,
)

object ApplianceSelection {
    val slug = Regex("[a-z][a-z0-9]*(?:-[a-z0-9]+)*")

    val legacy = mapOf("caddy" to "private-caddy", "valkey" to "shared-valkey-acl")

    fun unit(id: String) = "p0-slice-$id.container"
    fun service(id: String) = "p0-slice-$id.service"
    fun config(id: String, name: String) = "$id-${name.replace('/', '.')}"
    fun network(id: String) = "p0-slice-$id.network"
    fun operatorTask(spec: SelectedService) = spec.process?.initializer == SiteInitializer.KOPIA_REPOSITORY_V1
    fun member(id: String, spec: SelectedService) = if (operatorTask(spec)) "$id.task" else unit(id)
    fun ownsState(id: String, spec: SelectedService) = spec.process?.let { it.state || it.initializer != null } ?: (id == "valkey")

    fun order(selected: Map<String, SelectedService>): List<String> =
        DependencyOrder.resolve(selected.mapValues { it.value.dependencies })

    /** Render the selected service's Quadlet or operator task. */
    fun generated(id: String, spec: SelectedService, image: String): String = buildString {
        val p = requireNotNull(spec.process)
        if (operatorTask(spec)) {
            append("p0-kopia-repository-v1\nimage=$image\noperations=init,snapshot,restore\n")
            return@buildString
        }
        append("[Unit]\nDescription=P0 appliance $id\nRequiresMountsFor=/var/lib/p0\n")
        for (dep in spec.dependencies.sorted()) append("Requires=${service(dep)}\nAfter=${service(dep)}\n")
        append("\n[Container]\nContainerName=p0-slice-$id\nImage=$image\nPull=never\nUser=10000:10000\n")
        append("NoNewPrivileges=true\nDropCapability=all\nReadOnly=true\nPidsLimit=256\n")
        append("PodmanArgs=--memory=${p.memoryMiB}m --memory-swap=${p.memoryMiB}m --image-volume=ignore")
        if (!p.inheritImageEnvironment) append(" --unsetenv-all")
        append("\nWorkingDir=/\n")
        append("Network=${p.network?.let(::network) ?: "none"}\n")
        if (p.network != null) append("NetworkAlias=$id\n")
        when (p.initializer) {
            SiteInitializer.MARIADB_TLS_V1 -> {
                append("Volume=/var/lib/p0/state/$id/data:/p0/data:rw\nVolume=/var/lib/p0/state/$id/tls:/p0/tls:ro\n")
                append("Entrypoint=/usr/sbin/mariadbd\nExec=--no-defaults --datadir=/p0/data --socket=/tmp/mariadb.sock ")
                append("--pid-file=/tmp/mariadb.pid --port=3306 --bind-address=0.0.0.0 --skip-name-resolve ")
                append("--ssl-ca=/p0/tls/ca.pem --ssl-cert=/p0/tls/server.pem --ssl-key=/p0/tls/server.key ")
                append("--require-secure-transport=ON --skip-log-bin --general-log=0 --slow-query-log=0 ")
                append("--innodb-buffer-pool-size=32M --max-connections=20 --performance-schema=OFF\n")
            }
            SiteInitializer.DONETICK_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/$id/data:/p0/state:rw\n")
                append("Volume=/var/lib/p0/state/$id/selfhosted.yaml:/config/selfhosted.yaml:ro\n")
                append("Environment=DT_ENV=selfhosted\nEnvironment=DT_SQLITE_PATH=/p0/state/donetick.db\n")
                append("Entrypoint=/donetick\n")
            }
            SiteInitializer.SEARXNG_CORPUS_V1 -> {
                append("Volume=/var/lib/p0/state/$id/search:/p0/search:ro\n")
                append("Environment=SEARXNG_SETTINGS_PATH=/p0/search/settings.yml\nEnvironment=__SEARXNG_SETTINGS_PATH=/p0/search/settings.yml\n")
                append("Environment=SEARXNG_DATA_PATH=/tmp\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONPATH=/p0/search:/usr/local/searxng\n")
                append("Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
                append("Environment=GRANIAN_INTERFACE=wsgi\nEnvironment=GRANIAN_HOST=127.0.0.1\nEnvironment=GRANIAN_PORT=8080\nEnvironment=GRANIAN_WORKERS=1\n")
                append("Entrypoint=/usr/local/searxng/.venv/bin/granian\nExec=p0_search:app\n")
            }
            SiteInitializer.HOMEASSISTANT_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/$id/data:/p0/state:rw\n")
                append("Volume=/var/lib/p0/state/$id/configuration.yaml:/p0/state/configuration.yaml:ro\n")
                append("Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
                append("Environment=HOME=/p0/state\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=LANG=C.UTF-8\n")
                append("Entrypoint=/usr/local/bin/python3\nExec=-m homeassistant --config /p0/state --skip-pip\n")
            }
            SiteInitializer.OPENBAO_RAFT_V1 -> {
                append("Volume=/var/lib/p0/state/$id/data:/bao/data:rw\n")
                append("Volume=/var/lib/p0/state/$id/tls:/bao/tls:ro\n")
                append("Volume=/var/lib/p0/state/$id/server.hcl:/bao/server.hcl:ro\n")
                append("Environment=HOME=/tmp\nEnvironment=BAO_ADDR=https://127.0.0.1:8200\n")
                append("Environment=BAO_CACERT=/bao/tls/ca.pem\n")
                append("Entrypoint=/usr/bin/bao\nExec=server -config=/bao/server.hcl\n")
            }
            SiteInitializer.KOPIA_REPOSITORY_V1 -> error("operator task has no daemon")
            SiteInitializer.CROWDSEC_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/$id/config:/p0/config:ro\n")
                append("Volume=/var/lib/p0/state/$id/logs:/p0/logs:ro\n")
                append("Volume=/var/lib/p0/state/$id/data:/p0/data:rw\n")
                append("Entrypoint=/usr/local/bin/crowdsec\nExec=-c /p0/config/config.yaml\n")
            }
            SiteInitializer.VALKEY_CONSUMERS_V1 -> {
                append("Volume=/var/lib/p0/state/$id/data:/data:rw\n")
                append("Volume=/var/lib/p0/state/$id/users.acl:/p0/users.acl:ro\n")
                append("Volume=/var/lib/p0/state/$id/server.conf:/p0/server.conf:ro\n")
                append("Entrypoint=/usr/local/bin/valkey-server\nExec=/p0/server.conf\n")
            }
            SiteInitializer.BOOKSTACK_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/$id/config:/config:rw\n")
                append("Volume=/var/lib/p0/state/$id/storage:/app/www/storage:rw\n")
                append("Volume=/var/lib/p0/state/$id/cache:/app/www/bootstrap/cache:rw\n")
                append("Volume=/var/lib/p0/state/$id/runtime.env:/config/www/.env:ro\n")
                append("Volume=/var/lib/p0/state/$id/web:/p0/web:ro\n")
                append("Volume=/var/lib/p0/state/mariadb/tls/ca.pem:/p0/ca.pem:ro\n")
                append("Entrypoint=/bin/sh\nExec=/p0/web/run\n")
            }
            SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/$id/work:/p0/work:rw\nVolume=/var/lib/p0/state/$id/token:/p0/token:ro\n")
                append("Environment=HOME=/tmp\nEnvironment=USER=p0notebook\nEnvironment=PATH=/opt/conda/bin:/usr/bin:/bin\n")
                append("Environment=JUPYTER_TOKEN_FILE=/p0/token\nEnvironment=JUPYTER_RUNTIME_DIR=/tmp/jupyter-runtime\n")
                append("Entrypoint=/opt/conda/bin/jupyter-lab\nExec=--ServerApp.ip=127.0.0.1 --ServerApp.port=8888 --ServerApp.port_retries=0 ")
                append("--ServerApp.root_dir=/p0/work --ServerApp.open_browser=False --ServerApp.use_redirect_file=False ")
                append("--ServerApp.allow_remote_access=False --ServerApp.terminals_enabled=False --ServerApp.log_level=CRITICAL\n")
            }
            SiteInitializer.QBITTORRENT_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/$id/profile:/config:rw\nVolume=/var/lib/p0/state/$id/downloads:/downloads:rw\n")
                append("Environment=HOME=/config\nEnvironment=XDG_CONFIG_HOME=/config\nEnvironment=XDG_DATA_HOME=/config\n")
                append("Entrypoint=/app/qbittorrent-nox\nExec=--webui-port=8088 --torrenting-port=16881\n")
            }
            null -> {
                if (p.state) append("Volume=/var/lib/p0/state/$id:/p0/state:rw\n")
                p.config.sorted().forEach { append("Volume=/run/p0-slice/${config(id, it)}:/etc/p0/$it:ro\n") }
                append("Entrypoint=${p.entrypoint}\nExec=${p.arguments.joinToString(" ")}\n")
            }
        }
        append("\n[Service]\nRestart=on-failure\nTimeoutStartSec=90\nTimeoutStopSec=45\n")
    }

    fun networks(selected: Map<String, SelectedService>): Map<String, String> = selected.values
        .mapNotNull { it.process?.network }.distinct().sorted().associate { id ->
            network(id) to "[Network]\nNetworkName=p0-slice-$id\nDriver=bridge\nInternal=true\n"
        }
}
