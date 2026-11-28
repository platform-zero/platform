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

/** The only new daemon shape currently authorized. No caller-supplied host paths, scripts,
 * environment, publishes, special capabilities, privileges, or systemd/Podman directives. */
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

/** A null process denotes an exact legacy Caddy/Valkey unit, not a generic escape hatch. */
@Serializable data class SelectedService(
    val graphId: String, val revision: Int, val dependencies: List<String>, val process: ApplianceProcess? = null,
)

object ApplianceSelection {
    val slug = Regex("[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
    private fun validName(id: String) = slug.matches(id)
    private val argv = Regex("[A-Za-z0-9_./:=,+-]+")
    private val executable = Regex("/(?:[A-Za-z0-9_+-]+/)*[A-Za-z0-9_+-]+")
    const val MARIADB_MANIFEST = "sha256:6c65a843396dc6c78dd0da19eccaa0a91d25d9d26a4c2afcb75010ac3f59f5ea"
    const val MARIADB_IMAGE = "72b6ab51626b71b6118295b90c9408e537ff1cfdaa0b35c9930e8c2ee49a47bf"
    private val mariaProcess = ApplianceProcess("/usr/sbin/mariadbd", emptyList(), 384,
        ServiceProbe(ProbeKind.MARIADB_TLS, 3306), state = true, network = "db",
        inheritImageEnvironment = false, initializer = SiteInitializer.MARIADB_TLS_V1)

    private val donetickProcess = ApplianceProcess("/donetick", emptyList(), 192,
        ServiceProbe(ProbeKind.HTTP_200, 2021), state = true,
        inheritImageEnvironment = false, initializer = SiteInitializer.DONETICK_LOCAL_V1)

    const val SEARXNG_MANIFEST = "sha256:e2ee9d55b73ce5b531b3d7b9aca3578c7517b3762a2a6153bee28b2645dda51e"
    const val SEARXNG_IMAGE = "f4be4b8a3b026d66d561b83fc345a9daa052933a48a770bd0250cf5364ad651b"
    private val searxngProcess = ApplianceProcess("/usr/local/searxng/.venv/bin/granian", emptyList(), 256,
        ServiceProbe(ProbeKind.HTTP_200, 8080, "/healthz"), state = true,
        inheritImageEnvironment = false, initializer = SiteInitializer.SEARXNG_CORPUS_V1)

    private val homeProcess = ApplianceProcess("/usr/local/bin/python3", emptyList(), 768,
        ServiceProbe(ProbeKind.HTTP_200, 8123, "/manifest.json"), state = true,
        inheritImageEnvironment = false, initializer = SiteInitializer.HOMEASSISTANT_LOCAL_V1)

    const val OPENBAO_MANIFEST = "sha256:a78eb12a9fc7a3ebb4bec1724e2bdd6a28e33394820641d061166919a3f1866b"
    const val OPENBAO_IMAGE = "9089bc6d4aac6d69317f2faf7935135a6b48f949565b03c08677a7f15ff2454f"
    private val baoProcess = ApplianceProcess("/usr/bin/bao", emptyList(), 512,
        ServiceProbe(ProbeKind.OPENBAO_TLS, 8200), state = true,
        inheritImageEnvironment = false, initializer = SiteInitializer.OPENBAO_RAFT_V1)

    const val KOPIA_MANIFEST = "sha256:83d8bc7bce313dd8b2c17771b5f3f804e18e79ad7d7cc6bc994ff5872374794d"
    const val KOPIA_IMAGE = "3033ab0726ec64ff091d7f584f52987390e59eb7d30ca16bd36fcdc34c58ad96"
    private val kopiaProcess = ApplianceProcess("/bin/kopia", emptyList(), 384,
        ServiceProbe(ProbeKind.OPERATOR_TASK, 0), state = true,
        inheritImageEnvironment = false, initializer = SiteInitializer.KOPIA_REPOSITORY_V1)

    const val QBITTORRENT_MANIFEST = "sha256:236a7a3a81a3706182ae1f12ee55aa3781c753963e680b2d9c8e55541686d0ce"
    const val QBITTORRENT_IMAGE = "d4f0b8622da58717c2baa61cc05e3d597b72032121a2cba9af29f0e334461346"
    val qbittorrentProbe = ServiceProbe(ProbeKind.QBITTORRENT_AUTH, 8088, "/api/v2/app/preferences")
    private val qbittorrentProcess = ApplianceProcess("/app/qbittorrent-nox", emptyList(), 320,
        qbittorrentProbe, state = true, inheritImageEnvironment = false, initializer = SiteInitializer.QBITTORRENT_LOCAL_V1)

    const val NOTEBOOK_MANIFEST = "sha256:fddc6a64838e4616cef65ea31bcd41e49d9edcbad01d841135b53b3513649b71"
    const val NOTEBOOK_IMAGE = "c3b72b81e090326bba44fd9ec4229941aa07050c67d12b00f8558cd2b5096463"
    val notebookProbe = ServiceProbe(ProbeKind.HTTP_200, 8888, "/api")
    private val notebookProcess = ApplianceProcess("/opt/conda/bin/jupyter-lab", emptyList(), 768,
        notebookProbe, state = true, inheritImageEnvironment = false, initializer = SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1)

    const val VALKEY_MANIFEST = "sha256:a4d999bf67c51f2b4adef2667f2704ae8a7ada37e6e1eddd594044d8a2aac93f"
    const val VALKEY_IMAGE = "acfb305644a8fa9c07cf6d3a304e8ef90457bdc14e693f341adf7e2ee459bdf3"
    private val valkeyAppProcess = ApplianceProcess("/usr/local/bin/valkey-server", emptyList(), 128,
        ServiceProbe(ProbeKind.VALKEY_ACL, 6379), state = true, network = "cache",
        inheritImageEnvironment = false, initializer = SiteInitializer.VALKEY_CONSUMERS_V1)

    const val BOOKSTACK_MANIFEST = "sha256:b7c7030d23f421ec2a64cd16f505ec315d1ed66ce9870bd2c1c4513e38282e28"
    const val BOOKSTACK_IMAGE = "5105ec6915afd3f6ed521f4124d9cb064a49600bbc834c2a439634af1fd585f7"
    val bookstackProbe = ServiceProbe(ProbeKind.HTTP_200, 8088, "/login")
    private val bookstackProcess = ApplianceProcess("/bin/sh", emptyList(), 512,
        bookstackProbe, state = true, network = "db", inheritImageEnvironment = false, initializer = SiteInitializer.BOOKSTACK_LOCAL_V1)

    const val CROWDSEC_MANIFEST = "sha256:2191029f82fce28971706f146cd0cde20a5d39dc9a0ccef7dfffc503d74bc707"
    const val CROWDSEC_IMAGE = "5b37d0928f5b8600d2a09b1414471f77cbf2615be5e403311e66eb188852b018"
    private val crowdsecProcess = ApplianceProcess("/usr/local/bin/crowdsec", emptyList(), 384,
        ServiceProbe(ProbeKind.HTTP_200, 8087, "/health"), state = true,
        inheritImageEnvironment = false, initializer = SiteInitializer.CROWDSEC_LOCAL_V1)

    fun checkInitializerImage(spec: SelectedService, image: SliceImage) {
        // These guest helpers invoke the image by a fixed ID.
        when (spec.process?.initializer) {
            SiteInitializer.CROWDSEC_LOCAL_V1 -> require(image.id == CROWDSEC_IMAGE) {
                "CrowdSec recipe requires its helper image"
            }
            SiteInitializer.BOOKSTACK_LOCAL_V1 -> require(image.id == BOOKSTACK_IMAGE) {
                "BookStack recipe requires its helper image"
            }
            SiteInitializer.MARIADB_TLS_V1 -> require(image.id == MARIADB_IMAGE) {
                "mariadb initializer requires its helper image"
            }
            SiteInitializer.SEARXNG_CORPUS_V1 -> require(image.id == SEARXNG_IMAGE) {
                "searxng initializer requires its helper image"
            }
            SiteInitializer.KOPIA_REPOSITORY_V1 -> require(image.id == KOPIA_IMAGE) {
                "Kopia task requires its command image"
            }
            else -> Unit
        }
    }
    private val configName = Regex("(?:[a-z][a-z0-9-]*/)*[a-z][a-z0-9-]*\\.(?:conf|yaml|yml|json|alloy)")
    val legacy = mapOf("caddy" to "private-caddy", "valkey" to "shared-valkey-acl")
    private val legacyConfigs = mapOf("caddy" to "Caddyfile", "valkey" to "valkey.conf")

    fun unit(id: String) = "p0-slice-$id.container"
    fun service(id: String) = "p0-slice-$id.service"
    fun config(id: String, name: String) = "$id-${name.replace('/', '.')}"
    fun network(id: String) = "p0-slice-$id.network"
    fun operatorTask(spec: SelectedService) = spec.process?.initializer == SiteInitializer.KOPIA_REPOSITORY_V1
    fun member(id: String, spec: SelectedService) = if (operatorTask(spec)) "$id.task" else unit(id)
    fun files(id: String, spec: SelectedService): Set<String> = setOf(member(id, spec)) +
        (spec.process?.config?.map { config(id, it) } ?: listOf(legacyConfigs.getValue(id)))
    fun ownsState(id: String, spec: SelectedService) = spec.process?.state ?: (id == "valkey")

    fun order(selected: Map<String, SelectedService>): List<String> {
        require(selected.isNotEmpty() && selected.keys.all(::validName) &&
            selected.values.map { it.graphId }.distinct().size == selected.size) { "invalid selected service set" }
        for ((id, spec) in selected) {
            require(validName(spec.graphId) && spec.revision > 0 &&
                spec.dependencies.distinct().size == spec.dependencies.size && selected.keys.containsAll(spec.dependencies)) {
                "$id: invalid graph identity or missing dependency"
            }
            val p = spec.process
            require(spec.dependencies.none { operatorTask(selected.getValue(it)) }) { "cannot depend on an operator task" }
            if (p == null) {
                require(id in legacy && spec.dependencies.isEmpty()) { "unsupported legacy descriptor" }
                continue
            }
            require(executable.matches(p.entrypoint) &&
                p.arguments.all { argv.matches(it) && ".." !in it } && p.memoryMiB > 0) {
                "$id: invalid executable, arguments or memory limit"
            }
            require(p.config.distinct().size == p.config.size && p.config.all(configName::matches))
            require(p.network == null || validName(p.network))
            when (p.initializer) {
                SiteInitializer.MARIADB_TLS_V1 -> require(p == mariaProcess && id == "mariadb") { "invalid mariadb initializer contract" }
                SiteInitializer.DONETICK_LOCAL_V1 -> require(p == donetickProcess && id == "donetick") { "invalid donetick initializer contract" }
                SiteInitializer.SEARXNG_CORPUS_V1 -> require(p == searxngProcess && id == "searxng") { "invalid searxng initializer contract" }
                SiteInitializer.HOMEASSISTANT_LOCAL_V1 -> require(p == homeProcess && id == "homeassistant") { "invalid homeassistant initializer contract" }
                SiteInitializer.OPENBAO_RAFT_V1 -> require(p == baoProcess && id == "openbao") { "invalid openbao initializer contract" }
                SiteInitializer.KOPIA_REPOSITORY_V1 -> require(p == kopiaProcess && id == "kopia" && spec.dependencies.isEmpty()) { "invalid Kopia task contract" }
                SiteInitializer.QBITTORRENT_LOCAL_V1 -> require(p == qbittorrentProcess && id == "qbittorrent") { "invalid qBittorrent initializer contract" }
                SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1 -> require(p == notebookProcess && id == "jupyter-notebook") { "invalid Notebook recipe contract" }
                SiteInitializer.CROWDSEC_LOCAL_V1 -> require(p == crowdsecProcess && id == "crowdsec") { "invalid CrowdSec offline closure" }
                SiteInitializer.VALKEY_CONSUMERS_V1 -> require(p == valkeyAppProcess && id == "valkey-app") { "invalid Valkey consumer contract" }
                SiteInitializer.BOOKSTACK_LOCAL_V1 -> require(p == bookstackProcess && id == "bookstack" &&
                    "mariadb" in spec.dependencies &&
                    selected.getValue("mariadb").process == mariaProcess) { "invalid BookStack closure" }
                null -> Unit
            }
        }
        val members = selected.flatMap { (id, spec) -> files(id, spec) }
        require(members.distinct().size == members.size && selected.values.none { spec ->
            spec.process?.network?.let { "$it-network" in selected } == true
        }) { "selected file or generated unit collision" }
        return DependencyOrder.resolve(selected.mapValues { it.value.dependencies })
    }

    /** Deterministic unit rendering, shared by build and admission. All host effects are fixed here. */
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
                append("Volume=/var/lib/p0/state/mariadb/data:/p0/data:rw\nVolume=/var/lib/p0/state/mariadb/tls:/p0/tls:ro\n")
                append("Entrypoint=/usr/sbin/mariadbd\nExec=--no-defaults --datadir=/p0/data --socket=/tmp/mariadb.sock ")
                append("--pid-file=/tmp/mariadb.pid --port=3306 --bind-address=0.0.0.0 --skip-name-resolve ")
                append("--ssl-ca=/p0/tls/ca.pem --ssl-cert=/p0/tls/server.pem --ssl-key=/p0/tls/server.key ")
                append("--require-secure-transport=ON --skip-log-bin --general-log=0 --slow-query-log=0 ")
                append("--innodb-buffer-pool-size=32M --max-connections=20 --performance-schema=OFF\n")
            }
            SiteInitializer.DONETICK_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/donetick/data:/p0/state:rw\n")
                append("Volume=/var/lib/p0/state/donetick/selfhosted.yaml:/config/selfhosted.yaml:ro\n")
                append("Environment=DT_ENV=selfhosted\nEnvironment=DT_SQLITE_PATH=/p0/state/donetick.db\n")
                append("Entrypoint=/donetick\n")
            }
            SiteInitializer.SEARXNG_CORPUS_V1 -> {
                append("Volume=/var/lib/p0/state/searxng/search:/p0/search:ro\n")
                append("Environment=SEARXNG_SETTINGS_PATH=/p0/search/settings.yml\nEnvironment=__SEARXNG_SETTINGS_PATH=/p0/search/settings.yml\n")
                append("Environment=SEARXNG_DATA_PATH=/tmp\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONPATH=/p0/search:/usr/local/searxng\n")
                append("Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
                append("Environment=GRANIAN_INTERFACE=wsgi\nEnvironment=GRANIAN_HOST=127.0.0.1\nEnvironment=GRANIAN_PORT=8080\nEnvironment=GRANIAN_WORKERS=1\n")
                append("Entrypoint=/usr/local/searxng/.venv/bin/granian\nExec=p0_search:app\n")
            }
            SiteInitializer.HOMEASSISTANT_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/homeassistant/data:/p0/state:rw\n")
                append("Volume=/var/lib/p0/state/homeassistant/configuration.yaml:/p0/state/configuration.yaml:ro\n")
                append("Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
                append("Environment=HOME=/p0/state\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=LANG=C.UTF-8\n")
                append("Entrypoint=/usr/local/bin/python3\nExec=-m homeassistant --config /p0/state --skip-pip\n")
            }
            SiteInitializer.OPENBAO_RAFT_V1 -> {
                append("Volume=/var/lib/p0/state/openbao/data:/bao/data:rw\n")
                append("Volume=/var/lib/p0/state/openbao/tls:/bao/tls:ro\n")
                append("Volume=/var/lib/p0/state/openbao/server.hcl:/bao/server.hcl:ro\n")
                append("Environment=HOME=/tmp\nEnvironment=BAO_ADDR=https://127.0.0.1:8200\n")
                append("Environment=BAO_CACERT=/bao/tls/ca.pem\n")
                append("Entrypoint=/usr/bin/bao\nExec=server -config=/bao/server.hcl\n")
            }
            SiteInitializer.KOPIA_REPOSITORY_V1 -> error("operator task has no daemon")
            SiteInitializer.CROWDSEC_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/crowdsec/config:/p0/config:ro\n")
                append("Volume=/var/lib/p0/state/crowdsec/logs:/p0/logs:ro\n")
                append("Volume=/var/lib/p0/state/crowdsec/data:/p0/data:rw\n")
                append("Entrypoint=/usr/local/bin/crowdsec\nExec=-c /p0/config/config.yaml\n")
            }
            SiteInitializer.VALKEY_CONSUMERS_V1 -> {
                append("Volume=/var/lib/p0/state/valkey-app/data:/data:rw\n")
                append("Volume=/var/lib/p0/state/valkey-app/users.acl:/p0/users.acl:ro\n")
                append("Volume=/var/lib/p0/state/valkey-app/server.conf:/p0/server.conf:ro\n")
                append("Entrypoint=/usr/local/bin/valkey-server\nExec=/p0/server.conf\n")
            }
            SiteInitializer.BOOKSTACK_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/bookstack/config:/config:rw\n")
                append("Volume=/var/lib/p0/state/bookstack/storage:/app/www/storage:rw\n")
                append("Volume=/var/lib/p0/state/bookstack/cache:/app/www/bootstrap/cache:rw\n")
                append("Volume=/var/lib/p0/state/bookstack/runtime.env:/config/www/.env:ro\n")
                append("Volume=/var/lib/p0/state/bookstack/web:/p0/web:ro\n")
                append("Volume=/var/lib/p0/state/mariadb/tls/ca.pem:/p0/ca.pem:ro\n")
                append("Entrypoint=/bin/sh\nExec=/p0/web/run\n")
            }
            SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/jupyter-notebook/work:/p0/work:rw\nVolume=/var/lib/p0/state/jupyter-notebook/token:/p0/token:ro\n")
                append("Environment=HOME=/tmp\nEnvironment=USER=p0notebook\nEnvironment=PATH=/opt/conda/bin:/usr/bin:/bin\n")
                append("Environment=JUPYTER_TOKEN_FILE=/p0/token\nEnvironment=JUPYTER_RUNTIME_DIR=/tmp/jupyter-runtime\n")
                append("Entrypoint=/opt/conda/bin/jupyter-lab\nExec=--ServerApp.ip=127.0.0.1 --ServerApp.port=8888 --ServerApp.port_retries=0 ")
                append("--ServerApp.root_dir=/p0/work --ServerApp.open_browser=False --ServerApp.use_redirect_file=False ")
                append("--ServerApp.allow_remote_access=False --ServerApp.terminals_enabled=False --ServerApp.log_level=CRITICAL\n")
            }
            SiteInitializer.QBITTORRENT_LOCAL_V1 -> {
                append("Volume=/var/lib/p0/state/qbittorrent/profile:/config:rw\nVolume=/var/lib/p0/state/qbittorrent/downloads:/downloads:rw\n")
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
