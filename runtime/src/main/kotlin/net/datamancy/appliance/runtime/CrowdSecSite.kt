package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.readBounded

/** Pinned engine and its packaged Grok patterns, without guest hub downloads, firewall or forwarding. */
internal object CrowdSecSite {
    private const val marker = "crowdsec-local-v1\n"
    private const val uid = SiteCustody.SERVICE_UID
    private const val patterns = "/staging/etc/crowdsec/patterns"
    private val configs = mapOf(
        "config.yaml" to """
            common:
              daemonize: false
              log_media: stdout
              log_level: warning
              log_dir: /tmp
            config_paths:
              config_dir: /p0/config
              data_dir: /p0/data
              hub_dir: /staging/etc/crowdsec/hub
              index_path: /staging/etc/crowdsec/hub/.index.json
              notification_dir: /p0/config/notifications
              plugin_dir: /usr/local/lib/crowdsec/plugins
            crowdsec_service:
              acquisition_path: /p0/config/acquis.yaml
              parser_routines: 1
            cscli:
              output: human
              color: 'no'
            db_config:
              log_level: warning
              type: sqlite
              db_path: /p0/data/crowdsec.db
              flush:
                max_items: 1000
                max_age: 1d
            api:
              client:
                credentials_path: /p0/data/local-api.yaml
              server:
                enable: true
                log_level: warning
                listen_uri: '127.0.0.1:8087'
                profiles_path: /p0/config/profiles.yaml
                trusted_ips: [127.0.0.1]
            prometheus:
              enabled: false
        """.trimIndent(),
        "profiles.yaml" to """
            name: fixture
            filters:
              - Alert.Remediation == true && Alert.GetScope() == 'Ip'
            decisions:
              - type: ban
                duration: 30m
            on_success: break
        """.trimIndent(),
        "acquis.yaml" to """
            source: file
            filenames: [/p0/logs/http.log]
            labels:
              type: p0-fixture-http
        """.trimIndent(),
        "parsers/s01-parse/fixture.yaml" to """
            name: p0/fixture-http
            description: Synthetic appliance fixture only
            filter: "evt.Line.Labels.type == 'p0-fixture-http'"
            onsuccess: next_stage
            nodes:
              - grok:
                  pattern: '%{TIMESTAMP_ISO8601:timestamp} %{IP:source_ip} %{INT:status} %{WORD:method} %{NOTSPACE:path}'
                  apply_on: Line.Raw
            statics:
              - target: evt.StrTime
                expression: evt.Parsed.timestamp
              - meta: source_ip
                expression: evt.Parsed.source_ip
              - meta: log_type
                value: p0_fixture_http
              - meta: http_status
                expression: evt.Parsed.status
              - meta: service
                value: fixture-http
        """.trimIndent(),
        "scenarios/fixture.yaml" to """
            type: leaky
            name: p0/fixture-http-burst
            description: Synthetic local repeated unauthorized requests
            filter: "evt.Meta.log_type == 'p0_fixture_http' && evt.Meta.http_status == '401'"
            leakspeed: 1m
            capacity: 2
            groupby: evt.Meta.source_ip
            blackhole: 5m
            labels:
              service: fixture-http
              type: bruteforce
              remediation: true
        """.trimIndent(),
    )

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { root ->
        SiteCustody.owner(Files.createDirectory(root.resolve("data")), uid, "rwx------")
        for (dir in listOf("config", "config/parsers", "config/parsers/s01-parse", "config/scenarios", "config/notifications", "logs")) {
            SiteCustody.owner(Files.createDirectory(root.resolve(dir)), 0, "rwxr-xr-x")
        }
        Files.createSymbolicLink(root.resolve("config/patterns"), Path.of(patterns))
        for ((name, text) in configs) publicFile(root.resolve("config/$name"), "$text\n")
        publicFile(root.resolve("logs/http.log"), "")
        val prefix = listOf("/usr/bin/podman", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--timeout=25",
            "--user=$uid:$uid", "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=96", "--memory=256m",
            "--memory-swap=256m", "--image-volume=ignore", "--unsetenv-all", "--log-driver=none",
            "--volume=$root/config:/p0/config:ro", "--volume=$root/data:/p0/data:rw",
            "--entrypoint=/usr/local/bin/cscli", ApplianceSelection.CROWDSEC_IMAGE, "-c", "/p0/config/config.yaml")
        check(SiteCustody.quietCommand(prefix + listOf("machines", "add", "p0-fixture", "--auto",
            "--url", "http://127.0.0.1:8087/", "--file", "/p0/data/local-api.yaml"), 28) != null) {
            "CrowdSec offline machine enrollment failed"
        }
        val bouncer = SiteCustody.quietCommand(prefix + listOf("bouncers", "add", "p0-reader", "-o", "raw"), 28, capture = true)
        check(bouncer?.trim()?.matches(Regex("[a-zA-Z0-9_-]{24,128}")) == true) { "CrowdSec read-only API enrollment failed" }
        SiteCustody.secretFile(root.resolve("reader-key"), bouncer.trim())
        SiteCustody.owner(root.resolve("data/local-api.yaml"), uid, "rw-------")
    }

    private fun publicFile(file: Path, text: String) {
        SiteCustody.secretFile(file, text)
        SiteCustody.owner(file, 0, "rw-r--r--")
    }

    private fun validate(root: Path) {
        SiteCustody.initialized(root, marker)
        SiteCustody.checkPath(root.resolve("data"), uid, "rwx------", true)
        SiteCustody.checkPath(root.resolve("data/local-api.yaml"), uid, "rw-------")
        require(Files.isRegularFile(root.resolve("data/crowdsec.db"), NOFOLLOW_LINKS)) { "CrowdSec database missing" }
        SiteCustody.checkPath(root.resolve("reader-key"), 0, "rw-------")
        require(readBounded(root.resolve("reader-key"), 128).decodeToString().matches(Regex("[a-zA-Z0-9_-]{24,128}")))
        require(Files.readSymbolicLink(root.resolve("config/patterns")) == Path.of(patterns))
        for ((name, text) in configs) {
            val path = root.resolve("config/$name")
            SiteCustody.checkPath(path, 0, "rw-r--r--")
            require(readBounded(path, 4096).decodeToString() == "$text\n")
        }
        SiteCustody.checkPath(root.resolve("logs/http.log"), 0, "rw-r--r--")
        require(Files.size(root.resolve("logs/http.log")) <= 1024 * 1024) { "synthetic log exceeds fixture budget" }
    }

    fun ready(state: Path) {
        validate(state)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(25)
        do {
            if (SiteCustody.quietCommand(listOf("/usr/bin/podman", "exec", "p0-slice-crowdsec", "/usr/local/bin/cscli",
                    "-c", "/p0/config/config.yaml", "lapi", "status"), 4) != null) return
            Thread.sleep(500)
        } while (System.nanoTime() < deadline)
        error("CrowdSec local authenticated API did not become ready")
    }
}
