package net.datamancy.platform

/** Isolated native detection fixture. No host logs, CAPI sharing, firewall or public-route enforcement. */
internal object CrowdsecRuntime {

    /** Configuration only; the native one-shot owns the machine and bouncer enrollment results. */
    fun canonicalConfigurationInputs(): Map<String, String> = configurationInputs().mapKeys { (key, _) -> "crowdsec-$key" }

    private fun configurationInputs(): Map<String, String> = mapOf(
        "crowdsec.env" to "SSL_CERT_FILE=/run/secrets/ca.pem\n",
        "crowdsec.yaml" to """
            common:
              daemonize: false
              log_media: stdout
              log_level: warning
              log_dir: /tmp
            config_paths:
              config_dir: /configuration
              data_dir: /data
              simulation_path: /configuration/simulation.yaml
              hub_dir: /configuration/hub
              index_path: /configuration/hub/.index.json
              notification_dir: /configuration/notifications
              plugin_dir: /usr/local/lib/crowdsec/plugins
            crowdsec_service:
              acquisition_path: /run/secrets/acquis.yaml
              parser_routines: 1
            cscli:
              output: human
              color: 'no'
            db_config:
              log_level: warning
              type: sqlite
              db_path: /data/crowdsec.db
              flush:
                max_items: 5000
                max_age: 7d
            api:
              client:
                insecure_skip_verify: false
                credentials_path: /data/local-api.yaml
              server:
                enable: true
                log_level: warning
                listen_uri: '0.0.0.0:8443'
                profiles_path: /run/secrets/profiles.yaml
                trusted_ips: [127.0.0.1, '::1']
                tls:
                  cert_file: /run/secrets/web.pem
                  key_file: /run/secrets/web-key.pem
            prometheus:
              enabled: true
              level: full
              listen_addr: 0.0.0.0
              listen_port: 6060
        """.trimIndent() + "\n",
        "profiles.yaml" to """
            name: private-fixture
            filters:
              - Alert.Remediation == true && Alert.GetScope() == 'Ip'
            decisions:
              - type: ban
                duration: 30m
            on_success: break
        """.trimIndent() + "\n",
        "acquis.yaml" to """
            source: file
            filenames: [/synthetic-logs/http.log]
            labels:
              type: p0v3-http
        """.trimIndent() + "\n",
        "parser.yaml" to """
            name: p0v3/private-http
            description: Synthetic private fixture access logs only
            filter: "evt.Line.Labels.type == 'p0v3-http'"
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
                value: p0v3_http
              - meta: http_status
                expression: evt.Parsed.status
              - meta: service
                value: private-http
        """.trimIndent() + "\n",
        "scenario.yaml" to """
            type: leaky
            name: p0v3/private-http-abuse
            description: Repeated unauthorized synthetic requests
            filter: "evt.Meta.log_type == 'p0v3_http' && evt.Meta.http_status == '401'"
            leakspeed: 1m
            capacity: 2
            groupby: evt.Meta.source_ip
            blackhole: 5m
            labels:
              service: private-http
              type: bruteforce
              remediation: true
        """.trimIndent() + "\n"
    )
}
