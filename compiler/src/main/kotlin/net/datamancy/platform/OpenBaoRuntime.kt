package net.datamancy.platform

/** Private durable secrets backend. Startup readiness means TLS API available, never automatic unseal. */
internal object OpenBaoRuntime {

    fun runtimeEnv(): String = "BAO_ADDR=https://bao:8200\nBAO_CACERT=/run/secrets/ca.pem\nHOME=/tmp\n"

    fun serverConfig(nativeUi: Boolean = false): String = """
            ui = $nativeUi
            api_addr = "https://bao:8200"
            cluster_addr = "https://bao:8201"
            log_level = "warn"
            storage "raft" {
              path = "/bao/data"
              node_id = "bao"
            }
            audit "file" "private" {
              options {
                file_path = "/bao/data/audit.log"
                log_raw = "false"
              }
            }
            listener "tcp" {
              address = "0.0.0.0:8200"
              tls_cert_file = "/run/secrets/web.pem"
              tls_key_file = "/run/secrets/web-key.pem"
              tls_min_version = "tls12"
            }
        """.trimIndent() + "\n"
}
