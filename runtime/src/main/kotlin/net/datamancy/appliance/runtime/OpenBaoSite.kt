package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.datamancy.appliance.contracts.readBounded
import net.datamancy.appliance.runtime.SiteCustody.checkPath
import net.datamancy.appliance.runtime.SiteCustody.owner
import net.datamancy.appliance.runtime.SiteCustody.quietCommand
import net.datamancy.appliance.runtime.SiteCustody.secretFile

/** Prepare only the Raft directory and TLS identity. Never initialize or unseal the barrel. */
internal object OpenBaoSite {
    private const val marker = "openbao-raft-v1\n"
    private const val uid = SiteCustody.SERVICE_UID
    private val config = """
        disable_mlock = true
        ui = false
        api_addr = "https://127.0.0.1:8200"
        cluster_addr = "https://127.0.0.1:8201"
        storage "raft" {
          path = "/bao/data"
          node_id = "p0-single"
        }
        listener "tcp" {
          address = "127.0.0.1:8200"
          cluster_address = "127.0.0.1:8201"
          tls_cert_file = "/bao/tls/server.pem"
          tls_key_file = "/bao/tls/server.key"
          tls_min_version = "tls12"
        }
    """.trimIndent() + "\n"

    private fun validate(state: Path) {
        SiteCustody.initialized(state, marker)
        checkPath(state.resolve("data"), uid, "rwx------", true)
        checkPath(state.resolve("tls"), 0, "rwxr-xr-x", true)
        checkPath(state.resolve("tls/ca.pem"), 0, "rw-r--r--")
        checkPath(state.resolve("tls/server.pem"), 0, "rw-r--r--")
        checkPath(state.resolve("tls/server.key"), uid, "rw-------")
        val file = state.resolve("server.hcl")
        checkPath(file, uid, "r--------")
        require(readBounded(file, 2048).decodeToString() == config) { "unexpected OpenBao configuration" }
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { work ->
        owner(Files.createDirectory(work.resolve("data")), uid, "rwx------")
        secretFile(work.resolve("server.hcl"), config)
        owner(work.resolve("server.hcl"), uid, "r--------")
        val tls = Files.createDirectory(work.resolve("tls"))
        owner(tls, 0, "rwxr-xr-x")
        val transient = Files.createTempDirectory(Path.of("/run"), "p0-bao-")
        try {
            fun ssl(vararg args: String) {
                check(quietCommand(listOf("/usr/bin/openssl", *args), 25) != null) { "OpenBao TLS provisioning failed" }
            }
            val ext = transient.resolve("server.ext")
            secretFile(ext, "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
                "-subj", "/CN=P0 site OpenBao CA", "-keyout", "$transient/ca.key", "-out", "$tls/ca.pem")
            ssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=P0 OpenBao", "-keyout", "$tls/server.key", "-out", "$transient/server.csr")
            ssl("x509", "-req", "-sha256", "-days", "825", "-in", "$transient/server.csr", "-CA", "$tls/ca.pem",
                "-CAkey", "$transient/ca.key", "-set_serial", "0x${SiteCustody.randomHex(16)}", "-extfile", "$ext", "-out", "$tls/server.pem")
            owner(tls.resolve("ca.pem"), 0, "rw-r--r--")
            owner(tls.resolve("server.pem"), 0, "rw-r--r--")
            owner(tls.resolve("server.key"), uid, "rw-------")
        } finally {
            SiteCustody.deleteUnfollowed(transient)
        }
    }

    fun ready(state: Path) {
        validate(state)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        do {
            val reply = quietCommand(listOf("/usr/bin/podman", "exec", "p0-slice-openbao", "/usr/bin/bao", "status", "-format=json"),
                4, capture = true, sealedStatus = true)
            val report = reply?.let { runCatching { Json.parseToJsonElement(it).jsonObject }.getOrNull() }
            val initialized = report?.get("initialized")?.toString()
            val sealed = report?.get("sealed")?.toString()
            if (report?.get("storage_type")?.jsonPrimitive?.content == "raft" &&
                (sealed == "true" && initialized in setOf("true", "false") || sealed == "false" && initialized == "true")) return
            Thread.sleep(500)
        } while (System.nanoTime() < deadline)
        error("OpenBao TLS/Raft seal-status readiness did not pass")
    }
}
