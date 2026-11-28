package net.datamancy.platform

/** Called on the selected private-huly r1 processes after binding the actual acquired image.
 * Don't make rpk search HOME/.config under a numeric daemon UID. Keep the original broker,
 * health predicate, loopback Admin API and the native provisioner's mTLS command unchanged. */
internal object HulyGuestRedpanda {
    private const val rpk = "/opt/redpanda/bin/rpk"
    fun project(p: RuntimeProcess): RuntimeProcess {
        check(p.userId == 1000 && p.capabilities.isEmpty())
        return when (p.id) {
            "huly-redpanda" -> {
                val base = listOf(rpk, "cluster", "health", "--exit-when-healthy")
                val target = "127.0.0.1:9644"
                val config = p.files.single { it.file == "huly-redpanda.yaml" }.target
                check(!p.oneShot && p.readiness == base + listOf("--api-urls", target))
                p.copy(readiness = base + listOf("--config", config, "-X", "admin.hosts=$target"))
            }
            "huly-redpanda-acl" -> {
                check(p.oneShot && p.entrypoint == rpk && p.command.take(3) == listOf("security", "acl", "create") &&
                    "--config" !in p.command && p.command.takeLast(2) == listOf("--tls-key", "/run/secrets/rp-admin-key.pem"))
                p.copy(command = p.command + listOf("--config", "/etc/redpanda/redpanda.yaml"))
            }
            else -> error("Unexpected Huly Redpanda process ${p.id}")
        }
    }
}
