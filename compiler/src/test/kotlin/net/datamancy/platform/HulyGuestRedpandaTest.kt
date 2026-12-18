package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class HulyGuestRedpandaTest {
    private val fragment = GraphFragment.lint(requireNotNull(javaClass.getResourceAsStream(
        "/fragments/v3/huly/r1/fragment.yaml")).use { it.readBytes() })
    private val digest = "sha256:2fa95dc8c9619554471713e67cf414dc4c90435a534feb6d91a699fe51a0428c"
    private val image = AcquiredImage("huly-redpanda", "oci-archive", "huly-redpanda.oci",
        "localhost/huly-redpanda@$digest", "741622f357002ac876b730f6bf9ae64a36800caf3ead30eddfc74c1fec5fbaed",
        emptyList(), digest, "amd64", "linux")

    private fun declared(id: String) = fragment.processes.single { it.id == id }
        .bind(image, fragment.install.dependencies.getValue(id))

    @Test fun `broker health uses the mounted config and the same loopback-only Admin API`() {
        val broker = declared("huly-redpanda")
        val projected = HulyGuestRedpanda.project(broker)
        assertEquals(broker.copy(readiness = listOf("/opt/redpanda/bin/rpk", "cluster", "health",
            "--exit-when-healthy", "--config", "/run/secrets/redpanda.yaml", "-X", "admin.hosts=127.0.0.1:9644")), projected)
        assertEquals(RuntimeVolume("huly-redpanda", 1000), fragment.volumes.single { it.id == "huly-redpanda" })
    }

    @Test fun `ACL provisioning still needs its original dependency and mTLS principal`() {
        val acl = declared("huly-redpanda-acl")
        assertEquals(acl.copy(command = acl.command + listOf("--config", "/etc/redpanda/redpanda.yaml")),
            HulyGuestRedpanda.project(acl))
    }

    @Test fun `preserves acquisition identity and refuses incompatible native commands`() {
        val broker = declared("huly-redpanda")
        val acl = declared("huly-redpanda-acl")
        val acquired = broker.copy(imageId = "a".repeat(64))
        assertEquals(acquired.imageId, HulyGuestRedpanda.project(acquired).imageId)
        val foreign = listOf(broker.copy(capabilities = listOf("SYS_NICE")),
            broker.copy(readiness = emptyList()), broker.copy(userId = 101),
            acl.copy(command = acl.command.dropLast(1)), acl.copy(id = "huly-stats"))
        foreign.forEach { assertFailsWith<IllegalStateException> { HulyGuestRedpanda.project(it) } }
    }
}
