package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlin.test.*

class HomeAssistantRecoveryTest {
    private val inventory = Json.decodeFromString<AcquiredInventory>(Files.readString(Path.of("release/downloaded-candidate-inventory.json")))
    private val fragment = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/v3/homeassistant/r1/fragment.yaml")))
    private val install = fragment.project(inventory, "vm", FragmentPhase.INSTALL).spec

    @Test fun `guest commissioning adds only the exclusive empty automation file to the original initializer`() {
        val original = install.processes.single { it.oneShot }
        val guest = HomeAssistantRuntime.guestInitializer(original)
        assertEquals(original, guest.copy(command = original.command))
        assertEquals(listOf("-c", original.command.last() + "; a=Path('/config/automations.yaml').open('xb'); a.write(b'[]\\n'); a.close()"), guest.command)
        assertFailsWith<IllegalArgumentException> { HomeAssistantRuntime.guestInitializer(original.copy(oneShot = false)) }
        assertFailsWith<IllegalArgumentException> { HomeAssistantRuntime.guestInitializer(original.copy(command = listOf("-c", "pass"))) }
    }

    @Test fun `guest trusts the pinned proxy and keeps persistent notifications`() {
        val config = HomeAssistantRuntime.guestSiteInputs().getValue("homeassistant-configuration.yaml")
        assertContains(config, "persistent_notification:")
        assertContains(config, "trusted_proxies:\n    - ${HomeAssistantRuntime.homeProxyIp}\n")
        assertEquals(setOf("home-data", "home-web"), install.networks.toSet())
    }

    @Test fun `restore retains the image volume and guard without initializer or bootstrap credentials`() {
        val restore = fragment.project(inventory, "vm", FragmentPhase.RESTORE).spec
        assertEquals(install.volumes, restore.volumes)
        val app = install.processes.single { it.id == "homeassistant" }
        val guarded = restore.processes.single()
        assertEquals(app.copy(dependencies = listOf("caddy"), environmentFile = null,
            command = listOf("/run/secrets/recovery-guard.py")), guarded)
        assertContains(guarded.files, RuntimeFile("homeassistant-recovery-guard.py", "/run/secrets/recovery-guard.py"))
    }
}
