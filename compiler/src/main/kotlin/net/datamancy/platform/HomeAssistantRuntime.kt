package net.datamancy.platform

import java.nio.file.Path

/** Only virtual devices. No host networking, physical devices, discovery, cloud or unrelated home configuration. */
internal object HomeAssistantRuntime {
    const val homeProxyIp = "172.30.250.6"

    fun unitRequest(p: RuntimeProcess): GuestUnitRequest? {
        if (p.id != "homeassistant") return null
        // The recovery guard must never inherit Core's native restart-on-100 contract.
        val native = !p.oneShot && p.entrypoint == "/usr/local/bin/python3" &&
            p.command == listOf("-m", "homeassistant", "--config", "/config")
        return GuestUnitRequest(
            proxy = ProxyLink("home-web", "caddy", "172.30.250.0/29", homeProxyIp).takeIf { "home-web" in p.networks },
            restartStatus = 100.takeIf { native },
        )
    }

    // Onboarding belongs to the native UI. Do not seed test entities, location or a fixture credential.
    fun guestSiteInputs(): Map<String, String> = canonicalize(configurationInputs(virtualDeviceFixture = false)).mapValues { (key, value) ->
        if (key != "homeassistant-configuration.yaml") value else value + """
            http:
              use_x_forwarded_for: true
              trusted_proxies:
                - $homeProxyIp
            input_boolean:
            automation: !include automations.yaml
            mobile_app:
        """.trimIndent() + "\n"
    }

    /** An existing configuration.yaml skips HA's default writer. Supply its empty editor file once. */
    fun guestInitializer(p: RuntimeProcess): RuntimeProcess {
        require(p.id == "homeassistant-config-init" && p.oneShot && p.entrypoint == "/usr/local/bin/python3" &&
            p.command == listOf("-c", "from pathlib import Path; p=Path('/config/configuration.yaml'); f=p.open('xb'); f.write(Path('/run/secrets/configuration.yaml').read_bytes()); f.close()"))
        return p.copy(command = listOf("-c", p.command.last() + "; a=Path('/config/automations.yaml').open('xb'); a.write(b'[]\\n'); a.close()"))
    }

    private fun canonicalize(source: Map<String, String>): Map<String, String> =
        source.mapKeys { (key, _) -> "homeassistant-$key" }.mapValues { (key, value) ->
            if (key == "homeassistant-configuration.yaml") {
                require("frontend:\n" in value)
                value.replace("frontend:\n", "frontend:\npersistent_notification:\n")
            } else value
        }

    private fun configurationInputs(virtualDeviceFixture: Boolean): Map<String, String> {
        val location = if (virtualDeviceFixture) """
            homeassistant:
              name: Private virtual-device fixture
              latitude: 0
              longitude: 0
              elevation: 0
              unit_system: metric
              time_zone: UTC
              country: GB
        """.trimIndent() + "\n" else "homeassistant:\n"
        val integrations = """
            frontend:
            api:
            config:
            history:
            recorder:
            logger:
              default: warning
        """.trimIndent() + "\n"
        val virtualDevices = if (virtualDeviceFixture) """
            input_boolean:
              private_probe:
                name: Private trigger
              private_result:
                name: Private automated result
            automation:
              - id: p0v3_private_mirror
                alias: Private virtual switch automation
                triggers:
                  - trigger: state
                    entity_id: input_boolean.private_probe
                    to: "on"
                actions:
                  - action: input_boolean.turn_on
                    target:
                      entity_id: input_boolean.private_result
        """.trimIndent() + "\n" else ""
        return mapOf("homeassistant.env" to "HOME=/config\n",
            "configuration.yaml" to location + integrations + virtualDevices)
    }
}
