package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import net.datamancy.appliance.contracts.readBounded

/** No physical devices, discovery, installation or external integrations. */
internal object HomeSite {
    private const val marker = "homeassistant-local-v1\n"
    private const val uid = SiteCustody.SERVICE_UID
    private val config = """
        homeassistant:
          name: P0 Fixture
          time_zone: UTC
          unit_system: metric
          country: US
          auth_providers:
            - type: homeassistant
        http:
          server_host: 127.0.0.1
          server_port: 8123
        frontend:
        logger:
          default: error
        input_boolean:
          fixture:
            name: P0 local switch
    """.trimIndent() + "\n"

    private fun validate(state: Path) {
        SiteCustody.initialized(state, marker)
        SiteCustody.checkPath(state.resolve("data"), uid, "rwx------", true)
        val file = state.resolve("configuration.yaml")
        SiteCustody.checkPath(file, uid, "r--------")
        require(readBounded(file, 2048).decodeToString() == config) { "unexpected Home Assistant fixture configuration" }
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { work ->
        SiteCustody.owner(Files.createDirectory(work.resolve("data")), uid, "rwx------")
        val file = work.resolve("configuration.yaml")
        SiteCustody.secretFile(file, config)
        SiteCustody.owner(file, uid, "r--------")
    }
}
