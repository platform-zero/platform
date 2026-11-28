package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import net.datamancy.appliance.contracts.readBounded

internal object NotebookSite {
    private const val marker = "jupyter-notebook-local-v1\n"

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) {
        val user = SiteCustody.SERVICE_UID
        SiteCustody.owner(Files.createDirectory(it.resolve("work")), user, "rwx------")
        val token = it.resolve("token")
        SiteCustody.secretFile(token, SiteCustody.randomHex(32))
        SiteCustody.owner(token, user, "r--------")
    }

    private fun validate(state: Path) {
        SiteCustody.checkPath(state, 0, "rwx------", true)
        SiteCustody.checkPath(state.resolve("work"), SiteCustody.SERVICE_UID, "rwx------", dir = true)
        val token = state.resolve("token")
        SiteCustody.checkPath(token, SiteCustody.SERVICE_UID, "r--------")
        require(readBounded(token, 64).decodeToString().matches(Regex("[0-9a-f]{64}")))
    }
}
