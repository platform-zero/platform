package net.datamancy.appliance.contracts

import java.security.MessageDigest
import kotlinx.serialization.Serializable
import net.datamancy.platform.DependencyOrder

@Serializable enum class ProbeKind { HTTP_200, MEMCACHED_VERSION }

@Serializable data class ServiceProbe(val kind: ProbeKind, val port: Int, val path: String = "/") {
    fun checked() = apply {
        require(port in 1024..65535)
        require(when (kind) {
            ProbeKind.HTTP_200 -> path.matches(Regex("/[a-zA-Z0-9_./-]{0,100}")) && ".." !in path
            ProbeKind.MEMCACHED_VERSION -> path == "/"
        }) { "unsupported health probe" }
    }
}

/** The only new daemon shape currently authorized. No caller-supplied host paths, scripts,
 * environment, publishes, special capabilities, privileges, or systemd/Podman directives. */
@Serializable data class ApplianceProcess(
    val entrypoint: String,
    val arguments: List<String>,
    val memoryMiB: Int,
    val probe: ServiceProbe,
    val config: List<String> = emptyList(),
    val state: Boolean = false,
    val network: String? = null,
    val inheritImageEnvironment: Boolean = true,
)

/** A null process denotes an exact legacy Caddy/Valkey unit, not a generic escape hatch. */
@Serializable data class SelectedService(
    val graphId: String, val revision: Int, val dependencies: List<String>, val process: ApplianceProcess? = null,
)

object ApplianceSelection {
    val slug = Regex("[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
    private fun validName(id: String) = id.length in 1..48 && slug.matches(id) &&
        id.split('-').none { it == "worklane" || it == "keykeeper" }
    private val argv = Regex("[A-Za-z0-9_./:=,+-]{1,256}")
    private val executable = Regex("/(?:[A-Za-z0-9_+-]+/){1,6}[A-Za-z0-9_+-]{1,60}")
    private val interpreters = setOf("sh", "bash", "dash", "ash", "zsh", "ksh", "env", "busybox", "python", "python3", "perl", "ruby", "node")
    private val configName = Regex("(?:[a-z][a-z0-9-]{0,20}/){0,2}[a-z][a-z0-9-]{0,31}\\.(?:conf|yaml|yml|json|alloy)")
    val legacy = mapOf("caddy" to "private-caddy", "valkey" to "shared-valkey-acl")
    private val legacyConfigs = mapOf("caddy" to "Caddyfile", "valkey" to "valkey.conf")
    val legacyTemplates = mapOf(
        "p0-slice-caddy.container" to "1c8b144fe30f8b1c2718dc0e50d18c7026cf6a8d65b55588934bdc6e0825a13d",
        "p0-slice-valkey.container" to "fdaac9d52d248f95181e26e331f30d92742decec4d2a1c5d8f4381d6e4fa8203",
        "Caddyfile" to "526eca32a6e11ea3b5612fd45e9c9951ba335a725506e1f28d415585216dd758",
        "valkey.conf" to "f62376021410ef5ef2d1db3329b287950420c7ae5c2657d7cb549c22b876b840",
    )

    fun unit(id: String) = "p0-slice-$id.container"
    fun service(id: String) = "p0-slice-$id.service"
    fun config(id: String, name: String) = "$id-${name.replace('/', '.')}"
    fun network(id: String) = "p0-slice-$id.network"
    fun files(id: String, spec: SelectedService): Set<String> = setOf(unit(id)) +
        (spec.process?.config?.map { config(id, it) } ?: listOf(legacyConfigs.getValue(id)))
    fun ownsState(id: String, spec: SelectedService) = spec.process?.state ?: (id == "valkey")

    fun order(selected: Map<String, SelectedService>): List<String> {
        require(selected.size in 1..64 && selected.keys.all(::validName) &&
            selected.values.map { it.graphId }.distinct().size == selected.size) { "invalid selected service set" }
        for ((id, spec) in selected) {
            require(validName(spec.graphId) && spec.revision > 0 && spec.dependencies.size <= 16 &&
                spec.dependencies.distinct().size == spec.dependencies.size && selected.keys.containsAll(spec.dependencies)) {
                "$id: invalid graph identity or missing dependency"
            }
            val p = spec.process
            if (p == null) {
                require(legacy[id] == spec.graphId && spec.dependencies.isEmpty()) { "unsupported legacy descriptor" }
                continue
            }
            require(id !in legacy && spec.graphId !in legacy.values)
            require(executable.matches(p.entrypoint) && p.entrypoint.substringAfterLast('/') !in interpreters &&
                p.arguments.size <= 48 && p.arguments.all { argv.matches(it) && ".." !in it } && p.memoryMiB in 32..4096) {
                "$id: invalid executable, arguments or memory limit"
            }
            require(p.config.size <= 16 && p.config.distinct().size == p.config.size && p.config.all(configName::matches))
            require(p.network == null || validName(p.network))
            require(spec.dependencies.all { p.network != null && selected.getValue(it).process?.network == p.network }) {
                "$id: dependencies must share its private segment"
            }
            p.probe.checked()
        }
        require(selected.values.sumOf { it.process?.memoryMiB ?: 256 } <= 12 * 1024) { "appliance memory envelope exceeded" }
        val members = selected.flatMap { (id, spec) -> files(id, spec) }
        require(members.distinct().size == members.size && selected.values.none { spec ->
            spec.process?.network?.let { "$it-network" in selected } == true
        }) { "selected file or generated unit collision" }
        return DependencyOrder.resolve(selected.mapValues { it.value.dependencies })
    }

    /** Deterministic unit rendering, shared by build and admission. All host effects are fixed here. */
    fun generated(id: String, spec: SelectedService, image: String): String = buildString {
        val p = requireNotNull(spec.process)
        append("[Unit]\nDescription=P0 appliance $id\nRequiresMountsFor=/var/lib/p0\n")
        for (dep in spec.dependencies.sorted()) append("Requires=${service(dep)}\nAfter=${service(dep)}\n")
        append("\n[Container]\nContainerName=p0-slice-$id\nImage=$image\nPull=never\nUser=10000:10000\n")
        append("NoNewPrivileges=true\nDropCapability=all\nReadOnly=true\nPidsLimit=256\n")
        append("PodmanArgs=--memory=${p.memoryMiB}m --memory-swap=${p.memoryMiB}m --image-volume=ignore")
        if (!p.inheritImageEnvironment) append(" --unsetenv-all")
        append("\nWorkingDir=/\n")
        append("Network=${p.network?.let(::network) ?: "none"}\n")
        if (p.network != null) append("NetworkAlias=$id\n")
        if (p.state) append("Volume=/var/lib/p0/state/$id:/p0/state:rw\n")
        p.config.sorted().forEach { append("Volume=/run/p0-slice/${config(id, it)}:/etc/p0/$it:ro\n") }
        append("Entrypoint=${p.entrypoint}\nExec=${p.arguments.joinToString(" ")}\n")
        append("\n[Service]\nRestart=on-failure\nTimeoutStartSec=90\nTimeoutStopSec=45\n")
    }

    fun networks(selected: Map<String, SelectedService>): Map<String, String> = selected.values
        .mapNotNull { it.process?.network }.distinct().sorted().associate { id ->
            network(id) to "[Network]\nNetworkName=p0-slice-$id\nDriver=bridge\nInternal=true\n"
        }

    fun verifyLegacy(id: String, files: Map<String, String>, image: String) {
        val unit = unit(id)
        val config = legacyConfigs.getValue(id)
        val normalizedUnit = files.getValue(unit).replace("\nImage=$image\n", "\nImage={{IMAGE_ID}}\n")
        val configText = files.getValue(config)
        val normalizedConfig = if (id == "caddy") configText.replace(
            Regex("(?m)^    respond / \"[a-zA-Z0-9 ._-]{1,100}\" 200$"), "    respond / \"{{RESPONSE}}\" 200",
        ) else configText
        fun digest(text: String) = MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).toHexString()
        require(digest(normalizedUnit) == legacyTemplates.getValue(unit) && digest(normalizedConfig) == legacyTemplates.getValue(config)) {
            "$id: unexpected legacy unit or configuration"
        }
        // Placeholders are compiler syntax only, never accepted as signed runtime bytes.
        require("{{IMAGE_ID}}" !in files.getValue(unit) && "{{RESPONSE}}" !in configText)
    }
}
