package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable

private val portableObjectName = Regex("[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,254}")
private val portableImage = Regex("[a-z0-9][a-z0-9.-]*/[a-zA-Z0-9/_.-]+@sha256:[a-f0-9]{64}")
private val portableInventoryCommands = setOf(
    listOf("info", "--format", "json"), listOf("ps", "-aq", "--no-trunc"),
    listOf("pod", "ps", "-q", "--no-trunc"), listOf("volume", "ls", "-q"),
    listOf("network", "ls", "--format", "{{.Name}}"), listOf("secret", "ls", "--format", "{{.Name}}"),
    listOf("container", "ls", "--all", "--format", "{{.Names}}"),
    listOf("ps", "-a", "--no-trunc", "--format",
        "{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Label \"io.p0v3.private-deployment\"}}\t{{.Label \"io.p0v3.runtime-fingerprint\"}}"))

/** Closed store identities, never caller-supplied paths or a default-store fallback. */
@Serializable enum class RuntimeStore {
    LEGACY, CANONICAL_V2;
    val graph: String get() = if (this == LEGACY) PrivateRootfulCommands.ROOT else "/mnt/media/p0-v3/runtime-stores/canonical-v2/graph"
    val run: String get() = if (this == LEGACY) PrivateRootfulCommands.RUN else "/run/p0-v3-canonical-v2/store"
    val network: String get() = if (this == LEGACY) PrivateRootfulCommands.NETWORK else "/mnt/media/p0-v3/runtime-stores/canonical-v2/networks"
    val module: Path get() = Path.of("/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf")
    val configuration: String get() = """[engine]
lock_type = "file"
tmp_dir = "/run/p0-v3-canonical-v2/libpod"
static_dir = "/mnt/media/p0-v3/runtime-stores/canonical-v2/graph/libpod"
volume_path = "/mnt/media/p0-v3/runtime-stores/canonical-v2/graph/volumes"
[network]
default_subnet = "10.204.0.0/24"
default_subnet_pools = [{base = "10.203.0.0/16", size = 24}]
"""
    internal fun graph(host: PortableHostRuntime): String = portable(host).canonicalGraphRoot.toString()
    internal fun run(host: PortableHostRuntime): String = portable(host).canonicalRunRoot.toString()
    internal fun network(host: PortableHostRuntime): String = portable(host).canonicalNetworkRoot.toString()
    internal fun module(host: PortableHostRuntime): Path = portable(host).canonicalModule
    private fun portable(host: PortableHostRuntime): PortableHostRuntime = host.also { require(this == CANONICAL_V2) }

    internal fun verifyConfiguration(host: PortableHostRuntime) {
        val layout = portable(host)
        PortableHostRuntime.requireRootAncestors(layout.canonicalModule.parent)
        PortableHostRuntime.requireRootAncestors(layout.canonicalGraphRoot)
        PortableHostRuntime.requireRootAncestors(layout.canonicalNetworkRoot)
        PortableHostRuntime.requireRootAncestors(layout.canonicalRunRoot)
        for (subdir in listOf(layout.ephemeralStore.resolve("libpod"), layout.canonicalGraphRoot.resolve("libpod"),
            layout.canonicalGraphRoot.resolve("volumes"))) {
            if (Files.exists(subdir, NOFOLLOW_LINKS)) PortableHostRuntime.requireRootAncestors(subdir)
        }
        verifyFile(layout.canonicalModule, layout.configuration)
        verifyFile(layout.canonicalReady, layout.ready)
    }

    internal fun verifyConfiguration() {
        if (this == LEGACY) return
        require(module.toRealPath() == module && Files.isRegularFile(module, NOFOLLOW_LINKS) &&
            Files.getAttribute(module, "unix:uid", NOFOLLOW_LINKS) == 0 &&
            Files.getAttribute(module, "unix:nlink", NOFOLLOW_LINKS) == 1 &&
            (Files.getAttribute(module, "unix:mode", NOFOLLOW_LINKS) as Int) and 511 == 420 &&
            Files.size(module) == configuration.toByteArray().size.toLong() && Files.readString(module) == configuration) {
            "Pinned isolated runtime-store configuration required"
        }
        val ready = module.resolveSibling("ready")
        require(ready.toRealPath() == ready && Files.isRegularFile(ready, NOFOLLOW_LINKS) &&
            Files.getAttribute(ready, "unix:uid", NOFOLLOW_LINKS) == 0 &&
            Files.getAttribute(ready, "unix:nlink", NOFOLLOW_LINKS) == 1 &&
            (Files.getAttribute(ready, "unix:mode", NOFOLLOW_LINKS) as Int) and 511 == 420 &&
            Files.size(ready) == 65L && Files.readString(ready) == ReleaseLocks.sha256(configuration.toByteArray()) + "\n") {
            "Incomplete isolated runtime-store initialization"
        }
        for (path in listOf(module.parent, module.parent.parent)) require(path.toRealPath() == path &&
            Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) == 0 &&
            (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Int) and 511 == 493) { "Root-owned store boundary required" }
    }
    internal fun globals(host: PortableHostRuntime): List<String> = listOf("--remote=false", "--module=${module(host)}",
        "--root=${graph(host)}", "--runroot=${run(host)}", "--network-config-dir=${network(host)}")

    internal fun prefix(host: PortableHostRuntime): List<String> = listOf(
        host.tool("sudo").path, "-n", host.tool("podman").path) + globals(host)

    /** For internal owner-stage census/readiness callers, not a user-selected Podman CLI. */
    internal fun readbackCommands(host: PortableHostRuntime, timeoutSeconds: Long = 30): RuntimeCommands {
        portable(host)
        require(timeoutSeconds in 1..120)
        return RuntimeCommands { args ->
            require(portableReadbackAllowed(args)) { "Unselected portable store readback command" }
            selectedCommand(host, args).run(timeoutSeconds, 2_000_000)
        }
    }

    internal fun portableReadbackAllowed(args: List<String>): Boolean {
        val objectRead = args.size == 3 && args[0] in setOf("container", "image", "volume", "network", "secret") &&
            args[1] in setOf("inspect", "exists") && (portableObjectName.matches(args[2]) ||
                args[0] == "image" && args[2].length <= 4096 && portableImage.matches(args[2]))
        return this == CANONICAL_V2 && (objectRead || args in portableInventoryCommands)
    }

    /** Internal transport for narrow call sites which construct exact effect argv themselves. */
    internal fun selectedCommand(host: PortableHostRuntime, exactArgs: List<String>): PortableHostCommand {
        verifyConfiguration(host)
        return PortableHostCommand(prefix(host) + exactArgs, mapOf("LANG" to "C.UTF-8", "LC_ALL" to "C.UTF-8"))
    }

    private fun verifyFile(path: Path, expected: String) {
        val bytes = expected.encodeToByteArray()
        val attrs = Files.readAttributes(path, "unix:uid,nlink,mode,size", NOFOLLOW_LINKS)
        require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            (attrs.getValue("uid") as Number).toLong() == 0L &&
            (attrs.getValue("nlink") as Number).toLong() == 1L &&
            (attrs.getValue("mode") as Number).toInt() and 0xFFF == 0x1A4 &&
            (attrs.getValue("size") as Number).toLong() == bytes.size.toLong() &&
            Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(bytes.size + 1) }.contentEquals(bytes)) {
            "Pinned portable runtime-store bytes required"
        }
    }

    internal fun prefix(): List<String> = listOf("sudo", "-n", "podman", "--remote=false") +
        (if (this == LEGACY) emptyList() else listOf("--module=$module")) +
        listOf("--root=$graph", "--runroot=$run", "--network-config-dir=$network")
}
