package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** Reuses the immutable root-owned distribution format of private boot supervision. */
internal object PinnedBackupController {
    @Serializable data class FilePin(val mode: Int, val sha256: String)
    fun verify(expected: String) {
        require(expected.matches(Regex("[a-f0-9]{64}")))
        verifyTree(Path.of("/mnt/media/p0-v3/runtime-supervision/releases/$expected"), expected,
            Path.of(PinnedBackupController::class.java.protectionDomain.codeSource.location.toURI()), 0)
    }
    internal fun portableLauncher(host: PortableHostRuntime, expected: String): Path {
        val launcher = Path.of(host.tool("platform-controller").path)
        val tree = launcher.parent.parent
        require(launcher == tree.resolve("bin/p0-v3-platform") && tree.startsWith(host.context.releaseRoot) &&
            tree != host.context.releaseRoot) { "Controller is outside the selected installation" }
        verifyDistribution(tree, expected, "p0-v3-platform")
        return launcher
    }

    internal fun verify(host: PortableHostRuntime, expected: String) {
        val root = portableLauncher(host, expected).parent.parent
        verifyTree(root, expected,
            Path.of(PinnedBackupController::class.java.protectionDomain.codeSource.location.toURI()), 0)
    }

    internal fun verifyTree(root: Path, expected: String, currentJar: Path, owner: Long) {
        verifyDistribution(root, expected, "p0-v3-platform", owner)
        require(currentJar == root.resolve("lib/p0-v3-platform.jar")) { "Scheduled operation must use its pinned controller" }
    }
    internal fun guard(path: Path, mode: Int, directory: Boolean, owner: Long) {
            require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt().and(4095) == mode &&
                if (directory) Files.isDirectory(path, NOFOLLOW_LINKS) else Files.isRegularFile(path, NOFOLLOW_LINKS) &&
                    (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) { "Pinned controller ownership or mode changed" }
    }
    internal fun mode(name: String, application: String) = if (name == "bin/$application") 493 else 420
    internal fun requireNames(names: Set<String>, application: String) {
        require(application in setOf("p0-v3-platform", "p0-v3-acceptance") && names.size in 2..32 &&
            names.all { it.matches(Regex("(bin|lib)/[A-Za-z0-9_.-]+")) &&
                it.substringAfter('/') !in setOf(".", "..") } &&
            "bin/$application" in names && "lib/$application.jar" in names) { "Invalid controller distribution files" }
    }
    internal fun descriptor(pins: Map<String, FilePin>) = Json.encodeToString<Map<String, FilePin>>(pins.toSortedMap()).encodeToByteArray()
    private fun verifyFiles(root: Path, pins: Map<String, FilePin>, application: String, owner: Long, sealed: Boolean) {
        requireNames(pins.keys, application)
        for (path in listOf(root, root.resolve("bin"), root.resolve("lib"))) guard(path, 493, true, owner)
        val entries = Files.walk(root).use { stream -> stream.limit(38).toList().map { root.relativize(it).toString() }.toSet() }
        require(entries == pins.keys + setOf("", "bin", "lib") + (if (sealed) setOf("controller.json") else emptySet())) {
            "Undeclared pinned controller files"
        }
        for ((name, pin) in pins) {
            require(pin.mode == mode(name, application))
            val path = root.resolve(name); guard(path, pin.mode, false, owner)
            require(Files.size(path) in 1..268435456 && RecoveryCapsule.fileHash(path) == pin.sha256) { "Pinned controller bytes changed" }
        }
    }
    internal fun verifyUnsealed(root: Path, pins: Map<String, FilePin>, application: String, owner: Long) =
        verifyFiles(root, pins, application, owner, sealed = false)
    internal fun verifyDistribution(root: Path, expected: String, application: String, owner: Long = 0) {
        require(application in setOf("p0-v3-platform", "p0-v3-acceptance") && expected.matches(Regex("[a-f0-9]{64}")))
        guard(root, 493, true, owner)
        val descriptorPath = root.resolve("controller.json"); guard(descriptorPath, 420, false, owner)
        require(Files.size(descriptorPath) in 1..1048576)
        val bytes = Files.readAllBytes(descriptorPath)
        require(ReleaseLocks.sha256(bytes) == expected) { "Controller tree binding changed" }
        val pins = Json.decodeFromString<Map<String, FilePin>>(bytes.decodeToString())
        require(descriptor(pins).contentEquals(bytes)) { "Noncanonical controller descriptor" }
        verifyFiles(root, pins, application, owner, sealed = true)
    }
}
