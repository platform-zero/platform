package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/** The canonical registry is shared with exact client-evidence namespaces owned
 * by other commands. They are not runtime generation IDs or reservations. Their
 * actual bytes remain charged in filesystem usable space; no directory is moved,
 * removed, shortened or trusted as a runtime receipt. Unknown names fail closed. */
internal object GenerationCapacityRegistry {
    private val q = Regex("q-[a-f0-9]{12}")
    private val evidenceOwners = mapOf(
        "qualification-client-acquisitions" to false,
        "qualification-client-browser-observations" to false,
        "qualification-client-builds" to false,
        "qualification-client-offline-diagnostics" to false,
        "qualification-client-signer-preparations" to false,
        "qualification-client-signing" to true,
        "qualification-client-signing-proposals" to false)

    /** Portable registries store only member generations, plus the separately held generation.lock.
     * Historical evidence namespaces are not exceptions here. Callers must still load receipts
     * and run exact selected-native census even when this returns an empty roster. */
    fun portableGenerations(base: Path, host: PortableHostRuntime): List<Path> {
        require(base == host.context.generationBase)
        portableDirectory(base, host.ownerUid, host.ownerGid)
        return Files.list(base).use { paths ->
            val entries = paths.limit(4098).toList()
            require(entries.size <= 4097) { "Generation registry bound reached" }
            entries.filter { entry ->
                if (entry.fileName.toString() == "generation.lock") {
                    val attrs = Files.readAttributes(entry, "unix:uid,gid,mode,nlink", NOFOLLOW_LINKS)
                    require(Files.isRegularFile(entry, NOFOLLOW_LINKS) &&
                        (attrs.getValue("uid") as Number).toLong() == host.ownerUid &&
                        (attrs.getValue("gid") as Number).toLong() == host.ownerGid &&
                        (attrs.getValue("mode") as Number).toInt() and 0xFFF == 0x180 &&
                        (attrs.getValue("nlink") as Number).toLong() == 1L) { "Foreign generation lock" }
                    false
                } else {
                    require(q.matches(entry.fileName.toString())) { "Foreign portable registry entry" }
                    portableDirectory(entry, host.ownerUid, host.ownerGid)
                    true
                }
            }.also { require(it.size <= 4096) }.sortedBy { it.fileName.toString() }
        }
    }

    internal fun portableDirectory(path: Path, uid: Long, gid: Long) {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path)
        val attrs = Files.readAttributes(path, "unix:uid,gid,mode", NOFOLLOW_LINKS)
        require(Files.isDirectory(path, NOFOLLOW_LINKS) &&
            (attrs.getValue("uid") as Number).toLong() == uid &&
            (attrs.getValue("gid") as Number).toLong() == gid &&
            (attrs.getValue("mode") as Number).toInt() and 0xFFF == 0x1C0) { "Foreign generation registry directory" }
    }

    fun isGeneration(path: Path, canonicalRegistry: Boolean, ownerUid: Long): Boolean {
        if (q.matches(path.fileName.toString())) return true // Caller validates generation directory and every native receipt.
        val rootOwned = evidenceOwners[path.fileName.toString()]
        require(canonicalRegistry && rootOwned != null) { "Unknown generation registry entry" }
        val mode = (Files.getAttribute(path,"unix:mode",NOFOLLOW_LINKS) as Number).toInt()
        val uid = (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()
        require(Files.isDirectory(path,NOFOLLOW_LINKS) && path.toRealPath() == path && mode and 0xFFF == 0x1C0 &&
            uid == if (rootOwned) 0L else ownerUid) { "Unsafe client evidence directory in generation registry" }
        return false
    }
}
