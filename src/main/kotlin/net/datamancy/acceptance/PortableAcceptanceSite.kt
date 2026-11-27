package net.datamancy.acceptance

import com.sun.security.auth.module.UnixSystem
import java.net.URI
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

@Serializable
data class PortableSitePin(val path: String, val sha256: String)

/** Trailing optional BEGIN binding; the owner bootstrap separately authenticates these bytes. */
@Serializable
data class PortableAcceptanceBinding(val pin: PortableSitePin, val siteId: String, val candidateSha256: String,
    val controllerSha256: String, val suiteSha256: String) {
    internal fun read(generation: String, sitePolicySha256: String): PortableAcceptanceSite =
        PortableAcceptanceSite.read(Path.of(pin.path), pin.sha256).also { selected ->
            selected.requireBinding(siteId, generation, candidateSha256, controllerSha256, suiteSha256)
            require(selected.sitePolicySha256 == sitePolicySha256) { "Foreign portable site policy" }
        }
}

/** Owner-projected site, not a caller-selectable trust root. Always read through an independently
 * protected pin and compare it to the selected site and run before using its addresses. */
@Serializable
internal data class PortableAcceptanceSite private constructor(
    val schemaVersion: Int,
    val siteId: String,
    val generation: String,
    val candidateSha256: String,
    val controllerSha256: String,
    val suiteSha256: String,
    val sitePolicySha256: String,
    val privateDomain: String,
    val issuer: String,
    val hosts: Map<String, String>,
    val controlSocket: String,
    val evidenceRoot: String,
) {
    fun requireBinding(siteId: String, generation: String, candidateSha256: String,
        controllerSha256: String, suiteSha256: String) {
        require(this.siteId == siteId && this.generation == generation && this.candidateSha256 == candidateSha256 &&
            this.controllerSha256 == controllerSha256 && this.suiteSha256 == suiteSha256) { "Foreign portable site binding" }
    }

    fun host(role: String): String = requireNotNull(hosts[role]) { "Unselected graph route role" }

    /** URL authority is exact; e.g. an arbitrary descendant of the domain is not a route. */
    fun requireRoute(url: String, role: String? = null): URI {
        val route = URI(url)
        require(route.scheme == "https" && route.rawUserInfo == null && route.port == -1 &&
            route.rawFragment == null && route.rawQuery == null &&
            route.rawAuthority == route.host && route.host in (if (role == null) hosts.values else listOf(host(role)))) {
            "Noncanonical or unselected private HTTPS route"
        }
        require(route.rawPath.isEmpty() || route.rawPath.startsWith('/'))
        return route
    }

    fun socket(): Path = canonicalPath(controlSocket).also { path ->
        requireSocketLength(controlSocket)
        privateDirectory(path.parent)
        val attributes = attributes(path)
        require(attributes["uid"] == UnixSystem().uid.toInt() && attributes["nlink"] == 1 &&
            attributes["mode"] == (0xc000 or 0x180) && path.toRealPath() == path) {
            "Not the selected private Unix socket"
        }
    }

    /** Qualification outputs and original generation custody are distinct namespaces. */
    internal fun generationDirectory(): Path {
        val evidence = canonicalPath(evidenceRoot)
        val root = evidence.parent
        require(evidence.fileName.toString() == "qualification-evidence" &&
            root.fileName.toString() == generation && root.parent?.fileName?.toString() == "releases") {
            "Portable qualification evidence is not in the selected generation"
        }
        return root
    }

    internal fun runtimeDirectory(): Path {
        val endpoint = canonicalPath(controlSocket)
        require(endpoint.fileName.toString() == "owner.sock" && endpoint.parent.fileName.toString() == "$generation-v2") {
            "Foreign portable control socket"
        }
        return endpoint.parent.parent
    }

    internal fun requireArtifactRoot(root: Path) {
        val selected = generationDirectory().resolve("qualification-evidence")
        require(root == canonicalPath(root.toString()) && root != selected && root.startsWith(selected)) {
            "Phase output is outside its selected portable qualification evidence root"
        }
        privateDirectory(root.parent)
    }

    internal fun requireOriginal(source: PortableAcceptanceSite) {
        require(siteId == source.siteId && sitePolicySha256 == source.sitePolicySha256 &&
            candidateSha256 == source.candidateSha256 && controllerSha256 == source.controllerSha256 &&
            suiteSha256 == source.suiteSha256 && privateDomain == source.privateDomain &&
            issuer == source.issuer && hosts == source.hosts && generation != source.generation &&
            generationDirectory().parent == source.generationDirectory().parent &&
            runtimeDirectory() == source.runtimeDirectory() && controlSocket != source.controlSocket && evidenceRoot != source.evidenceRoot) {
            "RESTORE does not bind a distinct generation of the original portable site"
        }
    }

    private fun validate(requireLiveDirectories: Boolean) {
        require(schemaVersion == 1 && siteId.matches(Regex("[a-z][a-z0-9-]{0,11}")) && !siteId.endsWith('-') &&
            generation.matches(Regex("q-[0-9a-f]{12}")) &&
            listOf(candidateSha256, controllerSha256, suiteSha256, sitePolicySha256).all(hash::matches)) {
            "Malformed portable site identity"
        }
        require(dns(privateDomain) && '.' in privateDomain && !privateDomain.substringAfterLast('.').all(Char::isDigit))
        require(hosts.size in 1..128 && hosts.all { (role, host) ->
            dns(role) && dns(host) && host == (if (role == "apex") privateDomain else "$role.$privateDomain")
        } &&
            hosts["auth"] == "auth.$privateDomain" && issuer == "https://auth.$privateDomain/realms/p0v3") {
            "Foreign issuer or private graph hosts"
        }
        val socket = canonicalPath(controlSocket)
        requireSocketLength(controlSocket)
        val evidence = canonicalPath(evidenceRoot)
        if (requireLiveDirectories) {
            privateDirectory(evidence)
            privateDirectory(socket.parent)
        }
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = false }
        private val hash = Regex("[a-f0-9]{64}")
        private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        private fun dns(text: String) = text.length in 1..253 && text.split('.').all(label::matches)
        private fun canonicalPath(text: String): Path = Path.of(text).also {
            require(it.isAbsolute && it.nameCount > 0 && it.normalize() == it && it.toString() == text) {
                "Noncanonical portable site path"
            }
        }
        private fun attributes(path: Path): Map<String, Any> = Files.readAttributes(path,
            "unix:uid,nlink,mode,ino,dev,size,lastModifiedTime", NOFOLLOW_LINKS)
        private fun privateDirectory(path: Path) {
            val attr = attributes(path)
            require(path.toRealPath() == path && attr["mode"] == (0x4000 or 0x1c0) &&
                attr["uid"] == UnixSystem().uid.toInt()) {
                "Unsafe portable site directory"
            }
        }
        internal fun requireSocketLength(path: String) {
            require(path.toByteArray(UTF_8).size <= 107) { "Portable Unix socket path exceeds 107 UTF-8 bytes" }
        }

        /** Kotlin JSON decoding alone overwrites duplicate keys. Tokenize quoted object keys as
         * well so escaping cannot manufacture a different interpretation of the pinned bytes. */
        private fun rejectDuplicateKeys(text: String) {
            val objects = ArrayDeque<MutableSet<String>>()
            var pos = 0
            while (pos < text.length) when (text[pos++]) {
                '{' -> objects.addLast(mutableSetOf())
                '}' -> objects.removeLast()
                '"' -> {
                    val start = pos - 1
                    while (text[pos] != '"') {
                        if (text[pos++] == '\\') pos++
                    }
                    pos++
                    var after = pos
                    while (after < text.length && text[after].isWhitespace()) after++
                    if (after < text.length && text[after] == ':') {
                        require(objects.last().add(json.decodeFromString<String>(text.substring(start, pos)))) {
                            "Duplicate portable site key"
                        }
                    }
                }
            }
        }

        fun read(path: Path, sha256: String): PortableAcceptanceSite =
            readPinned(path, sha256, requireLiveDirectories = true)

        /** Installed preflight only: verify projected bytes and the actual installed definition.
         * Roots and binding must come from the independently verified owner release/run, not the
         * projection itself. A fresh generation need not have a socket or writable directories. */
        internal fun validateInstalled(binding: ExecutionBinding, generationRoot: Path, runRoot: Path,
            suiteRoot: Path, inventoryPath: Path, manifestPath: Path): PortableAcceptanceSite {
            require(binding.candidate.valid())
            val witness = requireNotNull(binding.portableSite) { "Owner-pinned portable binding required" }
            val site = readPinned(Path.of(witness.pin.path), witness.pin.sha256, requireLiveDirectories = false)
            site.requireBinding(witness.siteId, binding.generationId, witness.candidateSha256,
                witness.controllerSha256, witness.suiteSha256)
            require(site.sitePolicySha256 == binding.candidate.sitePolicySha256 &&
                canonicalPath(generationRoot.toString()) == generationRoot && site.generationDirectory() == generationRoot &&
                canonicalPath(runRoot.toString()) == runRoot &&
                site.runtimeDirectory() == runRoot) {
                "Installed projection differs from the owner's selected paths or site policy"
            }
            // The trusted data/run roots already exist. Inspect any present derived directory;
            // never create it or follow a symlink substituted for a missing directory.
            val dataRoot = generationRoot.parent.parent
            privateDirectory(dataRoot)
            privateDirectory(runRoot)
            for (path in listOf(generationRoot.parent, generationRoot, Path.of(site.evidenceRoot), Path.of(site.controlSocket).parent)) {
                if (!Files.notExists(path, NOFOLLOW_LINKS)) privateDirectory(path)
            }
            if (!Files.notExists(Path.of(site.controlSocket), NOFOLLOW_LINKS)) site.socket()
            QualifiedCaseExecutor.verifyInstalledSources(suiteRoot, inventoryPath, manifestPath, binding.candidate.acceptanceSha256)
            return site
        }

        private fun readPinned(path: Path, sha256: String, requireLiveDirectories: Boolean): PortableAcceptanceSite {
            require(hash.matches(sha256) && canonicalPath(path.toString()) == path)
            privateDirectory(path.parent)
            val before = attributes(path)
            require(path.toRealPath() == path && before["mode"] == (0x8000 or 0x180) &&
                before["nlink"] == 1 && before["uid"] == UnixSystem().uid.toInt()) {
                "Unsafe portable site input"
            }
            val bytes = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(65537) }
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            require(bytes.size in 1..65536 && attributes(path) == before && digest == sha256) { "Changed portable site projection" }
            val source = bytes.decodeToString(throwOnInvalidSequence = true)
            val tree = json.parseToJsonElement(source)
            rejectDuplicateKeys(source)
            val fields = setOf("schemaVersion", "siteId", "generation", "candidateSha256", "controllerSha256", "suiteSha256",
                "sitePolicySha256", "privateDomain", "issuer", "hosts", "controlSocket", "evidenceRoot")
            require(tree.jsonObject.keys == fields && tree.jsonObject.getValue("schemaVersion") == JsonPrimitive(1) &&
                fields.minus(setOf("schemaVersion", "hosts")).all { tree.jsonObject.getValue(it).jsonPrimitive.isString } &&
                tree.jsonObject.getValue("hosts").jsonObject.values.all { it.jsonPrimitive.isString }) { "Unexpected portable site projection fields" }
            return json.decodeFromJsonElement<PortableAcceptanceSite>(tree).also { it.validate(requireLiveDirectories) }
        }
    }
}
