package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/** Parse exactly the pinned generator's ExecStart, not a shell command. The parsed argv is
 * usable only by the systemd unit's owner-gated ExecStart replacement. Never execute a
 * caller-supplied command, a different generator version or a foreign generated source.
 */
internal object RuntimeQuadletGeneratedStart {
    fun fromPinnedGenerator(spec: PrivateDeploymentSpec, process: RuntimeProcess,
        invoke: (List<String>, Path?) -> RuntimeCommandResult = RuntimeQuadletDiagnostics::invoke): List<String> =
        translated(spec, process, null, invoke)

    fun fromPinnedGenerator(spec: PrivateDeploymentSpec, process: RuntimeProcess,
        host: PortableHostRuntime): List<String> {
        val pin = host.tool("quadlet-generator")
        return translated(spec, process, host) { args, units -> invokePortable(pin.path, args, units) }
    }

    private fun translated(spec: PrivateDeploymentSpec, process: RuntimeProcess, host: PortableHostRuntime?,
        invoke: (List<String>, Path?) -> RuntimeCommandResult): List<String> {
        val bundle = if (host == null) RuntimeQuadlets.render(spec) else RuntimeQuadlets.render(spec, host)
        require(process in spec.processes && invoke(listOf("--version"), null).let {
            it.exitCode == 0 && it.output.trim() == "5.4.2"
        }) { "Pinned Quadlet generator unavailable" }
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val root = if (host == null) Files.createTempDirectory("p0v3-gated-exec-", mode) else {
            host.requireOwner()
            val scratch = host.context.runRoot
            PortableHostRuntime.requireRootAncestors(scratch.parent)
            GenerationCapacityRegistry.portableDirectory(scratch, host.ownerUid, host.ownerGid)
            Files.createTempDirectory(scratch, "quadlet-translate-", mode)
        }
        try {
            bundle.files.filterKeys { it.endsWith(".container") }.forEach { (name, bytes) ->
                Files.writeString(root.resolve(name), bytes)
            }
            val result = invoke(listOf("--dryrun"), root)
            require(result.exitCode == 0)
            if (host == null) RuntimeQuadletDiagnostics.audit(spec, result.output)
            val unit = if (host == null) RuntimeQuadlets.unit(spec, process) else RuntimeQuadlets.unit(spec, process, host)
            val header = "---$unit.service---"
            require(result.output.lineSequence().count { it == header } == 1)
            val section = result.output.substringAfter(header).substringBefore("\n---")
            val podman = host?.pinnedTool("podman")?.path ?: "/usr/bin/podman"
            val line = section.lineSequence().single { it.startsWith("ExecStart=$podman ") }
            val exact = parse(spec, process, line.substringAfter('='), host)
            return if (host == null) exact else stablePortableStart(exact, process.image)
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    private fun invokePortable(executable: String, args: List<String>, units: Path?): RuntimeCommandResult {
        val locale = mapOf("LANG" to "C.UTF-8", "LC_ALL" to "C.UTF-8")
        val env = if (units == null) locale else locale + ("QUADLET_UNIT_DIRS" to units.toString())
        return PortableHostCommand(listOf(executable) + args, env).run(20, 2_000_000)
    }

    /** Quadlet 5.4.2 emits these distinct pre-image switches in unstable map order. */
    internal fun stablePortableStart(argv: List<String>, image: String): List<String> {
        val imageAt = argv.indexOf(image)
        require(imageAt > 2 && argv.lastIndexOf(image) == imageAt)
        val unstable = setOf("--entrypoint", "--pull", "--network-alias")
        val fixed = mutableListOf<String>()
        val selected = sortedMapOf<String, String>()
        var i = 0
        while (i < imageAt) {
            val key = argv[i++]
            if (key in unstable) {
                require(i < imageAt && key !in selected)
                selected[key] = argv[i++].also { require(it.isNotBlank() && !it.startsWith("--")) }
            } else fixed += key
        }
        return fixed + selected.flatMap { (key, value) -> listOf(key, value) } + argv.drop(imageAt)
    }

    /** Values come from a validated generated command and the *verified* original private
     * environment, never from the caller's ambient shell environment. */
    fun expand(argv: List<String>, spec: PrivateDeploymentSpec, p: RuntimeProcess,
        fingerprint: String, initializerIntent: String? = null, host: PortableHostRuntime? = null): List<String> {
        require(p in spec.processes && fingerprint.matches(Regex("[a-f0-9]{64}")) &&
            (initializerIntent == null || initializerIntent.matches(Regex("[a-f0-9]{64}"))) &&
            (p.oneShot == (initializerIntent != null)))
        require(spec.fragmentBinding?.portable == host?.context?.binding)
        val unit = if (host == null) RuntimeQuadlets.unit(spec, p) else RuntimeQuadlets.unit(spec, p, host)
        return argv.map { word ->
            require(!word.contains('\u0000'))
            var value = word.replace("%t/%N.cid", "/run/$unit.cid")
                .replace("\u0001P0_RUNTIME_FINGERPRINT\u0001", fingerprint)
            if (initializerIntent != null) value = value.replace("\u0001P0_INITIALIZER_INTENT\u0001", initializerIntent)
            require(!value.contains('\u0001')) { "Unbound generated environment placeholder" }
            value
        }
    }

    /** Tokenizer for the generator's systemd ExecStart grammar, not shlex or /bin/sh. */
    internal fun parse(spec: PrivateDeploymentSpec, p: RuntimeProcess, value: String,
        host: PortableHostRuntime? = null): List<String> {
        require(spec.fragmentBinding?.portable == host?.context?.binding)
        require(p in spec.processes && value.length in 32..65536 && !value.contains('\r') && !value.contains('\u0000'))
        val parts = mutableListOf<String>()
        var word = StringBuilder()
        var quoted = false
        var started = false
        var index = 0
        while (index < value.length) {
            val char = value[index]
            if (!quoted && char == ' ') {
                if (started) { parts += word.toString(); word = StringBuilder(); started = false }
                index++; continue
            }
            if (char == '"') { quoted = !quoted; started = true; index++; continue }
            if (char == '\\') {
                require(index + 1 < value.length)
                val next = value[++index]
                word.append(when (next) { 'n' -> '\n'; 't' -> '\t'; '\\' -> '\\'; '"' -> '"'; else ->
                    error("Unsupported generated systemd escape") })
                started = true; index++; continue
            }
            if (char == '$') {
                if (index + 1 < value.length && value[index + 1] == '$') {
                    word.append('$'); index += 2; started = true; continue
                }
                val names = listOf("P0_RUNTIME_FINGERPRINT", "P0_INITIALIZER_INTENT")
                val match = names.firstOrNull { value.startsWith("\${$it}", index) }
                require(match != null && (match != "P0_INITIALIZER_INTENT" || p.oneShot)) {
                    "Unrecognized generated environment expansion"
                }
                word.append("\u0001$match\u0001"); index += match.length + 3; started = true; continue
            }
            if (char == '%') {
                if (index + 1 < value.length && value[index + 1] == '%') {
                    word.append('%'); index += 2; started = true; continue
                }
                require(value.startsWith("%t/%N.cid", index)) { "Unsupported generated systemd specifier" }
                word.append("%t/%N.cid"); index += "%t/%N.cid".length; started = true; continue
            }
            require(char.code in 0x20..0x7e || (quoted && char == '\n')) {
                "Unsupported character in generated start"
            }
            word.append(char); started = true; index++
        }
        require(!quoted && started)
        parts += word.toString()
        val executable = host?.pinnedTool("podman")?.path ?: "/usr/bin/podman"
        require(parts.size in 20..256 && parts[0] == executable && parts.contains("run") &&
            parts.contains("--name") && parts.contains("p0v3-live-${spec.name}-${p.id}") &&
            parts.contains("--replace=false") && parts.contains("--rm=false") && parts.contains(p.image)) {
            "Generated command differs from sealed Quadlet lifecycle"
        }
        if (host != null) {
            val globals = spec.store.globals(host)
            val start = listOf(executable) + globals + "run"
            require(parts.take(start.size) == start && globals.all { arg ->
                val key = arg.substringBefore('=')
                parts.take(parts.indexOf(p.image)).count { it.substringBefore('=') == key } == 1
            }) { "Generated command does not select the exact portable store" }
        }
        return parts
    }
}
