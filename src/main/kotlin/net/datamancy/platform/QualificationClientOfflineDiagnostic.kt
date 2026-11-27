package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import kotlinx.serialization.json.*

/** Explicitly NOT a case/suite actor. Fixed immutable image, one bounded guest at a time, no mounts
 * from the owner, and no entry into qualification, ingress, or release acceptance machinery. */
internal class QualificationClientOfflineDiagnostic(private val command: (List<String>, Path) -> RuntimeCommandResult,
    private val beforeEffect: () -> GenerationCapacity, private val hostNetwork: String, private val kvmGroup: Int,
    private val loadedProfiles: () -> List<String> = ::kernelProfileReadback, private val now: () -> Instant = Instant::now) {
    companion object {
        const val BUILD = "qcb-1af78631a3c9"
        const val INVENTORY = "b9aebf273710bb1963eef4ff8dce22e6a93aa2103752d972caa52c95305b7351"
        const val BUILD_RESULT = "85bc07f091f44bfaaf3623940b6908f5dd4040471cf44325e5a9ba4172711f1d"
        const val IMAGE = "sha256:bcd0544104259ac5b5495e20069350e3ea42c39a0fab0e1d7430cc4c26476208"
        const val NATIVE = "sha256:3d85cb0d3c7eec9929355e65957b3a83ecac931ce98d88113dd4c88f9b0c2877"
        const val OCI = "sha256:d5c0d90bfdd9044e945810d4382bc4ff587d30a14bd934328da95bd61c65f69f"
        const val MANIFEST = "e33b19e44ef26c155be8596f28b075fdcb9edbb708ef05f25cb83ec75a33564e"
        const val PAYLOAD = "d224651500c7573ff72d3aa040d6f981f3f386ef43638f36cbac5c01372935ad"
        const val RAM_MIB = 18432L
        const val DISK_MIB = 1024L // read-only overlay; guest scratch is 14 GiB tmpfs charged to RAM
        private const val TMPFS_GIB = 14L
        private const val SCOPE = "OFFLINE_ENGINEERING_ONLY"
        private const val LABEL = "io.p0v3.offline-android-diagnostic"
        private const val MARKER = "P0V3_OFFLINE_ANDROID_DIAGNOSTIC "
        private const val ARMOR = "apparmor=p0v3-private-v1"
        private val hash = Regex("[a-f0-9]{64}")
        private val networkRef = Regex("net:\\[[0-9]+]")
        private val ownerMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        internal fun admit(id: String, mode: String, now: Instant) {
            require(id.matches(Regex("qad-[a-f0-9]{12}")) && mode in setOf("preflight", "boot-pair"))
            require(now >= Instant.parse("2026-11-24T14:30:00Z") && now < Instant.parse("2026-11-24T20:00:00Z")) {
                "Offline Android diagnostic outside authorized overnight window"
            }
        }
        internal fun deviceGroup(): Int {
            val p = Path.of("/dev/kvm")
            val a = Files.readAttributes(p, "unix:mode,uid,gid,rdev", NOFOLLOW_LINKS)
            require(p.toRealPath() == p && (a.getValue("mode") as Number).toInt() == 0x21b0 &&
                (a.getValue("uid") as Number).toInt() == 0 && (a.getValue("rdev") as Number).toLong() == 0x0ae8L)
            return (a.getValue("gid") as Number).toInt().also { require(it in 1..65535 && it != 1000) }
        }
        // Fixed read of kernel policy metadata using existing scoped authority, not a
        // profile load/change. The owner launches no diagnostic process as root.
        private fun kernelProfileReadback(): List<String> {
            val process = ProcessBuilder("/usr/bin/sudo", "-n", "/usr/bin/grep", "-E",
                "^(p0v3-private-v1|crun) \\(", "/sys/kernel/security/apparmor/profiles")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start()
            if (!process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor()
                error("Host AppArmor readback timed out")
            }
            require(process.exitValue() == 0) { "Host AppArmor readback unavailable" }
            return process.inputStream.use { it.readNBytes(1025) }.also { require(it.size <= 1024) }
                .decodeToString(throwOnInvalidSequence = true).lineSequence().filter(String::isNotEmpty).toList()
        }
        internal fun payload(): String {
            val bytes = requireNotNull(QualificationClientOfflineDiagnostic::class.java.getResourceAsStream(
                "/runtime/qualification-client-offline-diagnostic.py")).use { it.readNBytes(32769) }
            require(bytes.size in 1..32768 && ReleaseLocks.sha256(bytes) == PAYLOAD)
            return bytes.decodeToString(throwOnInvalidSequence = true)
        }
        internal fun folder(parent: Path, name: String): Path {
            ReleasePrivateFiles.directory(parent)
            val path = parent.resolve(name)
            Files.createDirectory(path, ownerMode) // CREATE_NEW: failed/uncertain IDs are never reused
            ReleasePrivateFiles.sync(parent)
            return path.also(ReleasePrivateFiles::directory)
        }
    }

    init { require(networkRef.matches(hostNetwork) && kvmGroup in 1..65535 && kvmGroup != 1000) }
    private fun obj(value: String) = Json.parseToJsonElement(value).jsonObject
    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.content
    private fun JsonObject.bool(key: String) = getValue(key).jsonPrimitive.boolean
    private fun JsonObject.n(key: String) = getValue(key).jsonPrimitive.long
    private fun JsonObject.o(key: String) = getValue(key).jsonObject
    private fun empty(value: JsonElement?) = value == null || value == JsonNull || value == JsonArray(emptyList()) ||
        value == JsonObject(emptyMap()) || value == JsonPrimitive("")
    private fun record(dir: Path, name: String, value: JsonElement) =
        ReleasePrivateFiles.save(dir.resolve(name), value.toString().encodeToByteArray())

    internal fun createArgv(name: String, api: String, toolPins: Map<String, String>): List<String> {
        require(name.matches(Regex("p0v3-qad-[a-f0-9]{12}-(?:preflight|34|36)")) && api in setOf("preflight", "34", "36") &&
            name.endsWith("-$api") && toolPins.keys == QualificationClientImageBuild.toolPaths.keys &&
            toolPins.values.all(hash::matches))
        return listOf("create", "--name=$name", "--label=$LABEL=$name", "--pull=never", "--network=none",
            "--ipc=private", "--pid=private", "--uts=private", "--cgroupns=private", "--hostname=qclient-offline-boot",
            // Podman refuses any --dns option with network=none; the payload's network
            // readback and emulator loopback DNS are both independent of the image resolver.
            "--no-hosts", "--read-only", "--read-only-tmpfs=false", "--image-volume=ignore", "--http-proxy=false",
            "--unsetenv-all", "--workdir=/", "--cap-drop=all", "--security-opt=no-new-privileges", "--security-opt=$ARMOR",
            "--user=1000:1000", "--group-add=$kvmGroup", "--device=/dev/kvm:/dev/kvm:rw", "--cpus=2",
            "--memory=${RAM_MIB}m", "--memory-swap=${RAM_MIB}m", "--pids-limit=256", "--shm-size=256m",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=${TMPFS_GIB}g,mode=1777",
            "--timeout=530", "--stop-timeout=8", "--restart=no", "--no-healthcheck",
            "--log-driver=k8s-file", "--log-opt=max-size=1mb", "--entrypoint=/usr/bin/python3", IMAGE, "-IB", "-c", payload(),
            api, hostNetwork, kvmGroup.toString(), MANIFEST, QualificationClientImageBuild.ENTRY_SHA256,
            toolPins.getValue("ADB_SHA256"), toolPins.getValue("EMULATOR_SHA256"),
            if (api == "preflight") "-" else toolPins.getValue("API${api}_SYSTEM_SHA256"))
    }

    private fun call(dir: Path, step: String, args: List<String>): RuntimeCommandResult {
        val argv = JsonArray((RuntimeStore.CANONICAL_V2.prefix() + args).map(::JsonPrimitive))
        val intent = buildJsonObject {
            put("scope", SCOPE); put("argv", argv); put("startedAt", Instant.now().toString())
        }
        record(dir, "$step.intent.json", intent)
        // A thrown transport has no ACK. Preserve the intent; never resend this step.
        val result = command(args, dir.resolve("$step.stderr"))
        val stdout = result.output.encodeToByteArray()
        val output = dir.resolve("$step.stdout")
        if (stdout.isNotEmpty()) ReleasePrivateFiles.save(output, stdout) else {
            java.nio.channels.FileChannel.open(output, setOf(java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rw-------"))).use { it.force(true) }
            ReleasePrivateFiles.sync(dir)
        }
        record(dir, "$step.ack.json", buildJsonObject {
            put("scope", SCOPE); put("intentSha256", ReleaseLocks.sha256(intent.toString().encodeToByteArray()))
            put("actualExit", result.exitCode); put("stdoutSha256", ReleaseLocks.sha256(stdout)); put("bytes", stdout.size)
        })
        return result
    }

    private fun networkAbsent(value: JsonElement?): Boolean {
        if (empty(value)) return true
        // Podman 5.4 records the named network=none sentinel even though it creates
        // no attached network, address, driver or route. Do not accept any other row.
        val networks = value?.jsonObject ?: return false
        if (networks.keys != setOf("none")) return false
        val none = networks.o("none")
        return none.text("NetworkID") == "none" && listOf("EndpointID", "Gateway", "IPAddress", "IPv6Gateway",
            "GlobalIPv6Address", "MacAddress", "DriverOpts", "IPAMConfig", "Links").all { empty(none[it]) } &&
            none.n("IPPrefixLen") == 0L && none.n("GlobalIPv6PrefixLen") == 0L
    }

    private fun native(dir: Path, step: String, cid: String, name: String, argv: List<String>, strict: Boolean = true): JsonObject {
        val inspect = call(dir, step, listOf("inspect", "--type=container", cid))
        require(inspect.exitCode == 0)
        val observed = Json.parseToJsonElement(inspect.output).jsonArray.single().jsonObject
        val config = observed.o("Config"); val host = observed.o("HostConfig")
        require(observed.text("Id") == cid && observed.text("Name").trimStart('/') == name &&
            observed.text("Image").removePrefix("sha256:") == IMAGE.removePrefix("sha256:") &&
            config.o("Labels").text(LABEL) == name && config.text("User") == "1000:1000" &&
            config.getValue("Entrypoint").let { it == JsonPrimitive("/usr/bin/python3") ||
                it == JsonArray(listOf(JsonPrimitive("/usr/bin/python3"))) } &&
            config.getValue("Cmd").jsonArray.map { it.jsonPrimitive.content } == argv.drop(argv.indexOf(IMAGE) + 1) &&
            config.getValue("CreateCommand").jsonArray.map { it.jsonPrimitive.content } ==
                RuntimeStore.CANONICAL_V2.prefix().drop(2) + argv) { "Foreign diagnostic identity at $step" }
        if (strict) require(host.text("NetworkMode") == "none" && !host.bool("Privileged") && host.bool("ReadonlyRootfs") &&
            host.n("Memory") == RAM_MIB * 1048576L && host.n("PidsLimit") == 256L &&
            config.getValue("Env") == JsonArray(listOf(JsonPrimitive("HOSTNAME=qclient-offline-boot"))) && config.text("WorkingDir") == "/" &&
            host.getValue("SecurityOpt").jsonArray.map { it.jsonPrimitive.content }.toSet() == setOf("no-new-privileges", ARMOR) &&
            observed.text("AppArmorProfile") == "p0v3-private-v1" &&
            host.text("PidMode") == "private" && host.text("IpcMode") == "private" && host.text("UTSMode") == "private" &&
            empty(host["PortBindings"]) && empty(host["Binds"]) && networkAbsent(observed.o("NetworkSettings")["Networks"]) &&
            observed.getValue("Mounts").jsonArray.all { it.jsonObject.let { m ->
                m.text("Type") == "tmpfs" && m.text("Destination") == "/tmp" } } &&
            host.getValue("Devices").jsonArray.single().jsonObject.let {
                // 5.4 may omit the permissions field; exact :rw create argv is pinned above.
                it.text("PathOnHost") == "/dev/kvm" && it.text("PathInContainer") == "/dev/kvm" &&
                    it.text("CgroupPermissions") in setOf("", "rw") }) { "Native diagnostic identity/confinement mismatch at $step" }
        return observed.o("State")
    }

    private fun absent(dir: Path, step: String, name: String) {
        require(call(dir, step, listOf("container", "exists", name)).exitCode == 1) {
            "Diagnostic container absence not proved ($step)"
        }
    }

    internal fun bootProof(logs: String, api: String): JsonObject {
        val proof = obj(logs.lineSequence().filter { it.startsWith(MARKER) }.single().removePrefix(MARKER))
        val common = setOf("schemaVersion", "scope", "api", "engineSha256", "sandbox")
        val guest = setOf("serial", "bootCompleted", "sdk", "qemu", "avd", "launcherPid", "enginePid", "engineParent",
            "kvmDescriptors", "emulatorExit", "engineAbsent", "transportAbsent")
        require(proof.keys == if (api == "preflight") common else common + guest)
        require(proof.n("schemaVersion") == 1L && proof.text("scope") == SCOPE && proof.text("api") == api &&
            hash.matches(proof.text("engineSha256")))
        val sandbox = proof.o("sandbox")
        val net = sandbox.text("network")
        require(sandbox.keys == setOf("uid", "gid", "kvmApi", "network", "interfaces", "tmpfsBytes", "appArmor", "hostVsockBlocked") &&
            sandbox.bool("hostVsockBlocked") && sandbox.n("uid") == 1000L && sandbox.n("gid") == 1000L && sandbox.n("kvmApi") == 12L &&
            networkRef.matches(net) && net != hostNetwork && sandbox.getValue("interfaces") == JsonArray(listOf(JsonPrimitive("lo"))) &&
            sandbox.n("tmpfsBytes") == (TMPFS_GIB shl 30) &&
            sandbox.text("appArmor") in setOf("p0v3-private-v1 (enforce)", "p0v3-private-v1//&crun (enforce)",
                "crun//&p0v3-private-v1 (enforce)", "p0v3-private-v1//&crun (mixed)", "crun//&p0v3-private-v1 (mixed)"))
        if (api != "preflight") {
            val launcher = proof.n("launcherPid"); val engine = proof.n("enginePid"); val parent = proof.n("engineParent")
            require(proof.text("serial") == "emulator-5564" && proof.text("sdk") == api && proof.text("qemu") == "1" &&
                proof.text("avd") == "p0v3-api$api" && proof.text("bootCompleted") == "1" &&
                launcher > 1 && engine > 1 && (if (engine == launcher) parent == 1L else parent == launcher) &&
                proof.bool("kvmDescriptors") && proof.n("emulatorExit") == 0L && proof.bool("engineAbsent") &&
                proof.bool("transportAbsent"))
        }
        return proof
    }

    private fun guard(dir: Path, step: String) {
        val measured = beforeEffect()
        record(dir, "$step.capacity.json", buildJsonObject {
            put("memAvailableMiB", measured.availableMemoryMiB); put("usableDiskMiB", measured.usableDiskMiB)
            put("runtimeLocksAvailable", measured.availableRuntimeLocks); put("ramBudgetMiB", RAM_MIB); put("diskBudgetMiB", DISK_MIB)
            put("memFloorMiB", 16384); put("diskFloorMiB", 10240)
        })
        val profiles = loadedProfiles()
        require(profiles.size == 2 && profiles.toSet() == setOf("p0v3-private-v1 (enforce)", "crun (unconfined)")) {
            "Loaded runtime AppArmor profiles do not retain the required enforcing component"
        }
        record(dir, "$step.apparmor.json", JsonArray(profiles.map(::JsonPrimitive)))
    }

    private fun slot(dir: Path, id: String, api: String, pins: Map<String, String>): JsonObject {
        val name = "p0v3-$id-$api"
        val argv = createArgv(name, api, pins)
        absent(dir, "01-absent-before", name)
        guard(dir, "before-create")
        val create = call(dir, "02-create", argv)
        require(create.exitCode == 0 && hash.matches(create.output.trim())) { "Diagnostic create unresolved; no start or replay" }
        val cid = create.output.trim()
        val result = try {
            val initial = native(dir, "03-created-readback", cid, name, argv)
            require(!initial.bool("Running") && initial.n("Pid") == 0L && initial.text("Status") in setOf("created", "configured"))
            guard(dir, "before-start")
            val start = call(dir, "04-start", listOf("start", cid))
            require(start.exitCode == 0 && start.output.trim() == cid) { "Original diagnostic start did not acknowledge exact CID" }
            val waited = call(dir, "05-wait", listOf("wait", "--condition=exited", cid))
            require(waited.exitCode == 0 && waited.output.trim().matches(Regex("[0-9]{1,3}")))
            val body = call(dir, "06-logs", listOf("logs", "--tail=220", cid))
            require(body.exitCode == 0 && waited.output.trim() == "0") { "Boot-only process did not exit successfully; preserve native logs" }
            bootProof(body.output, api)
        } finally {
            // Only the exact known original CID may be fenced. No broad removal or forced rm.
            val observed = native(dir, "07-pre-fence-readback", cid, name, argv, strict = false)
            val priorPid = observed.n("Pid")
            if (observed.bool("Running")) {
                require(priorPid > 1L)
                val stop = call(dir, "08-stop", listOf("stop", "--time=8", cid))
                require(stop.exitCode == 0 && stop.output.trim() == cid) { "Original stop unresolved; no removal or new guest" }
            }
            val stopped = native(dir, "09-stopped-readback", cid, name, argv, strict = false)
            require(!stopped.bool("Running") && stopped.n("Pid") == 0L &&
                stopped.text("Status") in setOf("created", "configured", "exited", "stopped"))
            if (priorPid > 1L) require(!Files.exists(Path.of("/proc/$priorPid/ns/net"), NOFOLLOW_LINKS))
            val rm = call(dir, "10-remove-stopped", listOf("rm", cid))
            require(rm.exitCode == 0 && rm.output.trim() == cid) { "Original stopped removal unresolved; no replay" }
            absent(dir, "11-original-cid-absent", cid)
            absent(dir, "12-original-name-absent", name)
            record(dir, "fenced.json", buildJsonObject { put("scope", SCOPE); put("containerId", cid); put("name", name)
                put("originalAbsent", true) })
        }
        record(dir, "diagnostic-result.json", result)
        return result
    }

    fun run(root: Path, id: String, mode: String, inventory: AcquiredImage,
        pins: Map<String, String>): JsonObject {
        admit(id, mode, now())
        require(inventory.pinnedImage == IMAGE && inventory.selectedManifestDigest == OCI)
        val dir = folder(root, id)
        val outstanding = call(dir, "owner-diagnostic-census", listOf("ps", "--all", "--quiet", "--filter=label=$LABEL"))
        require(outstanding.exitCode == 0 && outstanding.output.isBlank()) { "Existing diagnostic container: reconcile, do not replay" }
        val image = call(dir, "pinned-live-image-inspect", listOf("image", "inspect", IMAGE))
        require(image.exitCode == 0)
        ImageStaging.localNativeIdentity(inventory, image.output)
        require(Json.parseToJsonElement(image.output).jsonArray.single().jsonObject.text("Digest") == NATIVE) {
            "Live native manifest identity differs from retained image; OCI export digest is independent"
        }
        val proofs = (if (mode == "preflight") listOf("preflight") else listOf("34", "36")).map { api ->
            // A later slot cannot be created before the previous result AND original absence.
            slot(folder(dir, api), id, api, pins)
        }
        return buildJsonObject {
            put("schemaVersion", 1); put("scope", SCOPE); put("id", id); put("image", IMAGE); put("inventorySha256", INVENTORY)
            put("productionControllerLaunchVerified", false); put("qualificationEvidenceProduced", false)
            put("diagnostics", JsonArray(proofs))
        }.also { record(dir, "session-result.json", it) }
    }
}
