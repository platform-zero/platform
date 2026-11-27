package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*

/** An exact selected host command, never shell text or an ambient environment overlay. */
internal data class PortableHostCommand(val argv: List<String>, val environment: Map<String, String>) {
    fun builder(): ProcessBuilder = ProcessBuilder(argv).apply {
        environment().clear()
        environment().putAll(this@PortableHostCommand.environment)
    }

    fun run(timeoutSeconds: Long = 20, outputLimit: Int = 65536, stdin: ByteArray? = null): RuntimeCommandResult {
        require(timeoutSeconds in 1..900 && outputLimit in 1..2_000_000 && (stdin == null || stdin.size in 1..4194304))
        val child = builder().redirectError(ProcessBuilder.Redirect.DISCARD).start()
        try {
            val writer = if (stdin == null) { child.outputStream.close(); null }
                else CompletableFuture.runAsync { child.outputStream.use { it.write(stdin) } }
            val stdout = CompletableFuture.supplyAsync { child.inputStream.use { it.readNBytes(outputLimit + 1) } }
            if (!child.waitFor(timeoutSeconds, TimeUnit.SECONDS)) throw PrivateCommandTimeout()
            writer?.get(5, TimeUnit.SECONDS)
            val bytes = stdout.get(5, TimeUnit.SECONDS)
            require(bytes.size <= outputLimit) { "Portable host readback exceeded its bound" }
            return RuntimeCommandResult(child.exitValue(), bytes.decodeToString(throwOnInvalidSequence = true))
        } finally {
            if (child.isAlive) {
                child.toHandle().descendants().use { it.toList().asReversed().forEach { descendant -> descendant.destroyForcibly() } }
                child.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
            }
        }
    }
}

/** Construct only the selected owner's fixed privileged routes. General data and process
 * commands still belong to the owner stage and its original write-ahead locks. */
internal class PortableOwnerCommands(private val host: PortableHostRuntime) {
    private val sterile = mapOf("LANG" to "C.UTF-8", "LC_ALL" to "C.UTF-8")
    private fun sudo() = listOf(host.tool("sudo").path, "-n")
    private fun systemctl() = host.tool("systemctl").path
    private fun bound(spec: PrivateDeploymentSpec, process: RuntimeProcess) =
        requirePortableOwnerProcess(host, spec, process)

    fun show(spec: PrivateDeploymentSpec, process: RuntimeProcess, properties: List<String>): PortableHostCommand {
        bound(spec, process)
        require(properties.isNotEmpty() && properties.distinct().size == properties.size &&
            properties.all { it in SHOW_PROPERTIES })
        return PortableHostCommand(listOf(systemctl(), "show", "--no-pager", "--property=${properties.joinToString(",")}",
            "${host.unitName(process.id)}.service"), sterile)
    }

    fun actuator(spec: PrivateDeploymentSpec, delegation: RuntimeQuadletDelegation): QuadletUnitManager = QuadletUnitManager { action, unit ->
        delegation.requirePortableHost(host)
        val process = spec.processes.singleOrNull { "${host.unitName(it.id)}.service" == unit }
        val selected = requireNotNull(process) { "Unselected portable systemd unit" }
        host.requireOwner()
        bound(spec, selected)
        require(action in setOf("start", "stop"))
        val command = PortableHostCommand(sudo() + listOf(systemctl(), action, unit), sterile)
        delegation.reserveActuation(host.context.generation, spec.name, selected.id, action)
        val result = command.run(if (action == "start") 740 else 180, 8192)
        require(result.exitCode == 0) { "Original portable unit command uncertain; reconcile, never replay" }
    }

    fun reload(): PortableHostCommand {
        host.requireOwner()
        return PortableHostCommand(sudo() + listOf(systemctl(), "daemon-reload"), sterile)
    }

    fun installerCopy(controller: String, index: Int, expected: String): PortableHostCommand {
        host.requireOwner()
        require(index in 0..4095 && Regex("[a-f0-9]{64}").matches(expected))
        val lib = PinnedBackupController.portableLauncher(host, controller).parent.parent.resolve("lib")
        val jars = Files.list(lib).use { paths ->
            paths.filter { it.fileName.toString().endsWith(".jar") }.sorted().toList()
        }
        require(jars.size in 1..31 && lib.resolve("p0-v3-platform.jar") in jars)
        // Supply the selected JVM explicitly, not a root launcher searching its sudo environment.
        return PortableHostCommand(sudo() + listOf(host.tool("java").path, "-cp", jars.joinToString(":"),
            "net.datamancy.platform.MainKt", "runtime", "quadlet-copy-portable", host.context.policy.siteId,
            host.context.generation, host.member, index.toString(), expected, controller), sterile)
    }

    fun userSystemctl(generation: String, args: List<String>): PortableHostCommand {
        host.requireOwner()
        require(generation == host.context.generation)
        host.requireUserUnits()
        val unit = "${host.unitName("managed-broker")}.service"
        require(args == listOf("daemon-reload") || args == listOf("start", unit) || args == listOf("stop", unit) ||
            args.size == 4 && args[0] == "show" && args[1] == unit && args[3] == "--no-pager" &&
            args[2] in setOf("--property=Id,ActiveState,MainPID,FragmentPath,NeedDaemonReload",
                "--property=Id,FragmentPath,NeedDaemonReload,DropInPaths"))
        return PortableHostCommand(listOf(systemctl(), "--user") + args,
            sterile + mapOf("HOME" to host.ownerHome.toString(), "XDG_RUNTIME_DIR" to host.userRuntime.toString()))
    }

    fun requireTerminalUnit(spec: PrivateDeploymentSpec, process: RuntimeProcess): ByteArray {
        val wanted = listOf("Id", "ActiveState", "MainPID", "ControlPID", "Job", "SourcePath")
        val reply = show(spec, process, wanted).run(20, 8192)
        require(reply.exitCode == 0)
        val rows = reply.output.lineSequence().filter { it.isNotEmpty() }.map {
            require('=' in it)
            it.substringBefore('=') to it.substringAfter('=')
        }.toList()
        val values = rows.toMap()
        require(rows.size == wanted.size && values.keys == wanted.toSet() &&
            values["Id"] == "${host.unitName(process.id)}.service" && values["ActiveState"] == "inactive" &&
            values["MainPID"] == "0" && values["ControlPID"] == "0" && values["Job"] in setOf("0", "") &&
            values["SourcePath"] == host.quadletDestination("${host.unitName(process.id)}.container").toString()) {
            "Selected unit has no exact terminal state"
        }
        return reply.output.encodeToByteArray()
    }

    fun inspect(spec: PrivateDeploymentSpec, process: RuntimeProcess): PortableHostCommand {
        bound(spec, process)
        spec.store.verifyConfiguration(host)
        return PortableHostCommand(spec.store.prefix(host) + listOf("container", "inspect", containerName(spec, process)), sterile)
    }

    /** For the already authorized unit's foreground helper, never a general launch API.
     * Re-translate the exact selected source before any native argv is returned. Do not
     * fabricate NOTIFY_SOCKET; sudo policy must explicitly preserve this one fixed value. */
    fun foreground(spec: PrivateDeploymentSpec, process: RuntimeProcess, fingerprint: String,
        generatedArgv: List<String>, inheritedNotifySocket: String?): PortableHostCommand {
        host.requireOwner()
        bound(spec, process)
        require(!process.oneShot && inheritedNotifySocket == "/run/systemd/notify")
        spec.store.verifyConfiguration(host)
        val checked = RuntimeQuadletGeneratedStart.fromPinnedGenerator(spec, process, host)
        val expected = RuntimeQuadletGeneratedStart.expand(checked, spec, process, fingerprint, host = host)
        host.tool("podman")
        val notifyFlags = expected.indices.filter { expected[it] == "--sdnotify" || expected[it].startsWith("--sdnotify=") }
        val notify = notifyFlags.singleOrNull()?.let { i ->
            expected[i] == "--sdnotify=conmon" || expected[i] == "--sdnotify" && expected.getOrNull(i + 1) == "conmon"
        } == true
        require(generatedArgv == expected && notify) {
            "Unselected portable foreground launch/notify configuration"
        }
        return PortableHostCommand(sudo() + "--preserve-env=NOTIFY_SOCKET" + expected,
            sterile + ("NOTIFY_SOCKET" to "/run/systemd/notify"))
    }

    fun initializer(spec: PrivateDeploymentSpec, process: RuntimeProcess, fingerprint: String,
        originalInitializer: String, generatedArgv: List<String>): PortableHostCommand {
        host.requireOwner()
        bound(spec, process)
        require(process.oneShot)
        val digest = ReleaseLocks.sha256(ReleasePrivateFiles.read(host.generationRoot.resolve(
            "quadlet-${process.id}.intent.json"), 8192))
        require(originalInitializer == digest) { "Foreign original initializer" }
        spec.store.verifyConfiguration(host)
        val checked = RuntimeQuadletGeneratedStart.fromPinnedGenerator(spec, process, host)
        val expected = RuntimeQuadletGeneratedStart.expand(checked, spec, process, fingerprint, digest, host)
        require(generatedArgv == expected)
        return PortableHostCommand(sudo() + expected, sterile)
    }

    /** These transports consume the caller's original fsynced launch intent. The owner
     * callback is required throughout; stdout is never a native launch acknowledgement. */
    fun runInitializer(spec: PrivateDeploymentSpec, process: RuntimeProcess, fingerprint: String, originalInitializer: String,
        generatedArgv: List<String>, checkOwner: () -> Unit): RuntimeCommandResult {
        val command = initializer(spec, process, fingerprint, originalInitializer, generatedArgv)
        return runOwnedLaunch(command, spec, process, fingerprint, generatedArgv, checkOwner) { child ->
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(700)
            while (!child.waitFor(200, TimeUnit.MILLISECONDS)) {
                require(System.nanoTime() < deadline) { "Original portable initializer exceeded its deadline" }
                checkOwner()
            }
            checkOwner()
            RuntimeCommandResult(child.exitValue(), "")
        }
    }

    fun superviseForeground(spec: PrivateDeploymentSpec, process: RuntimeProcess, fingerprint: String,
        generatedArgv: List<String>, inheritedNotifySocket: String?, checkOwner: () -> Unit,
        onObservedRunning: () -> Boolean, conmonCustody: () -> Boolean, stopRequested: () -> Boolean): RuntimeCommandResult {
        val command = foreground(spec, process, fingerprint, generatedArgv, inheritedNotifySocket)
        return runOwnedLaunch(command, spec, process, fingerprint, generatedArgv, checkOwner) { child ->
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(700)
            var observed = false
            while (true) {
                val exited = child.waitFor(200, TimeUnit.MILLISECONDS)
                checkOwner()
                if (!observed) {
                    require(System.nanoTime() < deadline) { "Original portable foreground start exceeded its deadline" }
                    observed = onObservedRunning()
                }
                if (exited) {
                    require(observed) { "Portable foreground command exited before original CID readback" }
                    break
                }
            }
            val exit = child.exitValue()
            if (exit == 0 && !stopRequested()) {
                require(conmonCustody()) { "Original portable notify/MainPID custody was not established" }
                while (!stopRequested()) {
                    checkOwner()
                    Thread.sleep(200)
                }
                checkOwner()
            }
            RuntimeCommandResult(exit, "")
        }
    }

    private fun runOwnedLaunch(command: PortableHostCommand, spec: PrivateDeploymentSpec, process: RuntimeProcess,
        fingerprint: String, argv: List<String>, checkOwner: () -> Unit, await: (Process) -> RuntimeCommandResult): RuntimeCommandResult {
        val root = host.generationRoot
        val member = spec.name
        val proc = process.id
        fun path(suffix: String) = PortableOwnerEpisodes.path(root, "quadlet-launch-$member-$proc.$suffix", member, proc, true)
        val intent = ReleasePrivateFiles.read(path("intent"), 8192)
        val launch = Json.decodeFromString<QuadletLaunchIntent>(intent.decodeToString(throwOnInvalidSequence = true))
        val start = PortableOwnerEpisodes.path(root, "quadlet-delegate-$member-$proc-start.intent", member, proc, true)
        require(launch.schemaVersion == 1 && launch.member == member && launch.process == proc &&
            launch.fingerprint == fingerprint && launch.delegationSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(start, 8192)) &&
            launch.generatedArgvSha256 == ReleaseLocks.sha256(argv.joinToString("\u0000").encodeToByteArray()) &&
            !Files.exists(path("result"), NOFOLLOW_LINKS))
        checkOwner()
        ReleasePrivateFiles.save(path("attempt"), (ReleaseLocks.sha256(intent) + "\n").encodeToByteArray())
        checkOwner()
        val child = command.builder().redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD).start()
        try {
            child.outputStream.close()
            return await(child)
        } finally {
            if (child.isAlive) {
                child.toHandle().descendants().use { it.toList().asReversed().forEach { descendant -> descendant.destroyForcibly() } }
                child.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
            }
        }
    }

    /** Unit-run/stop transport; effects are restricted to the original retained stop intent/CID. */
    fun processCommands(spec: PrivateDeploymentSpec, process: RuntimeProcess,
        delegation: RuntimeQuadletDelegation): RuntimeCommands {
        delegation.requirePortableHost(host)
        bound(spec, process)
        val name = containerName(spec, process)
        val read = spec.store.readbackCommands(host, 45)
        fun original(stem: String, extension: String) = delegation.effectPath(
            "quadlet-$stem-${spec.name}-${process.id}.$extension", spec.name, process.id)
        return RuntimeCommands { args ->
            when {
                args == listOf("container", "ls", "--all", "--format", "{{.Names}}") -> read.run(args)
                args == listOf("container", "inspect", name) -> read.run(args).also { answer ->
                    val path = original("launch", "result")
                    if (answer.exitCode == 0 && (Files.exists(path, NOFOLLOW_LINKS) ||
                            Files.exists(delegateStopPath(host, spec, process), NOFOLLOW_LINKS))) {
                        val launch = readLaunch(path)
                        require(launch.schemaVersion == 1 && launch.nativeAcknowledged && launch.imageId == process.imageId)
                        require(Json.parseToJsonElement(answer.output).jsonArray.single().jsonObject
                            .getValue("Id").jsonPrimitive.content == launch.containerId) { "Changed original CID" }
                    }
                }
                args.size == 4 && args.take(3) == listOf("container", "stop", "--time=30") -> {
                    val lease = delegation.authorize(host.context.generation, spec.name, process.id, "stop")
                    val launch = readLaunch(original("launch", "result"))
                    val stopBytes = ReleasePrivateFiles.read(original("stop", "intent"), 8192)
                    val stop = Json.decodeFromString<QuadletStopIntent>(stopBytes.decodeToString(throwOnInvalidSequence = true))
                    val delegatePath = delegateStopPath(host, spec, process)
                    val cid = args[3]
                    requireOriginalPortableLaunch(host, spec, process, launch, lease.fingerprint)
                    require(launch.containerId == cid && stop.schemaVersion == 1 && stop.containerId == cid &&
                        stop.member == spec.name && stop.process == process.id && stop.fingerprint == lease.fingerprint &&
                        stop.delegationSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(delegatePath, 8192)) &&
                        listOf(original("stop", "result"), original("owner-loss", "intent"), original("owner-loss", "result"))
                            .none { Files.exists(it, NOFOLLOW_LINKS) }) {
                        "Portable stop is not the original acknowledged container"
                    }
                    val observed = inspect(spec, process).run()
                    require(observed.exitCode == 0)
                    val row = Json.parseToJsonElement(observed.output).jsonArray.single().jsonObject
                    val config = row.getValue("Config").jsonObject
                    val labels = config.getValue("Labels").jsonObject
                    val state = row.getValue("State").jsonObject
                    require(row.getValue("Id").jsonPrimitive.content == cid && row.getValue("Name").jsonPrimitive.content == name &&
                        row.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == process.imageId &&
                        config.getValue("Image").jsonPrimitive.content == process.image &&
                        labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
                        labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == stop.fingerprint &&
                        state.getValue("Running").jsonPrimitive.boolean && state.getValue("Status").jsonPrimitive.content == "running")
                    val command = spec.store.selectedCommand(host, args)
                    host.requireOwnerLocks(lease.ownerPid, lease.ownerStartTicks)
                    ReleasePrivateFiles.save(original("stop", "attempt"), (ReleaseLocks.sha256(stopBytes) + "\n").encodeToByteArray())
                    command.run(45, 4096)
                }
                else -> error("Unselected portable process command")
            }
        }
    }

    /** Post-exit containment of a demonstrably departed owner, never another StopUnit.
     * With no exact observation, keep the private fence and the original uncertainty. */
    fun guard(spec: PrivateDeploymentSpec, process: RuntimeProcess, delegation: RuntimeQuadletDelegation) {
        delegation.requirePortableHost(host)
        bound(spec, process)
        val generation = host.context.generation
        val member = spec.name
        val p = process.id
        fun path(stem: String, suffix: String) = delegation.effectPath("quadlet-$stem-$member-$p.$suffix", member, p)
        val lease = delegation.originalForGuard(generation, member, p)
        val launchPath = path("launch", "intent")
        if (!Files.exists(launchPath, NOFOLLOW_LINKS)) return
        val proof = delegation.originalOwnerProof(lease)
        if (proof == QuadletOwnerProof.VERIFIED) return
        fun departed(value: QuadletOwnerProof) = value == QuadletOwnerProof.PID_MISSING ||
            value == QuadletOwnerProof.START_TICKS_CHANGED
        require(departed(proof)) { "Original owner departure not established" }
        val original = ReleasePrivateFiles.read(launchPath, 8192)
        val attempt = path("launch", "attempt")
        if (!Files.exists(attempt, NOFOLLOW_LINKS)) return // The native transport was never authorized to run.
        val expectedAttempt = (ReleaseLocks.sha256(original) + "\n").encodeToByteArray()
        require(ReleasePrivateFiles.read(attempt, 65).contentEquals(expectedAttempt))
        val launch = Json.decodeFromString<QuadletLaunchIntent>(original.decodeToString(throwOnInvalidSequence = true))
        val start = delegation.effectPath("quadlet-delegate-$member-$p-start.intent", member, p)
        require(launch.schemaVersion == 1 && launch.member == member && launch.process == p &&
            launch.fingerprint == lease.fingerprint && Regex("[a-f0-9]{64}").matches(launch.generatedArgvSha256) &&
            launch.delegationSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(start, 8192)))
        val intentPath = path("owner-loss", "intent")
        val resultPath = path("owner-loss", "result")
        if (Files.exists(resultPath, NOFOLLOW_LINKS)) return
        RecoveryDeadline.within(120_000) {
            PrivateDeployment.withOrderedNativeLocks(listOf(member), host.context.memberBase) {
                require(delegation.originalForGuard(generation, member, p) == lease &&
                    departed(delegation.originalOwnerProof(lease)) && ReleasePrivateFiles.read(launchPath, 8192).contentEquals(original) &&
                    ReleasePrivateFiles.read(attempt, 65).contentEquals(expectedAttempt))
                if (RuntimeMaintenance.read(host.memberRoot, lease.fingerprint) == null)
                    RuntimeMaintenance.create(host.memberRoot, lease.fingerprint, "update", null)
                require(!Files.exists(intentPath, NOFOLLOW_LINKS) && !Files.exists(resultPath, NOFOLLOW_LINKS) &&
                    listOf("intent", "result", "attempt", "reconciliation").none { Files.exists(path("stop", it), NOFOLLOW_LINKS) }) {
                    "Original portable stop/containment may have occurred; no second effect"
                }
                val acknowledged = path("launch", "result").takeIf { Files.exists(it, NOFOLLOW_LINKS) }?.let {
                    readLaunch(it).also { result -> requireOriginalPortableLaunch(host, spec, process, result, lease.fingerprint) }
                }
                fun observe(): Pair<String, Boolean>? {
                    val reply = inspect(spec, process).run()
                    if (reply.exitCode != 0) return null
                    val row = Json.parseToJsonElement(reply.output).jsonArray.single().jsonObject
                    val cfg = row.getValue("Config").jsonObject
                    val labels = cfg.getValue("Labels").jsonObject
                    val cid = row.getValue("Id").jsonPrimitive.content
                    val state = row.getValue("State").jsonObject
                    val running = state.getValue("Running").jsonPrimitive.boolean
                    require(Regex("[a-f0-9]{64}").matches(cid) && (acknowledged == null || acknowledged.containerId == cid) &&
                        row.getValue("Name").jsonPrimitive.content == containerName(spec, process) &&
                        row.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == process.imageId &&
                        cfg.getValue("Image").jsonPrimitive.content == process.image &&
                        labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == member &&
                        labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == lease.fingerprint &&
                        state.getValue("Status").jsonPrimitive.content == (if (running) "running" else "exited")) {
                        "Portable owner-loss target changed or is not terminal/running"
                    }
                    return cid to running
                }
                val observed = observe()
                val evidence = "quadlet-owner-loss-v1\n${ReleaseLocks.sha256(original)}\n${observed?.first ?: "unobserved"}\n".encodeToByteArray()
                ReleasePrivateFiles.save(intentPath, evidence)
                if (observed != null) {
                    val (cid, running) = observed
                    if (running) {
                        val command = spec.store.selectedCommand(host, listOf("container", "stop", "--time=30", cid))
                        require(QuadletNativeLockProof.heldBy(host.memberRoot.resolve("runtime.lock"), ProcessHandle.current().pid()) &&
                            departed(delegation.originalOwnerProof(lease)))
                        require(command.run(45, 4096).exitCode == 0) { "Original portable containment ACK missing; no retry" }
                    }
                    require(observe() == (cid to false)) { "Original portable CID is not stopped" }
                    ReleasePrivateFiles.save(resultPath,
                        "quadlet-owner-loss-stopped-v1\n${ReleaseLocks.sha256(evidence)}\n$cid\n".encodeToByteArray())
                }
            }
        }
    }

    companion object {
        private val SHOW_PROPERTIES = setOf("LoadState", "ActiveState", "SubState", "Type", "NotifyAccess",
            "Restart", "MainPID", "ControlPID", "Job", "ControlGroup", "Id", "FragmentPath", "SourcePath", "DropInPaths", "User",
            "Delegate", "DelegateSubgroup", "DelegateControllers", "ExecStart", "ExecStartPre", "ExecStop", "ExecStopPost")
    }
}

private fun requirePortableOwnerProcess(host: PortableHostRuntime, spec: PrivateDeploymentSpec, process: RuntimeProcess) {
    host.requireMember(spec)
    require(spec.processes.singleOrNull { it.id == process.id } == process) { "Foreign portable owner process" }
}

private fun containerName(spec: PrivateDeploymentSpec, process: RuntimeProcess) = "p0v3-live-${spec.name}-${process.id}"
private fun readLaunch(path: Path) = Json.decodeFromString<QuadletLaunchResult>(ReleasePrivateFiles.read(path, 8192)
    .decodeToString(throwOnInvalidSequence = true))
private fun delegateStopPath(host: PortableHostRuntime, spec: PrivateDeploymentSpec, process: RuntimeProcess) =
    PortableOwnerEpisodes.path(host.generationRoot, "quadlet-delegate-${spec.name}-${process.id}-stop.intent",
        spec.name, process.id, true)

internal fun requireOriginalPortableLaunch(host: PortableHostRuntime, spec: PrivateDeploymentSpec, process: RuntimeProcess,
    launch: QuadletLaunchResult, fingerprint: String) {
    requirePortableOwnerProcess(host, spec, process)
    val hash = Regex("[a-f0-9]{64}")
    require(launch.schemaVersion == 1 && launch.nativeAcknowledged && launch.intentSha256.matches(hash) &&
        launch.containerId.matches(hash) && launch.imageId == process.imageId && fingerprint.matches(hash))
    val json = Json { encodeDefaults = true }
    val member = spec.name
    fun read(suffix: String) = ReleasePrivateFiles.read(PortableOwnerEpisodes.path(host.generationRoot,
        "quadlet-launch-$member-${process.id}.$suffix", member, process.id, !process.oneShot), 8192)
    val intent = read("intent")
    val decoded = json.decodeFromString<QuadletLaunchIntent>(intent.decodeToString(throwOnInvalidSequence = true))
    val result = read("result")
    fun delegate(suffix: String) = ReleasePrivateFiles.read(PortableOwnerEpisodes.path(host.generationRoot,
        "quadlet-delegate-$member-${process.id}-start.$suffix", member, process.id, !process.oneShot), 8192)
    val delegation = delegate("intent")
    val ackBytes = delegate("ack")
    val ack = json.decodeFromString<QuadletDelegationAck>(ackBytes.decodeToString(throwOnInvalidSequence = true))
    val lease = json.decodeFromString<QuadletDelegationIntent>(delegation.decodeToString(throwOnInvalidSequence = true))
    val stage = json.decodeFromString<GenerationIntent>(ReleasePrivateFiles.read(
        PortableOwnerEpisodes.effectRoot(host.generationRoot, !process.oneShot).resolve("stage.intent.json"), 8192)
        .decodeToString(throwOnInvalidSequence = true))
    require(stage.action == "stage" && stage.bundleSha256 == lease.bundleSha256 && lease.schemaVersion == 1)
    require(ack.schemaVersion == 1 && ack.action == "start" && ack.intentSha256 == ReleaseLocks.sha256(delegation) &&
        ack.installedAuditSha256 == lease.installedAuditSha256 && lease.generation == host.context.generation &&
        lease.member == member && lease.process == process.id && lease.action == "start" && lease.fingerprint == fingerprint &&
        read("attempt").contentEquals((launch.intentSha256 + "\n").encodeToByteArray()))
    require(decoded.schemaVersion == 1 && decoded.member == member && decoded.process == process.id &&
        decoded.fingerprint == fingerprint && decoded.delegationSha256 == ack.intentSha256 && decoded.generatedArgvSha256.matches(hash) &&
        json.encodeToString(QuadletLaunchIntent.serializer(), decoded).encodeToByteArray().contentEquals(intent) &&
        json.encodeToString(QuadletLaunchResult.serializer(), launch).encodeToByteArray().contentEquals(result) &&
        launch.intentSha256 == ReleaseLocks.sha256(intent)) { "Missing or foreign original portable launch acknowledgement" }
}

/** Optional adapter: B selects it only for the independently reopened portable owner scope.
 * No irreversible action is performed here. The caller retains the original launch intent,
 * slot, locks and ACK; a missing or inconsistent observation is never healed/retried here. */
internal class PortableOwnerReadback(private val host: PortableHostRuntime) {
    private val commands = PortableOwnerCommands(host)

    fun requireServing(spec: PrivateDeploymentSpec, process: RuntimeProcess, launch: QuadletLaunchResult,
        fingerprint: String): QuadletSystemdServingObservation {
        host.requireOwner()
        require(!process.oneShot)
        requireOriginalPortableLaunch(host, spec, process, launch, fingerprint)
        val unit = "${host.unitName(process.id)}.service"
        fun selectedContainer() = container(success(commands.inspect(spec, process).run()), spec, process, launch, fingerprint)
        fun selectedSystemd() = fields(success(commands.show(spec, process, SERVING_FIELDS).run(20, 8192)))
        val native = selectedContainer()
        val systemd = selectedSystemd()
        val pid = systemd.getValue("MainPID").toLongOrNull() ?: error("Missing portable notify MainPID")
        val group = systemd.getValue("ControlGroup")
        require(pid in 2..Int.MAX_VALUE.toLong() && group == "/system.slice/$unit")
        require(systemd.getValue("Id") == unit && systemd.getValue("SourcePath") ==
            host.quadletDestination("${host.unitName(process.id)}.container").toString() &&
            systemd.getValue("FragmentPath") == "/run/systemd/generator/$unit" && systemd.getValue("DropInPaths") ==
            host.quadletDestination("$unit.d/50-p0-lifecycle.conf").toString())
        if (systemd.getValue("ActiveState") != "active") throw QuadletServingProofFailure(
            QuadletSystemdServingObservation(unit, systemd.getValue("LoadState"), systemd.getValue("ActiveState"),
                systemd.getValue("SubState"), systemd.getValue("Type"), systemd.getValue("NotifyAccess"),
                systemd.getValue("Restart"), pid, group, false, "pending", false))
        fun selectedProc() = proc(pid, native.conmonPid, launch.containerId)
        val snapshot = selectedProc()
        val inUnit = delegated(group, snapshot.cgroup)
        val kind = when {
            snapshot.uid == 0L && snapshot.gid == 0L && (native.conmonPid == null || pid == native.conmonPid) -> "conmon"
            inUnit && snapshot.uid == host.ownerUid && snapshot.gid == host.ownerGid -> "java"
            else -> error("Foreign portable notify MainPID")
        }
        val boundConmon = if (kind == "conmon") {
            val pin = host.tool("conmon")
            require(snapshot.exe == pin.path && conmonMatches(snapshot.argv, pin.path, launch.containerId,
                host.canonicalGraphRoot.resolve("overlay-containers/${launch.containerId}/userdata").toString()))
            true
        } else {
            val java = host.tool("java").path
            val controller = requireNotNull(spec.fragmentBinding?.controllerSha256)
            val tree = PinnedBackupController.portableLauncher(host, controller).parent.parent
            require(snapshot.exe == java && javaMatches(snapshot.argv, java, tree, host.context.policy.siteId,
                host.context.generation, spec.name, process.id))
            false
        }
        val observation = QuadletSystemdServingObservation(unit, systemd.getValue("LoadState"), systemd.getValue("ActiveState"),
            systemd.getValue("SubState"), systemd.getValue("Type"), systemd.getValue("NotifyAccess"), systemd.getValue("Restart"),
            pid, group, inUnit, kind, boundConmon)
        if (!(observation.loadState == "loaded" && observation.activeState == "active" && observation.subState == "running" &&
            observation.type == "notify" && observation.notifyAccess == "all" && observation.restart == "no")) {
            throw QuadletServingProofFailure(observation)
        }
        require(selectedContainer() == native && selectedSystemd() == systemd && selectedProc() == snapshot) {
            "Portable container, unit or notify process changed during readback"
        }
        return observation
    }

    private fun success(result: RuntimeCommandResult): String {
        require(result.exitCode == 0 && result.output.isNotEmpty()) { "Selected portable host readback failed" }
        return result.output
    }

    private fun fields(text: String): Map<String, String> {
        val pairs = text.lineSequence().filter { it.isNotEmpty() }.map {
            require('=' in it && '\u0000' !in it)
            it.substringBefore('=') to it.substringAfter('=')
        }.toList()
        val values = pairs.toMap()
        require(pairs.size == SERVING_FIELDS.size && values.keys == SERVING_FIELDS.toSet()) { "Ambiguous portable systemd state" }
        return values
    }

    private data class Native(val pid: Long, val conmonPid: Long?)
    private fun container(text: String, spec: PrivateDeploymentSpec, process: RuntimeProcess,
        launch: QuadletLaunchResult, fingerprint: String): Native {
        val row = Json.parseToJsonElement(text).jsonArray.single().jsonObject
        val cfg = row.getValue("Config").jsonObject
        val labels = cfg.getValue("Labels").jsonObject
        val state = row.getValue("State").jsonObject
        require(row.getValue("Id").jsonPrimitive.content == launch.containerId &&
            row.getValue("Name").jsonPrimitive.content == containerName(spec, process) &&
            row.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == process.imageId &&
            cfg.getValue("Image").jsonPrimitive.content == process.image &&
            labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
            labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == fingerprint &&
            state.getValue("Running").jsonPrimitive.boolean && state.getValue("Status").jsonPrimitive.content == "running") {
            "Portable original CID, image, fingerprints or running state disagree"
        }
        val reportedConmonPids = listOfNotNull(state["ConmonPid"], row["ConmonPid"]).map { it.jsonPrimitive.long }.toSet()
        require(reportedConmonPids.size <= 1)
        val result = Native(state.getValue("Pid").jsonPrimitive.long, reportedConmonPids.singleOrNull())
        require(result.pid > 1 && (result.conmonPid == null || result.conmonPid > 1))
        return result
    }

    private data class Proc(val identity: Map<String, Any>, val startTicks: Long, val argv: List<String>,
        val cgroup: String, val exe: String, val uid: Long, val gid: Long)
    private fun proc(pid: Long, observedConmonPid: Long?, cid: String): Proc {
        val path = Path.of("/proc/$pid")
        fun identity() = Files.readAttributes(path, "unix:dev,ino", NOFOLLOW_LINKS)
        fun bytes(name: String, limit: Int): ByteArray = Files.newInputStream(path.resolve(name), NOFOLLOW_LINKS).use {
            it.readNBytes(limit + 1)
        }.also { require(it.size in 1..limit) }
        fun ticks(): Long {
            val stat = bytes("stat", 8192).decodeToString(throwOnInvalidSequence = true)
            require(stat.startsWith("$pid (") && stat.contains(") "))
            return stat.substringAfterLast(") ").trim().split(Regex(" +"))[19].toLong().also { require(it > 0) }
        }
        val id = identity()
        val start = ticks()
        val raw = bytes("cmdline", 32768).decodeToString(throwOnInvalidSequence = true)
        require(raw.endsWith('\u0000'))
        val status = bytes("status", 65536).decodeToString(throwOnInvalidSequence = true)
        fun idOf(field: String): Long {
            val row = status.lineSequence().single { it.startsWith("$field:") }.substringAfter(':').trim().split(Regex("\\s+"))
            require(row.size == 4 && row.toSet().size == 1 && row.first().matches(Regex("[0-9]{1,10}")))
            return row.first().toLong()
        }
        val argv = raw.dropLast(1).split('\u0000')
        val uid = idOf("Uid")
        val gid = idOf("Gid")
        val cgroup = bytes("cgroup", 4096).decodeToString(throwOnInvalidSequence = true)
        val exe = if (uid == 0L && gid == 0L) {
            // Linux protects even readlink(/proc/<root pid>/exe) with ptrace checks.
            // Only the matching original conmon may reach this fixed privileged read.
            val pinned = host.tool("conmon").path
            require((observedConmonPid == null || observedConmonPid == pid) && conmonMatches(argv, pinned, cid,
                host.canonicalGraphRoot.resolve("overlay-containers/$cid/userdata").toString()))
            val reply = PortableHostCommand(listOf(host.tool("sudo").path, "-n", host.tool("readlink").path,
                "--", path.resolve("exe").toString()), mapOf("LANG" to "C.UTF-8", "LC_ALL" to "C.UTF-8")).run(10, 4096)
            require(reply.exitCode == 0 && reply.output == "$pinned\n") { "Pinned original conmon executable proof unavailable" }
            pinned
        } else Files.readSymbolicLink(path.resolve("exe")).toString()
        val result = Proc(id, start, argv, cgroup, exe, uid, gid)
        require(identity() == id && ticks() == start)
        return result
    }

    companion object {
        private val SERVING_FIELDS = listOf("Id", "SourcePath", "FragmentPath", "DropInPaths", "LoadState", "ActiveState", "SubState",
            "Type", "NotifyAccess", "Restart", "MainPID", "ControlGroup")

        internal fun delegated(group: String, cgroup: String): Boolean {
            val path = cgroup.lineSequence().singleOrNull { it.startsWith("0::") }?.removePrefix("0::") ?: return false
            return path == "$group/p0v3-supervisor" || path.startsWith("$group/p0v3-supervisor/")
        }

        internal fun conmonMatches(argv: List<String>, executable: String, cid: String, bundle: String): Boolean {
            fun exactly(flag: String, value: String) = argv.indices.filter { argv[it] == flag || argv[it].startsWith("$flag=") }
                .singleOrNull()?.let { argv[it] == flag && argv.getOrNull(it + 1) == value } == true
            return argv.firstOrNull() == executable && argv.none { it.substringBefore('=') in setOf("--cid", "--bundle") } &&
                exactly("-c", cid) && exactly("-b", bundle)
        }

        internal fun javaMatches(argv: List<String>, java: String, tree: Path, site: String, generation: String,
            member: String, process: String): Boolean {
            val suffix = listOf("net.datamancy.platform.MainKt", "runtime", "unit-run-portable", site, generation, member, process)
            if (argv.firstOrNull() != java || argv.takeLast(suffix.size) != suffix) return false
            val flags = argv.indices.filter { argv[it] in setOf("-cp", "-classpath", "--class-path") }
            val index = flags.singleOrNull() ?: return false
            if (index != argv.size - suffix.size - 2) return false
            val paths = argv[index + 1].split(':').map { runCatching { PortableHostRuntime.cleanPath(it) }.getOrNull() ?: return false }
            return paths.isNotEmpty() && paths.distinct().size == paths.size && tree.resolve("lib/p0-v3-platform.jar") in paths &&
                paths.all { it.parent == tree.resolve("lib") && it.fileName.toString().endsWith(".jar") }
        }
    }
}
