package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Invoked in-process by the installed-parser regression after its own real PREPARE.
 * Do not populate any install/delegation/member/launch/stop receipt in this fixture.
 * Only the native executor and readback simulate state; real helpers write the journal. */
internal object PortableJoinedOwnerFixture {
    internal enum class Scenario { START_STOP_RESTART, LOST_NATIVE_STOP_ACK }

    /** Reduced, synthetic sealed member, not GenerationRuntime PREPARE or a full release. Its member
     * manifest and input closure come exclusively from the ordinary RuntimePreparation writer. */
    internal fun preparedFixture(scratch: Path, scenario: Scenario = Scenario.START_STOP_RESTART,
        siteId: String = "cedar", generation: String = "q-123456abcdef",
        makeRelease: ((Path) -> String)? = null,
        afterLostStop: ((PortableInstallContext, String, String) -> Unit)? = null,
        run: (PortableHostRuntime, GenerationBundle, String, (GenerationBundle, String) -> Unit) -> Unit) {
        require(afterLostStop == null || scenario == Scenario.LOST_NATIVE_STOP_ACK)
        val identity = UnixSystem()
        check(identity.uid in 1..65534 && identity.gid in 1..65534) { "Run the detached owner regression as a non-root test owner" }
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val release = scratch.resolve("release")
        val state = Files.createDirectory(scratch.resolve("state"), mode)
        val policy = PortableSitePolicy(siteId = siteId, profile = PortableInstallContract.PROFILE, privateDomain = "$siteId.test")
        val manifestSha256 = makeRelease?.invoke(release) ?: "2".repeat(64)
        require(PortableInstallContract.digest.matches(manifestSha256))
        val tools = mapOf("java" to scratch.resolve("tools/jdk/bin/java"), "podman" to scratch.resolve("tools/podman"),
            "setpriv" to scratch.resolve("tools/setpriv"), "platform-controller" to release.resolve("controller/bin/p0-v3-platform"))
        val bootstrap = PortableHostBootstrap(siteId = policy.siteId, sitePolicySha256 = PortableInstallContract.policySha256(policy),
            releaseManifestSha256 = manifestSha256, ownerUid = identity.uid, ownerGid = identity.gid,
            dataRoot = state.toString(), runtimeRoot = scratch.resolve("run").toString(), releaseRoot = release.toString(),
            tools = tools.mapValues { (_, path) -> PortablePathDigest(path.toString(), "3".repeat(64)) })
        val json = PortableOwnerEpisodes.json
        val context = PortableInstallContract.detached(PortableInstallContract.policyBytes(policy), PortableInstallContract.canonical(
            json.encodeToJsonElement(PortableHostBootstrap.serializer(), bootstrap)), generation, scratch)
        val host = PortableHostRuntime.from(context)
        val selectedRelease = if (makeRelease == null) null else PortableReleaseInputs.openSelected(context)
        val controller = selectedRelease?.controllerSha256 ?: "1".repeat(64)
        // The portable wire requires the real packaged recipe/pins, even for this
        // reduced member. No principal services or notebooks are being exercised.
        val graphResources = selectedRelease?.graphResources ?: packagedGraphResources()
        Files.createDirectory(context.generationBase, mode)
        Files.createDirectory(context.generationRoot, mode)
        val imageId = "4".repeat(64)
        val init = RuntimeProcess("initial", "localhost/joined-fixture@sha256:$imageId", imageId, userId = 1000,
            oneShot = true, environmentFile = "fixture.env")
        val database = init.copy(id = "database", oneShot = false, readiness = listOf("/bin/true"), dependencies = listOf(init.id))
        val web = database.copy(id = "web", dependencies = listOf(database.id))
        val spec = PrivateDeploymentSpec(name = context.member, volumes = emptyList(), processes = listOf(web, init, database),
            store = RuntimeStore.CANONICAL_V2, executionBackend = RuntimeExecutionBackend.QUADLET_V2,
            fragmentBinding = RuntimeFragmentBinding(NativeBaoPrincipalCandidate.RECIPE, "INSTALL", graphResources,
                controller, identity.uid.toInt(), identity.gid.toInt(), context.binding))
        CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
        val manifest = RuntimePreparation.preparePortable(spec, context) { mapOf("fixture.env" to "P0_FIXTURE=synthetic\n") }
        assertEquals(spec, PrivateDeployment.read(manifest))
        val inputHashes = PrivateDeployment.inputNames(spec).associateWith { name ->
            ReleaseLocks.sha256(ReleasePrivateFiles.read(context.memberRoot.resolve(name)))
        }
        val manifestSha = ReleaseLocks.sha256(ReleasePrivateFiles.read(manifest))
        val member = GenerationMember(spec.name)
        val request = GenerationRequest(id = generation, candidateSha256 = context.candidateSha256,
            members = listOf(member), diskReservationMiB = 1024, store = spec.store, portable = context.binding)
        val summary = AssemblySummary(AssemblyRequest(id = generation, candidateSha256 = context.candidateSha256,
            inventorySha256 = imageId, selections = listOf(AssemblySelection(NativeBaoPrincipalCandidate.RECIPE)),
            diskReservationMiB = 1024, store = spec.store), emptyList(), emptySet())
        val summaryDigest = ReleaseLocks.sha256(json.encodeToString(AssemblySummary.serializer(), summary).encodeToByteArray())
        val ownership = BoundSiteOwnership(summary, SiteOwnership(site = policy.siteId, assemblySha256 = summaryDigest,
            processes = emptyList(), state = emptyList(), inputs = emptyList(), routes = emptyList()), emptySet())
        val pin = GenerationPin(member, manifestSha, inputHashes, PrivateDeployment.expectedFingerprint(spec, inputHashes, context), spec)
        val bundle = GenerationBundle(request, listOf(pin), 1536, summaryDigest, ownership = ownership)
        val raw = json.encodeToString(GenerationBundle.serializer(), bundle).encodeToByteArray()
        val expected = ReleaseLocks.sha256(raw)
        ReleasePrivateFiles.save(context.generationRoot.resolve("bundle.json"), raw)
        val lockMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        fun verify(actual: GenerationBundle, sha: String) {
            require(actual == bundle && sha == expected && PrivateDeployment.read(manifest) == spec &&
                ReleaseLocks.sha256(ReleasePrivateFiles.read(manifest)) == actual.members.single().manifestSha256 &&
                actual.members.single().inputHashes.all { (name, digest) ->
                    ReleaseLocks.sha256(ReleasePrivateFiles.read(context.memberRoot.resolve(name))) == digest
                })
        }
        FileChannel.open(state.resolve("rss-controller.lock"), setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), lockMode).use { rss ->
            rss.lock().use {
                FileChannel.open(context.generationBase.resolve("generation.lock"), setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), lockMode).use { gen ->
                    gen.lock().use {
                        PrivateDeployment.withRetainedNativeLocks(listOf(spec.name), context.memberBase) {
                            run(host, bundle, expected, ::verify)
                        }
                    }
                }
            }
        }
        if (afterLostStop != null) {
            val entry = PortableOwnerEpisodes.current(context.generationRoot)
            require(entry.episode.bundleSha256 == expected && Files.isRegularFile(entry.directory.resolve("stop.intent.json")) &&
                Files.notExists(entry.directory.resolve("terminal.json")))
            afterLostStop(context, expected, entry.episode.episodeId)
        }
    }

    private fun packagedGraphResources(): Map<String, String> {
        val (pending, pins) = PackagedGraphFragment.pendingV3R10()
        val selected = NativeBaoCandidate.manifest(pending)
        return (FragmentRecipes.fragments(5).flatMap { fragment ->
            fragment.resourceHashes.map { (name, hash) -> "fragments/v2/$name" to hash }
        } + pins.filterKeys { !it.startsWith("v2/") && !it.startsWith("keykeeper/") }
            .map { (name, hash) -> "fragments/v3/$name" to hash } + selected.fragments.drop(2).flatMap { ref ->
            PackagedGraphFragment.loadPendingV3(ref.id, ref.revision, 10).resourceHashes.map { (name, hash) -> "fragments/v3/$name" to hash }
        }).toMap()
    }

    internal fun installFixture(host: PortableHostRuntime, bundle: GenerationBundle, expected: String):
        (PrivateDeploymentSpec, RuntimeProcess) -> String {
        val spec = bundle.members.single().spec
        val installed = mutableMapOf<Path, ByteArray>()
        val selectedFiles = RuntimeQuadlets.render(spec, host).files.mapKeys { host.quadletDestination(it.key) }
            .mapValues { it.value.encodeToByteArray() }
        var reloaded = false
        val audit: (PrivateDeploymentSpec, RuntimeProcess) -> String = { member, p ->
            require(reloaded && member == spec && p in member.processes && installed.keys == selectedFiles.keys)
            val unit = RuntimeQuadlets.unit(member, p, host)
            val destinations = listOf(host.quadletDestination("$unit.container"),
                host.quadletDestination("$unit.service.d/50-p0-lifecycle.conf"))
            val hashes = destinations.map { path -> installed.getValue(path).also {
                require(it.contentEquals(selectedFiles.getValue(path)))
            } }.map(ReleaseLocks::sha256)
            ReleaseLocks.sha256(hashes.joinToString("\n").encodeToByteArray())
        }
        val transport = PortableDetachedInstallTransport(
            controller = { require(it == spec.fragmentBinding?.controllerSha256) },
            exists = installed::containsKey,
            copyExclusive = { path, bytes ->
                require(!reloaded && path in selectedFiles && !installed.containsKey(path))
                installed[path] = bytes.copyOf()
            }, reload = { require(!reloaded && installed.keys == selectedFiles.keys); reloaded = true })
        RuntimeQuadletInstaller(host = host, audit = audit, detached = transport)
            .install(host.generationRoot, bundle.request.id, expected, spec)
        return audit
    }

    internal fun exercise(host: PortableHostRuntime, bundle: GenerationBundle, expected: String,
        verifyPreparedBundle: (GenerationBundle, String) -> Unit,
        delegation: (audit: (PrivateDeploymentSpec, RuntimeProcess) -> String, verifyBoundBundle: (GenerationBundle) -> Unit) -> RuntimeQuadletDelegation,
        scenario: Scenario = Scenario.START_STOP_RESTART) {
        val root = host.generationRoot
        val pin = bundle.members.single()
        val spec = pin.spec
        val ordered = PrivateDeployment.validate(spec, host.context)
        val initializers = ordered.filter { it.oneShot }
        val daemons = ordered.filterNot { it.oneShot }
        require(host.context.detachedFixture && initializers.size == 1 && daemons.size >= 2 &&
            spec.volumes.isEmpty() && spec.networks.size == 1 && spec.processes.all { it.files.isEmpty() })
        host.requireOwnerLocks()
        check(Files.notExists(root.resolve("quadlet-install-${spec.name}.result.json")))
        check(PortableOwnerEpisodes.list(root).isEmpty())
        val executor = Executors.newFixedThreadPool(daemons.size) { task -> Thread(task, "detached-owner-helper").apply { isDaemon = true } }
        val kernel = FixtureKernel(host, bundle, executor)
        try {
            val audit = installFixture(host, bundle, expected)
            val native = PortableJoinedOwnerNative(audit, { verify -> delegation(audit, verify) }, kernel::systemd,
                kernel.commands, { _, process, launch, _ ->
                    kernel.requireRunning(process, launch)
                    RuntimeStatus(process.id, "running", null)
                }, { _, process, launch, _ -> kernel.requireRunning(process, launch) },
                { _, process -> kernel.requireTerminal(process) },
                { GenerationCapacity(524288, 524288, 4096) })
            val lifecycle = PortableRetainedLifecycle.openDetachedFixture(host, bundle, expected, verifyPreparedBundle, native)
            val first = "e-111111111111"
            val second = "e-222222222222"
            var early = 0
            fun hooks(episode: String) = PortableRetainedHooks({}, {}, {
                assertFalse(Files.exists(PortableOwnerEpisodes.current(root).directory.resolve("ready.json")))
                assertFails { lifecycle.requireReady(episode) }
                for (process in daemons) {
                    assertEquals(kernel.cid(process), lifecycle.requireProcessReady(episode, process).containerId)
                    early++
                }
            }, {})
            val mailbox = PortableOwnerMailbox.checkedFixture(root, host.context.binding, expected) { pid, ticks ->
                host.requireOwnerLocks(pid, ticks)
                assertEquals(QuadletOwnerProof.VERIFIED, QuadletNativeLockProof.classifyForUid(pid, ticks,
                    host.context.generationBase.resolve("generation.lock"), host.context.dataRoot.resolve("rss-controller.lock"), host.ownerUid))
            }
            val pid = ProcessHandle.current().pid()
            val ticks = QuadletNativeLockProof.startTicks(pid)
            fun serve(episode: String, prior: PortableOwnerPredecessor?, onReady: () -> Unit): PortableOwnerTerminal {
                val nonce = "h-" + java.util.HexFormat.of().formatHex(ByteArray(8).also(java.security.SecureRandom()::nextBytes))
                lateinit var healthRequest: PortableEpisodeRequest
                lateinit var readyProof: PortableEpisodeReady
                lateinit var nativeTerminal: PortableOwnerTerminal
                var readinessChecks = 0
                val terminal = mailbox.drive(episode, prior?.episodeId, pid, ticks, PortableServingScope.PRIVATE_INSTALL,
                    serve = { serving, stopped ->
                        lifecycle.serve(episode, prior, hooks(episode), whileServing = { serving() }, afterTerminal = stopped)
                    }, verifyReady = {
                        val ready = lifecycle.requireReady(episode)
                        assertEquals(ordered.map { it.id }.toSet(), ready.acknowledgements.keys)
                        readinessChecks++
                        ReleaseLocks.sha256(PortableOwnerEpisodes.json.encodeToString(PortableOwnerReady.serializer(), ready).encodeToByteArray())
                    }, onReady = { ready ->
                        onReady()
                        readyProof = ready
                        healthRequest = mailbox.requestHealth(episode, nonce)
                        assertEquals(null, mailbox.health(episode, nonce, healthRequest))
                    }, verifyTerminal = { stopped ->
                        assertEquals(stopped, lifecycle.requireQuiescent(episode))
                        nativeTerminal = stopped
                    }, pause = {
                        val health = requireNotNull(mailbox.health(episode, nonce, healthRequest))
                        assertEquals(2, readinessChecks) // READY itself and a new original owner verification for the nonce.
                        assertEquals(readyProof.scope, health.scope)
                        assertEquals(readyProof.proofSha256, health.proofSha256)
                        mailbox.requestStop(episode)
                    })
                assertEquals(terminal, mailbox.terminal(episode))
                assertEquals(lifecycle.predecessor(episode).terminalSha256, terminal.proofSha256)
                return nativeTerminal
            }
            fun assertFirstReady() {
                assertEquals(daemons.size, early)
                assertEquals(ordered.map { it.id }, kernel.starts)
            }
            val original = initializers.single()
            val initializerAck = root.resolve("quadlet-${original.id}.result.json")
            val launch = root.resolve("quadlet-launch-${spec.name}-${daemons.first().id}.result.json")
            if (scenario == Scenario.LOST_NATIVE_STOP_ACK) {
                kernel.loseStopAck = daemons.last().id
                assertFails { serve(first, null, ::assertFirstReady) }
                assertEquals(ordered.asReversed().map { it.id }, kernel.stopUnits)
                assertFails { lifecycle.requireReady(first) }
                assertFails { lifecycle.requireQuiescent(first) }
                assertFails { mailbox.terminal(first) }
                val entry = PortableOwnerEpisodes.current(root)
                assertTrue(Files.isRegularFile(entry.directory.resolve("stop.intent.json")))
                assertFalse(Files.exists(entry.directory.resolve("terminal.json")))
                assertTrue(Files.isRegularFile(root.resolve("quadlet-stop-${spec.name}-${daemons.last().id}.intent.json")))
                assertFalse(Files.exists(root.resolve("quadlet-stop-${spec.name}-${daemons.last().id}.result.json")))
                val attempts = kernel.stopUnits.toList()
                assertFails { lifecycle.stop(first, hooks(first)) }
                assertFails { lifecycle.start(second, null, hooks(second)) }
                var advanced = false
                assertFails {
                    mailbox.drive(second, first, pid, ticks, PortableServingScope.PRIVATE_INSTALL,
                        serve = { _, _ -> advanced = true }, verifyReady = { error("Unexpected successor READY") },
                        onReady = {}, verifyTerminal = {})
                }
                assertFalse(advanced)
                assertEquals(attempts, kernel.stopUnits)
                assertTrue(RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint) != null)
                return
            }
            val stopped = serve(first, null, ::assertFirstReady)
            val initBytes = ReleasePrivateFiles.read(initializerAck)
            val firstLaunchBytes = ReleasePrivateFiles.read(launch)
            assertEquals(stopped, lifecycle.requireQuiescent(first))
            assertEquals(ordered.asReversed().map { it.id }, kernel.stopUnits)
            assertFails { lifecycle.requireReady(first) }
            assertEquals(stopped.fenceId, RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint)?.id)
            val predecessor = lifecycle.predecessor(first)
            assertEquals(predecessor.terminalSha256, mailbox.terminal(first).proofSha256)
            assertFails { lifecycle.start(second, predecessor.copy(terminalSha256 = "f".repeat(64)), hooks(second)) }
            assertEquals(ordered.size, kernel.starts.size)
            val stoppedAgain = serve(second, predecessor) {
                assertEquals(daemons.size * 2, early)
                assertEquals(ordered.map { it.id } + daemons.map { it.id }, kernel.starts)
                assertContentEquals(initBytes, ReleasePrivateFiles.read(initializerAck))
                assertContentEquals(firstLaunchBytes, ReleasePrivateFiles.read(launch))
                assertNotEquals(stopped.stoppedCids.getValue(daemons.first().id), kernel.cid(daemons.first()))
            }
            assertEquals(stoppedAgain, lifecycle.requireQuiescent(second))
            assertEquals(stopped.stoppedCids.getValue(original.id), stoppedAgain.stoppedCids.getValue(original.id))
            assertNotEquals(stopped.fenceId, stoppedAgain.fenceId)
            assertEquals(ordered.asReversed().map { it.id } + daemons.asReversed().map { it.id }, kernel.stopUnits)
        } finally {
            executor.shutdownNow()
            check(executor.awaitTermination(10, TimeUnit.SECONDS)) { "Detached helper did not terminate" }
        }
    }

    private class FixtureKernel(private val host: PortableHostRuntime, bundle: GenerationBundle, private val executor: ExecutorService) {
        private val pin = bundle.members.single()
        private val spec = pin.spec
        private val generation = bundle.request.id
        private val root: Path = host.generationRoot
        private val containers = mutableMapOf<String, Container>()
        private val networks = mutableMapOf<String, String>()
        private val replacements = mutableMapOf<String, Int>()
        private val guards = mutableMapOf<String, Worker>()
        val starts = mutableListOf<String>()
        val stopUnits = mutableListOf<String>()
        var loseStopAck: String? = null
        private data class Worker(val stopped: CompletableFuture<Unit>, val process: Future<*>)
        private data class Container(val process: RuntimeProcess, val name: String, val cid: String,
            val initMarker: String?, var running: Boolean)

        private fun name(p: RuntimeProcess) = "p0v3-live-${spec.name}-${p.id}"
        @Synchronized fun cid(p: RuntimeProcess) = containers.getValue(name(p)).cid
        @Synchronized fun requireRunning(p: RuntimeProcess, launch: QuadletLaunchResult) {
            val row = containers.getValue(name(p))
            require(row.running && row.cid == launch.containerId && row.process.imageId == launch.imageId)
        }
        @Synchronized fun requireTerminal(p: RuntimeProcess) { require(!containers.getValue(name(p)).running) }
        private fun json(row: Container) = buildJsonArray {
            add(buildJsonObject {
                put("Id", row.cid); put("Name", row.name); put("Image", "sha256:${row.process.imageId}")
                putJsonObject("Config") {
                    put("Image", row.process.image)
                    putJsonObject("Labels") {
                        put("io.p0v3.private-deployment", spec.name)
                        put("io.p0v3.runtime-fingerprint", pin.runtimeFingerprint)
                        row.initMarker?.let { put("io.p0v3.initializer-intent", it) }
                    }
                }
                putJsonObject("State") {
                    put("Running", row.running); put("Status", if (row.running) "running" else "exited")
                    put("Pid", if (row.running) 3210 else 0); put("ExitCode", 0)
                    put("StartedAt", "2026-01-01T00:00:00Z"); put("FinishedAt", "2026-01-01T00:00:01Z")
                }
            })
        }.toString()
        private fun response(exit: Int = 0, stdout: String = "") = RuntimeCommandResult(exit, stdout)
        private fun find(target: String): Container? = containers[target] ?: containers.values.singleOrNull { it.cid == target }
        val commands = RuntimeCommands { argv -> synchronized(this) {
            when {
                argv.firstOrNull() == "network" -> {
                    val selected = "p0v3-live-${spec.name}-${spec.networks.single()}"
                    require(argv.last() == selected)
                    when (argv.getOrNull(1)) {
                        "exists" -> { require(argv.size == 3); response(if (selected in networks) 0 else 1) }
                        "create" -> {
                            require(argv == listOf("network", "create", "--internal", "--label=io.p0v3.private-deployment=${spec.name}",
                                "--label=io.p0v3.runtime-fingerprint=${pin.runtimeFingerprint}", selected) && selected !in networks)
                            networks[selected] = ReleaseLocks.sha256(selected.encodeToByteArray()); response(stdout = networks.getValue(selected))
                        }
                        "inspect" -> {
                            require(argv.size == 3)
                            response(stdout = buildJsonArray { add(buildJsonObject {
                                put("name", selected); put("id", networks.getValue(selected))
                                putJsonObject("labels") {
                                    put("io.p0v3.private-deployment", spec.name)
                                    put("io.p0v3.runtime-fingerprint", pin.runtimeFingerprint)
                                }
                            }) }.toString())
                        }
                        else -> error("Unselected fixture network effect")
                    }
                }
                argv == listOf("container", "ls", "--all", "--format", "{{.Names}}") ->
                    response(stdout = containers.keys.joinToString("\n"))
                argv.size == 3 && argv.take(2) == listOf("container", "inspect") ->
                    find(argv[2])?.let { response(stdout = json(it)) } ?: response(1)
                argv.size == 3 && argv.take(2) == listOf("container", "exists") -> response(if (find(argv[2]) == null) 1 else 0)
                argv.size == 3 && argv.take(2) == listOf("container", "rm") -> {
                    val row = requireNotNull(find(argv[2]))
                    require(!row.running && row.cid == argv[2]); containers.remove(row.name); response()
                }
                argv.size == 4 && argv.take(3) == listOf("container", "stop", "--time=30") -> {
                    val row = requireNotNull(find(argv[3]))
                    require(row.running && row.cid == argv[3]); row.running = false
                    // Native effect happened, its exit receipt was lost. Only the real
                    // stop helper decides whether it may emit its original ACK.
                    response(if (loseStopAck == row.process.id) 125 else 0)
                }
                argv.take(3) == listOf("ps", "-a", "--no-trunc") -> response(stdout = containers.values.joinToString("\n") {
                    listOf(it.cid, it.name, if (it.running) "running" else "exited", spec.name, pin.runtimeFingerprint).joinToString("\t")
                })
                else -> error("Unselected fixture native command: $argv")
            }
        } }

        @Synchronized private fun start(p: RuntimeProcess, argv: List<String>): RuntimeCommandResult {
            require(p.image in argv && name(p) in argv)
            require(containers[name(p)] == null)
            val nth = (replacements[p.id] ?: 0) + 1
            replacements[p.id] = nth
            val init = if (p.oneShot) argv.single { it.startsWith("--label=io.p0v3.initializer-intent=") }.substringAfter("intent=") else null
            require("--label=io.p0v3.runtime-fingerprint=${pin.runtimeFingerprint}" in argv)
            containers[name(p)] = Container(p, name(p), ReleaseLocks.sha256("$generation:${p.id}:$nth".encodeToByteArray()), init, !p.oneShot)
            starts += p.id
            return response()
        }

        fun systemd(delegation: RuntimeQuadletDelegation) = QuadletUnitManager { action, unit ->
            val p = spec.processes.single { unit == "${RuntimeQuadlets.unit(spec, it, host)}.service" }
            delegation.reserveActuation(generation, spec.name, p.id, action)
            when (action) {
                "start" -> {
                    delegation.acknowledge(generation, spec.name, p.id, "start")
                    val running = CompletableFuture<Unit>()
                    val stopped = CompletableFuture<Unit>()
                    val helper = RuntimeQuadletUnitRun(root, delegation, generated = { member, process ->
                        require(member == spec && process == p)
                        val raw = buildList {
                            add(host.pinnedTool("podman").path); addAll(spec.store.globals(host)); add("run")
                            addAll(listOf("--name", name(p), "--replace=false", "--rm=false", "--cidfile=%t/%N.cid",
                                "--network=p0v3-live-${spec.name}-${spec.networks.single()}", "--detach=false", "--pull=never", "--user=${p.userId}:${p.groupId}",
                                "--label=io.p0v3.runtime-fingerprint=\${P0_RUNTIME_FINGERPRINT}",
                                "--label=io.p0v3.private-deployment=${spec.name}"))
                            if (p.oneShot) add("--label=io.p0v3.initializer-intent=\${P0_INITIALIZER_INTENT}")
                            add(p.image)
                        }.joinToString(" ")
                        RuntimeQuadletGeneratedStart.parse(spec, p, raw, host)
                    }, native = commands, launch = { argv, check -> check(); start(p, argv) },
                        foreground = { argv, check, observe, _, stopRequested ->
                            check(); start(p, argv)
                            require(observe()); running.complete(Unit)
                            stopped.get(30, TimeUnit.SECONDS)
                            require(stopRequested()); response()
                        }, runtimeRoot = host.context.memberBase, generationBase = host.context.generationBase,
                        kernelConfinement = { _, process, cid, pid -> require(process == p && this.cid(p) == cid && pid == 3210L) }, portable = host)
                    if (p.oneShot) helper.run(generation, spec.name, p.id)
                    else {
                        val future = executor.submit {
                            try { helper.run(generation, spec.name, p.id) }
                            catch (failure: Exception) { running.completeExceptionally(failure); throw failure }
                        }
                        guards[p.id] = Worker(stopped, future)
                        running.get(10, TimeUnit.SECONDS)
                    }
                }
                "stop" -> {
                    stopUnits += p.id
                    // This runs the real native STOP helper, including check/intent/ACK.
                    RuntimeQuadletStop(root, delegation, commands).stop(generation, spec.name, p.id)
                    guards.remove(p.id)?.let { worker ->
                        worker.stopped.complete(Unit)
                        worker.process.get(10, TimeUnit.SECONDS)
                    }
                }
                else -> error("Unselected unit actuation")
            }
        }
    }
}

class PortableJoinedOwnerFixtureTest {
    @TempDir lateinit var scratch: Path

    @Test fun `real reduced member preparation and installer preserve three separate run bindings`() {
        val bindings = mutableSetOf<PortableRunBinding>()
        for ((site, id) in listOf("cedar" to "q-0123456789ab", "cedar" to "q-abcdef012345", "birch" to "q-0123456789ab")) {
            val fixture = Files.createDirectory(scratch.resolve("$site-$id"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            PortableJoinedOwnerFixture.preparedFixture(fixture, siteId = site, generation = id) { host, bundle, expected, verify ->
                verify(bundle, expected)
                assertEquals(site, host.context.policy.siteId)
                assertEquals(id, host.context.generation)
                assertTrue(bindings.add(host.context.binding))
                val spec = bundle.members.single().spec
                val audit = PortableJoinedOwnerFixture.installFixture(host, bundle, expected)
                val intent = host.generationRoot.resolve("quadlet-install-${spec.name}.intent.json")
                val result = PortableOwnerEpisodes.read<QuadletInstallResult>(host.generationRoot.resolve("quadlet-install-${spec.name}.result.json"))
                assertEquals(ReleaseLocks.sha256(ReleasePrivateFiles.read(intent)), result.intentSha256)
                assertEquals(spec.processes.associate { it.id to audit(spec, it) }, result.installedAuditSha256)
                assertFails { PortableJoinedOwnerFixture.installFixture(host, bundle, expected) }
            }
        }
        assertEquals(3, bindings.size)
    }
}
