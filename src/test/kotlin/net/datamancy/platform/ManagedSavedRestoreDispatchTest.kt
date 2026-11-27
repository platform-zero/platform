package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*

class ManagedSavedRestoreDispatchTest {
    private val sha = "a".repeat(64)
    private val json = Json { encodeDefaults = true }
    private fun manifest(pi: Boolean = false, admitted: Boolean = true, pair: Boolean = true) = buildJsonObject {
        put("schemaVersion", 2)
        putJsonArray("cases") {
            for (id in if (pair) listOf("worklane", "tuios") + (if (pi) listOf("pi") else emptyList()) else listOf("pi")) {
                addJsonObject {
                    put("serviceId", id); put("journey", "workflow"); put("surface", "HEADLESS"); put("variant", "NATIVE")
                    put("runner", "scripts/qualified-runner.py"); put("adapter", "runners/$id-native.py")
                    putJsonArray("implementedPhases") { add("INSTALL"); if (admitted) add("RESTORE") }
                }
            }
        }
    }
    private fun originalBinding(f: ReleaseControlTestFixture, phase: String, generation: String) = buildJsonObject {
        put("trialId", "offline-managed-fixture"); put("phase", phase); put("generationId", generation)
        putJsonObject("candidate") { put("acceptanceSha256", sha) }
    }
    private fun invocation(f: ReleaseControlTestFixture, catalog: JsonObject): ReleaseAcceptanceInvocation =
        f.request.restore.copy(manifest = f.pin("managed-manifest.json", catalog.toString()),
            input = f.pin("managed-restore-binding.json", originalBinding(f, "RESTORE", f.stagedTarget).toString()))

    private fun original(f: ReleaseControlTestFixture, inv: ReleaseAcceptanceInvocation, operation: String,
        auxiliary: Boolean = true) {
        val artifacts = f.dir(f.root.resolve("managed-original-artifacts"))
        val binding = originalBinding(f, "INSTALL", f.source)
        val closures = buildJsonObject {
            for (service in listOf("worklane", "tuios")) {
                val key = "$service--workflow--headless--native"
                val dir = f.dir(artifacts.resolve(key))
                fun save(name: String, obj: JsonObject): String {
                    val bytes = obj.toString().encodeToByteArray()
                    ReleasePrivateFiles.save(dir.resolve(name), bytes)
                    return ReleaseLocks.sha256(bytes)
                }
                val oracle = save("oracle.json", buildJsonObject { put("containerId", "b".repeat(64)) })
                val context = save("context.json", buildJsonObject { })
                val id = "case-${java.util.UUID.randomUUID()}"
                val intent = buildJsonObject {
                    put("binding", binding); put("invocationId", id); put("serviceId", service)
                    put("surface", "HEADLESS"); put("variant", "NATIVE"); put("journey", "workflow")
                    put("manifestSha256", inv.manifest.sha256); put("contextSha256", context)
                    putJsonArray("requiredAssertions") { add("fixture") }
                }
                val intentHash = save("intent.json", intent)
                val artifactPins = buildJsonObject { put("oracle.json", oracle) }
                val observation = save("native-result.json", buildJsonObject {
                    put("schemaVersion", 2); put("invocationId", id); put("serviceId", service)
                    put("surface", "HEADLESS"); put("variant", "NATIVE"); put("journey", "workflow")
                    put("phase", "INSTALL"); put("generationId", f.source); put("artifacts", artifactPins)
                    putJsonObject("assertions") { put("fixture", true) }
                })
                save("result.json", buildJsonObject {
                    put("invocation", intent); put("passed", true); put("finished", true); put("exitCode", 0)
                    put("failureType", JsonNull); put("observationSha256", observation); put("artifactHashes", artifactPins)
                })
                val gate = OwnerCaseGate(invocationId = id, mode = "HOST_NATIVE", caseIntentSha256 = intentHash,
                    contextSha256 = context, client = null, ingress = null, sourceStopped = null, privateReadiness = null)
                ReleasePrivateFiles.save(dir.resolve("qualification-case-gate.json"), json.encodeToString(gate).encodeToByteArray())
                val closureBytes = json.encodeToString(OwnerCaseFenced(id, null, null)).encodeToByteArray()
                ReleasePrivateFiles.save(dir.resolve("case-closure.json"), closureBytes)
                put(key, ReleaseLocks.sha256(closureBytes))
            }
        }
        val stage = operation == "execute-staged"
        f.pin("${if (stage) "staged" else "phase"}-offline-managed-fixture-install.result.json", buildJsonObject {
            put("passed", true); put("failureType", JsonNull); put("resultsSha256", sha); put("caseClosureSha256", closures)
            putJsonObject("invocation") {
                put("binding", binding); put("journalHead", inv.expectedHead); put("stagedOnly", stage); put("artifactRoot", artifacts.toString())
            }
        }.toString())
        if (!auxiliary) return
        val suite = QualificationOwnerControl.suiteId(inv, operation)
        val dir = f.dir(f.sourceRoot.resolve("qualification-managed-auxiliary"))
        fun context(service: String) = buildJsonObject {
            for (key in listOf("home", "configHome", "dataHome", "runtimeDir", "graphRoot", "runRoot"))
                put(key, f.root.resolve("auxiliary-$service/$key").toString())
            for (exe in listOf("worklane", "podman", "storageConfig")) {
                put(exe, f.root.resolve("binaries/$exe").toString()); put("${exe}Sha256", sha)
            }
            val keys = if (service == "worklane") listOf("foreignLaneId", "lifecycleLaneId", "retirementLaneId") else listOf("livePiLaneId")
            val roles = keys.associateWith { java.util.UUID.randomUUID().toString() }
            for ((key, id) in roles) put(key, id)
            putJsonObject("laneBindings") { roles.values.forEach { putJsonObject(it) { } } }
        }
        val record = ManagedSavedRestoreAuxiliary(suite, ReleaseGeneration(f.source, f.sourceHash), f.stagedTarget,
            f.capture, inv.input.sha256, inv.manifest.sha256, mapOf("worklane" to context("worklane"), "tuios" to context("tuios")))
        ReleasePrivateFiles.save(dir.resolve("$suite.json"), json.encodeToString(record).encodeToByteArray())
    }

    private class BoundaryReached : RuntimeException()
    private fun journey(f: ReleaseControlTestFixture, atOwner: (RestoredOwnerLifecycle) -> Unit) = object : ReleaseRestoredJourneys {
        override fun managedRestorePlan(invocation: ReleaseAcceptanceInvocation, operation: String, source: ReleaseGeneration,
            target: String, capture: String) = ManagedSavedRestoreCaseProjection.plan(f.base, invocation, operation, source, target, capture)
        override fun execute(operation: String, invocation: ReleaseAcceptanceInvocation, source: ReleaseGeneration,
            target: ReleaseGeneration, acceptance: ReleaseAcceptance, isolateTarget: () -> GenerationOutcome) = error("legacy fallback")
        override fun execute(operation: String, invocation: ReleaseAcceptanceInvocation, source: ReleaseGeneration,
            target: ReleaseGeneration, acceptance: ReleaseAcceptance, isolateTarget: () -> GenerationOutcome,
            lifecycle: RestoredOwnerLifecycle): ActivationInput {
            atOwner(lifecycle)
            throw BoundaryReached() // Never issue an aggregate or a native pass fixture from the dispatch test.
        }
    }
    private fun dispatcher(f: ReleaseControlTestFixture, journey: ReleaseRestoredJourneys, ops: ReleaseRuntimeOperations) =
        ReleaseDispatch(f.transactions, f.runtime, { _, _ -> error("unexpected transaction") }, f.acceptance, f::restore,
            { _, _ -> error("unexpected publication") }, operations = ops, generationBase = f.base, restoredJourneys = journey)
    private fun operations(f: ReleaseControlTestFixture) = object : ReleaseRuntimeOperations by f.operations {
        override fun startRestored(inventory: AcquiredInventory, generation: String, bundle: String): GenerationOutcome = error("Pi fallback")
        override fun startRestored(inventory: AcquiredInventory, generation: String, bundle: String,
            managed: ManagedSavedRestorePlan?): GenerationOutcome {
            val saved = requireNotNull(managed)
            assertEquals(generation, saved.targetGeneration)
            f.calls += "test-deferred:$generation"
            f.dir(f.base.resolve(generation))
            ManagedSavedRestoreCaseProjection.recordDeferred(f.base.resolve(generation), saved, ReleaseGeneration(generation, bundle))
            return GenerationOutcome("restore-start", bundle, true) // Injectable graph boundary only.
        }
    }

    @Test fun directDispatchPassesPinnedDeferralToActualTypedOwnerBranch() = ReleaseControlTestFixture().use { f ->
        val inv = invocation(f, manifest())
        original(f, inv, "execute-qualified")
        val actor = journey(f) { state ->
            val plan = requireNotNull(state.managedSavedRestore)
            assertEquals(f.capture, state.directCaptureId)
            assertEquals(f.stagedTarget, plan.targetGeneration)
            assertTrue(Files.exists(Path.of(plan.originalWorklane.path)))
            assertTrue(Files.exists(Path.of(plan.originalTuios.path)))
        }
        val request = ReleaseRequest.RestoreTest(ReleaseGeneration(f.source, f.sourceHash), f.inventoryPin, f.capture, f.stagedTarget, inv)
        assertFailsWith<BoundaryReached> { dispatcher(f, actor, operations(f)).execute(request) }
        assertTrue(f.calls.contains("test-deferred:${f.stagedTarget}"))
    }

    @Test fun directDispatchRefusesSharedPiOrMissingAuxiliaryBeforeImport() {
        for (pi in listOf(true, false)) ReleaseControlTestFixture().use { f ->
            val inv = invocation(f, manifest(pi = pi))
            if (!pi) original(f, inv, "execute-qualified", auxiliary = false)
            val actor = journey(f) { error("owner should not be entered") }
            val request = ReleaseRequest.RestoreTest(ReleaseGeneration(f.source, f.sourceHash), f.inventoryPin, f.capture, f.stagedTarget, inv)
            val failure = assertFails { dispatcher(f, actor, operations(f)).execute(request) }
            if (pi) assertContains(failure.message.orEmpty(), "Same-target Pi RESTORE")
            else assertContains(failure.message.orEmpty(), "qualification-managed-auxiliary")
            assertFalse(f.calls.any { it.startsWith("import:") || it.startsWith("test-deferred:") })
        }
    }

    @Test fun stagedControlPassesSamePlanAfterActualHeldCaptureDispatch() = ReleaseControlTestFixture().use { f ->
        val inv = invocation(f, manifest())
        original(f, inv, "execute-staged")
        val actor = journey(f) { state ->
            assertNotNull(state.heldCapture)
            assertEquals(f.capture, state.managedSavedRestore?.captureId)
            assertNull(state.directCaptureId)
        }
        val control = NativeReleaseControl(f.request.copy(restore = inv), f.runtime, f.acceptance,
            f::restore, operations(f), f.base, actor)
        control.freeze()
        assertFailsWith<BoundaryReached> { control.restoreTest(f.capture) }
        assertTrue(f.calls.any { it.startsWith("hold:") })
        assertTrue(f.calls.contains("test-deferred:${f.stagedTarget}"))
    }

    @Test fun settleStartsBeforeConsumerAndStillFencesGraphOnAnUncertainLane() {
        for (uncertain in listOf(false, true)) {
            val steps = mutableListOf<String>()
            val execute = {
                RestoredLifecycleDriver().settleWithManaged(start = {
                    steps += "managed-start"
                    if (uncertain) error("start uncertain")
                }, fence = {
                    steps += "managed-fence"
                    if (uncertain) error("fence uncertain")
                }, run = { steps += "consumer"; "verified fixture ordering" }, safety = { steps += "case-safety"; emptyList() },
                    isolate = { steps += "graph-isolate"; GenerationOutcome("isolate", sha, true) })
            }
            if (uncertain) assertFails { execute().requireForSourceDisposition() }
            else assertEquals("verified fixture ordering", execute().requireForSourceDisposition())
            assertEquals(listOf("managed-start") + (if (uncertain) emptyList() else listOf("consumer")) +
                listOf("case-safety", "managed-fence", "graph-isolate"), steps)
        }
    }

    @Test fun casePrepareProjectsOnlyExactOwnerRecordsAndRejectsForeignContext() = ReleaseControlTestFixture().use { f ->
        val inv = invocation(f, manifest())
        original(f, inv, "execute-staged")
        val source = ReleaseGeneration(f.source, f.sourceHash)
        val target = ReleaseGeneration(f.stagedTarget, f.targetHash)
        val plan = requireNotNull(ManagedSavedRestoreCaseProjection.plan(f.base, inv, "execute-staged", source, target.id, f.capture))
        val root = f.dir(f.base.resolve(target.id))
        val case = f.dir(f.root.resolve("saved-case"))
        val proofs = f.dir(case.resolve("owner-proofs"))
        val lane = java.util.UUID.randomUUID().toString()
        val selectedLane = ManagedLaneKind.entries.map { kind -> ManagedLaneSpec(kind, lane,
            "22222222-2222-4222-8222-222222222222", "saved-target", "home", "home/workspace",
            if (kind == ManagedLaneKind.WORKLANE) 512 else 0, if (kind == ManagedLaneKind.WORKLANE) 2048 else 0) }
        val image = ManagedLaneImageBinding(ActivationInput(f.root.resolve("image.oci").toString(), sha), 1024, 1024,
            "sha256:$sha", "localhost/worklane@sha256:$sha", "sha256:$sha", listOf("sha256:$sha"))
        val host = ManagedLaneHostBinding(ActivationInput(f.root.resolve("worklane").toString(), sha),
            ActivationInput(f.root.resolve("podman").toString(), sha),
            ActivationInput(root.resolve("managed/inputs/target-lane.toml").toString(), sha),
            ActivationInput(root.resolve("managed/control/storage.conf").toString(), sha),
            ManagedBrokerServiceBinding(sha, sha, ActivationInput(root.resolve("managed/inputs/broker.json").toString(), sha)),
            imageArchive = image)
        val bundle = f.bundle.copy(request = f.bundle.request.copy(id = target.id, managedLanes = ManagedLanePlan(target.id, selectedLane, host)))
        val member = f.bundle.members.single()
        val listener = ListenerBridgeQuiesceResult("r-222222222222", sha, source.id, target.id, sha)
        val scope = RestoredOwnerScope(source, target, member, member, inv.input, listener, null, inv.input,
            emptyList(), emptyMap(), emptyMap(), emptyMap(), emptyMap(), "unit", emptySet(), managedSavedRestore = plan)
        val intent = ManagedSavedRestoreIntent(source, target, f.capture, inv.input.sha256, sha, sha,
            sha, sha, plan.originalTuios.sha256, plan.originalWorklane.sha256, java.util.UUID.randomUUID().toString(),
            "b".repeat(64), "original", lane, "saved-target", f.sourceRoot.resolve("managed/home").toString(),
            root.resolve("managed/home").toString(), sha, sha, sha, sha, listOf("pane"), "pane", "historical",
            sourceOwnerRecordSha256 = sha)
        val intentRaw = json.encodeToString(intent).encodeToByteArray()
        val cold = ManagedSavedRestoreCold(ReleaseLocks.sha256(intentRaw), "c".repeat(64), "d".repeat(64))
        val coldRaw = json.encodeToString(cold).encodeToByteArray()
        val resultRaw = json.encodeToString(ManagedSavedRestoreResult(cold.intentSha256, ReleaseLocks.sha256(coldRaw),
            cold.targetContainerId, buildJsonObject { put("process_state", "saved-shell-not-live-agent") })).encodeToByteArray()
        val proposed = buildJsonObject {
            put("sourceInvocation", Path.of(plan.originalWorklane.path).resolveSibling("intent.json").toString())
        }
        fun project(input: JsonObject = proposed, ownerScope: RestoredOwnerScope = scope) =
            ManagedSavedRestoreCaseProjection.prepare(case, "worklane", input, ownerScope, bundle, f.base)
        assertFails { project() } // No declared deferral, no proof projection.
        ManagedSavedRestoreCaseProjection.recordDeferred(root, plan, target)
        for ((file, raw) in ManagedSavedRestoreCaseProjection.hashes.values.zip(listOf(intentRaw, coldRaw, resultRaw)))
            ReleasePrivateFiles.save(root.resolve(file), raw)
        assertFails { project(JsonObject(proposed + ("managedSavedRestoreIntentSha256" to JsonPrimitive(sha)))) }
        assertFails { project(JsonObject(proposed + ("laneId" to JsonPrimitive(lane)))) }
        assertFails { project(ownerScope = scope.copy(managedSavedRestore = null)) }
        assertFails { project(JsonObject(proposed + ("sourceInvocation" to JsonPrimitive(plan.originalTuios.path)))) }
        assertEquals(0, Files.list(proofs).use { it.count().toInt() })
        val context = project()
        for ((key, file) in ManagedSavedRestoreCaseProjection.hashes) {
            assertEquals(JsonPrimitive(ReleaseLocks.sha256(ReleasePrivateFiles.read(proofs.resolve(file)))), context[key])
        }
        assertEquals(cold.targetConfigSha256, context.getValue("laneBindings").jsonObject.getValue(lane).jsonObject
            .getValue("configSha256").jsonPrimitive.content)
        assertFails { ManagedSavedRestoreCaseProjection.fencePin(root, source, target) }
        val fence = ManagedSavedRestoreFence(cold.intentSha256, ReleaseLocks.sha256(coldRaw), cold.targetContainerId)
        ReleasePrivateFiles.save(root.resolve("managed-saved-restore.fence.intent.json"), coldRaw)
        ReleasePrivateFiles.save(root.resolve("managed-saved-restore.fence.result.json"), json.encodeToString(fence).encodeToByteArray())
        assertNotNull(ManagedSavedRestoreCaseProjection.fencePin(root, source, target, requireStarted = true))
        assertFails { ManagedSavedRestoreCaseProjection.fencePin(root, target, source) }
        Unit
    }

    @Test fun historicalAndWithdrawnSelectionsRemainDistinct() {
        assertFalse(QualificationExecutionPolicy.savedManagedRestoreSelected(manifest(pair = false)))
        assertFails { QualificationExecutionPolicy.savedManagedRestoreSelected(manifest(admitted = false)) }
        assertEquals("pi", QualificationExecutionPolicy.predecessor("worklane", "HEADLESS", "NATIVE")?.service)
    }
}
