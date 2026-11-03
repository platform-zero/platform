package net.datamancy.acceptance

import com.sun.security.auth.module.UnixSystem
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

@Serializable enum class ExecutionPhase { INSTALL, RESTORE }
@Serializable data class ExecutionBinding(val trialId: String, val generationId: String,
    val phase: ExecutionPhase, val candidate: CandidateIdentity)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class NativeCaseObservation(val schemaVersion: Int = 1, val invocationId: String,
    val serviceId: String, val surface: Surface, val generationId: String, val phase: ExecutionPhase,
    val assertions: Map<String, Boolean>, val artifacts: Map<String, String>,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val journey: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val variant: CaseVariant? = null)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class CaseInvocation(val invocationId: String, val binding: ExecutionBinding,
    val serviceId: String, val surface: Surface, val inventorySha256: String, val manifestSha256: String,
    val runnerSha256: String, val requiredAssertions: Set<String>,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val journey: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val variant: CaseVariant? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val contextSha256: String? = null) {
    fun evidenceKey(): String = if (journey != null && variant != null) JourneyKey(serviceId, journey, surface, variant).id
        else "$serviceId-${surface.name.lowercase()}"
}
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class PhaseInvocation(val binding: ExecutionBinding, val artifactRoot: String, val journalHead: String,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val stagedOnly: Boolean = false)
@Serializable data class PhaseExecution(val invocation: PhaseInvocation, val passed: Boolean,
    val cases: Int, val resultsSha256: String?, val failureType: String?)
@Serializable data class QualifiedCaseResult(val invocation: CaseInvocation, val passed: Boolean,
    val finished: Boolean, val exitCode: Int?, val logSha256: String,
    val observationSha256: String?, val artifactHashes: Map<String, String>, val failureType: String?)

/**
 * Executes pinned runners with durable intents and checks their structured native assertions.
 * A zero exit alone never passes. Runners receive no ambient provider/owner credentials.
 * The caller must verify generation ownership and retain a qualification BEGIN before invoking
 * this effectful entry point. This class does not install, approve or activate a release.
 */
object QualifiedCaseExecutor {
    private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private val fileMode = PosixFilePermissions.fromString("rw-------")
    private val dirMode = PosixFilePermissions.fromString("rwx------")
    private val slug = Regex("[a-z][a-z0-9-]{0,95}")
    private val hashPattern = Regex("[a-f0-9]{64}")
    private val reserved = setOf("intent.json", "result.json", "native-result.json", "runner.log", "context.json",
        "adapter-request.json", "adapter-result.json")
    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun fileHash(path: Path): String = Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(65536)
        while (true) { val n = input.read(buffer); if (n < 0) break; digest.update(buffer, 0, n) }
        digest.digest().joinToString("") { "%02x".format(it) }
    }
    @OptIn(ExperimentalSerializationApi::class)
    @Serializable private data class DefinitionBinding(val inventorySha256: String, val manifestSha256: String,
        val runnerHashes: Map<String, String>,
        @EncodeDefault(EncodeDefault.Mode.NEVER) val requirementsSha256: String? = null)
    private fun definitionHash(inventoryBytes: ByteArray, manifestBytes: ByteArray, runners: Map<String, String>, schema: Int) =
        hash(json.encodeToString(DefinitionBinding(hash(inventoryBytes), hash(manifestBytes), runners.toSortedMap(),
            if (schema == 2) CompletionRequirements.sha256() else null)).toByteArray())

    /** The qualification definition includes runner bytes, not merely their unchanged filenames. */
    fun definitionSha256(inventoryPath: Path, manifestPath: Path): String {
        for (path in listOf(inventoryPath, manifestPath)) require(Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            Files.size(path) in 1..4194304) { "Missing or oversized definition" }
        val inventoryBytes = Files.readAllBytes(inventoryPath)
        val manifestBytes = Files.readAllBytes(manifestPath)
        val manifest = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        val root = manifestPath.toAbsolutePath().normalize().parent.parent.toRealPath()
        val runners = manifest.cases.flatMap { it.executableFiles() }.toSet().associateWith { file ->
            val path = root.resolve(file).toRealPath()
            require(path.startsWith(root) && Files.isRegularFile(path) && Files.size(path) <= 16777216) { "Unsafe runner definition" }
            fileHash(path)
        }
        return definitionHash(inventoryBytes, manifestBytes, runners, manifest.schemaVersion)
    }

    private fun directory(path: Path) {
        Files.createDirectory(path, PosixFilePermissions.asFileAttribute(dirMode))
    }
    private fun privateFile(path: Path, maxSize: Long) {
        require(path.toAbsolutePath().normalize() == path.toRealPath() && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            Files.size(path) <= maxSize && Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == fileMode &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) { "Unsafe case evidence file" }
    }
    private fun save(path: Path, contents: String) {
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(fileMode)).use {
            val buffer = ByteBuffer.wrap(contents.toByteArray())
            while (buffer.hasRemaining()) it.write(buffer)
            it.force(true)
        }
        FileChannel.open(path.parent, READ).use { it.force(true) }
    }

    /** Single-use phase admission under the journal lock. A failed phase is never replayed. */
    fun executePending(inventoryPath: Path, manifestPath: Path, artifactRoot: Path, binding: ExecutionBinding,
                       journal: Path, expectedHead: String, timeoutSeconds: Long = 300,
                       ambientEnvironment: Map<String, String> = System.getenv(), inputPath: Path? = null,
                       stagedOnly: Boolean = false): PhaseExecution {
        require(hashPattern.matches(expectedHead)) { "Pinned qualification head required" }
        return QualificationJournal.withLockedHistory(journal, expectedHead) { history ->
            val trial = history.trials.last()
            val expectedGeneration = if (binding.phase == ExecutionPhase.INSTALL) trial.installId else trial.restoreId
            val generationAdmitted = if (stagedOnly && binding.phase == ExecutionPhase.RESTORE)
                slug.matches(binding.generationId) && binding.generationId !in setOf(trial.installId, trial.restoreId)
                else binding.generationId == expectedGeneration
            require(trial.outcome == TrialOutcome.RUNNING && binding.trialId == trial.id && binding.candidate == trial.candidate &&
                generationAdmitted) {
                "Execution must bind the current pending trial and its generation"
            }
            val parent = journal.toAbsolutePath().parent
            val stem = "${if (stagedOnly) "staged" else "phase"}-${trial.id}-${binding.phase.name.lowercase()}"
            var sourceArtifactRoot: Path? = null
            if (binding.phase == ExecutionPhase.RESTORE) {
                val installedPath = parent.resolve("${if (stagedOnly) "staged" else "phase"}-${trial.id}-install.result.json")
                privateFile(installedPath, 1048576)
                val installed = json.decodeFromString<PhaseExecution>(Files.readString(installedPath))
                require(installed.invocation.stagedOnly == stagedOnly && installed.passed && installed.cases > 0 && installed.resultsSha256?.matches(hashPattern) == true &&
                    installed.invocation.binding == binding.copy(phase = ExecutionPhase.INSTALL, generationId = trial.installId) &&
                    installed.invocation.journalHead == expectedHead) { "Verified install phase required before restore execution" }
                verifyPhase(installed)
                sourceArtifactRoot = Path.of(installed.invocation.artifactRoot)
            }
            val invocation = PhaseInvocation(binding, artifactRoot.toAbsolutePath().normalize().toString(), expectedHead, stagedOnly)
            save(parent.resolve("$stem.intent.json"), json.encodeToString(invocation))
            var results: List<QualifiedCaseResult>? = null
            var failure: Throwable? = null
            try {
                results = execute(inventoryPath, manifestPath, artifactRoot, binding, timeoutSeconds, ambientEnvironment, inputPath, sourceArtifactRoot)
            } catch (error: Throwable) { failure = error }
            // Clear interruption only while persisting the phase outcome; restore it before escape.
            var interrupted = Thread.interrupted() || failure is InterruptedException
            var result = PhaseExecution(invocation, failure == null && !results.isNullOrEmpty() && results.all { it.passed },
                results?.size ?: 0, results?.let { hash(json.encodeToString(it).toByteArray()) }, failure?.javaClass?.name)
            if (result.passed) try { verifyPhase(result) } catch (error: Throwable) {
                failure = error
                result = result.copy(passed = false, failureType = error.javaClass.name)
            }
            interrupted = Thread.interrupted() || interrupted
            if (interrupted) {
                if (failure == null) failure = InterruptedException("Qualification interrupted")
                result = result.copy(passed = false, failureType = failure.javaClass.name)
            }
            try {
                save(parent.resolve("$stem.result.json"), json.encodeToString(result))
            } finally { if (interrupted) Thread.currentThread().interrupt() }
            if (failure is InterruptedException) throw failure
            if (failure is Error) throw failure
            result
        }
    }

    internal fun execute(inventoryPath: Path, manifestPath: Path, artifactRoot: Path, binding: ExecutionBinding,
                timeoutSeconds: Long = 300, ambientEnvironment: Map<String, String> = System.getenv(),
                inputPath: Path? = null, sourceArtifactRoot: Path? = null): List<QualifiedCaseResult> {
        require(timeoutSeconds in 1..1800 && binding.candidate.valid() && slug.matches(binding.trialId) &&
            slug.matches(binding.generationId)) { "Invalid bounded execution binding" }
        for (input in listOf(inventoryPath, manifestPath)) require(Files.isRegularFile(input, NOFOLLOW_LINKS) &&
            Files.size(input) in 1..4194304) { "Missing or oversized case declaration" }
        val inventoryBytes = Files.readAllBytes(inventoryPath)
        val manifestBytes = Files.readAllBytes(manifestPath)
        val inventory = json.decodeFromString<Inventory>(inventoryBytes.decodeToString(throwOnInvalidSequence = true))
        val manifest = json.decodeFromString<CoverageManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true))
        val suiteRoot = manifestPath.toAbsolutePath().normalize().parent.parent.toRealPath()
        require(manifest.schemaVersion == 2) { "Qualified execution requires v2 semantic journeys and client variants" }
        require(Coverage.gaps(inventory, manifest, suiteRoot).isEmpty() && manifest.cases.size in 1..256) { "Incomplete executable coverage" }
        require(manifest.cases.all { it.assertions.isNotEmpty() && it.assertions.all(slug::matches) }) {
            "Native assertion declarations required for every case"
        }
        val inputs = RunnerInputs.read(inputPath, manifest.cases.map { it.evidenceKey() }.toSet())
        val dependencies = manifest.cases.flatMap { it.executableFiles() }.toSet().associateWith { file ->
            val path = suiteRoot.resolve(file).toRealPath()
            require(path.startsWith(suiteRoot) && Files.isRegularFile(path) && Files.size(path) <= 16777216) { "Unsafe runner dependency" }
            fileHash(path)
        }
        fun unchangedDependencies() = dependencies.all { (file, digest) -> fileHash(suiteRoot.resolve(file)) == digest }
        val runners = manifest.cases.associateWith { case ->
            val path = suiteRoot.resolve(case.runner).toRealPath()
            require(path.startsWith(suiteRoot) && Files.isRegularFile(path) && Files.isExecutable(path) && Files.size(path) <= 16777216) { "Unsafe runner" }
            path to fileHash(path)
        }
        require(definitionHash(inventoryBytes, manifestBytes, dependencies, manifest.schemaVersion) ==
            binding.candidate.acceptanceSha256) { "Acceptance inventory, manifest or runner bytes changed" }
        val parent = artifactRoot.toAbsolutePath().normalize().parent
        require(parent.toRealPath() == parent && Files.getPosixFilePermissions(parent, NOFOLLOW_LINKS) == dirMode &&
            (Files.getAttribute(parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) {
            "Owned mode-0700 artifact parent required"
        }
        directory(artifactRoot) // Fresh only; neither completed nor uncertain attempts can be overwritten.
        val results = mutableListOf<QualifiedCaseResult>()
        val suiteDeadline = System.nanoTime() + TimeUnit.HOURS.toNanos(4)
        for (case in manifest.cases.sortedWith(compareBy(FunctionalCase::serviceId, { it.surface.name }, { it.journey }, { it.variant?.name }))) {
            check(System.nanoTime() < suiteDeadline) { "Suite deadline exceeded; no further cases authorized" }
            val (runner, runnerHash) = runners.getValue(case)
            val dir = artifactRoot.resolve(case.evidenceKey()).toAbsolutePath()
            directory(dir)
            val context = (inputs[case.evidenceKey()] ?: JsonObject(emptyMap())).toMutableMap()
            require("sourceInvocation" !in context && "sourceObservation" !in context) { "Source evidence is executor-selected, not caller-selected" }
            if (case.adapter != null && binding.phase == ExecutionPhase.RESTORE) {
                val source = requireNotNull(sourceArtifactRoot) { "Verified install phase oracle required" }.resolve(case.evidenceKey())
                context["sourceInvocation"] = JsonPrimitive(source.resolve("intent.json").toString())
                context["sourceObservation"] = JsonPrimitive(source.resolve("native-result.json").toString())
            }
            val contextText = json.encodeToString(JsonObject(context))
            val invocation = CaseInvocation("case-${UUID.randomUUID()}", binding, case.serviceId, case.surface,
                hash(inventoryBytes), hash(manifestBytes), runnerHash, case.requiredAssertions(binding.phase), case.journey, case.variant,
                hash(contextText.toByteArray()))
            save(dir.resolve("intent.json"), json.encodeToString(invocation))
            save(dir.resolve("context.json"), contextText)
            val log = dir.resolve("runner.log")
            save(log, "")
            val nativePath = dir.resolve("native-result.json")
            for (name in listOf("home", "tmp", "runtime")) directory(dir.resolve(name))
            var finished = false
            var exit: Int? = null
            var observationHash: String? = null
            var artifacts = emptyMap<String, String>()
            var failure: Throwable? = null
            var process: Process? = null
            try {
                require(unchangedDependencies() && fileHash(runner) == runnerHash && hash(Files.readAllBytes(manifestPath)) == invocation.manifestSha256 &&
                    hash(Files.readAllBytes(inventoryPath)) == invocation.inventorySha256) { "Inputs changed before execution" }
                val builder = ProcessBuilder(runner.toString()).directory(suiteRoot.toFile())
                    .redirectErrorStream(true).redirectOutput(log.toFile())
                builder.environment().clear()
                builder.environment().putAll(ambientEnvironment.filterKeys { it in setOf("JAVA_HOME",
                    "PLAYWRIGHT_BROWSERS_PATH", "ANDROID_HOME", "ANDROID_AVD_HOME") })
                builder.environment().putAll(mapOf("PATH" to "/usr/bin:/bin", "HOME" to dir.resolve("home").toString(),
                    "TMPDIR" to dir.resolve("tmp").toString(), "XDG_RUNTIME_DIR" to dir.resolve("runtime").toString(),
                    "XDG_CONFIG_HOME" to dir.resolve("home/.config").toString(),
                    "XDG_CACHE_HOME" to dir.resolve("home/.cache").toString(), "XDG_DATA_HOME" to dir.resolve("home/.local/share").toString(),
                    "P0V3_CASE_ID" to case.serviceId, "P0V3_CASE_SURFACE" to case.surface.name,
                    "P0V3_CASE_KEY" to case.evidenceKey(), "P0V3_CASE_JOURNEY" to requireNotNull(case.journey),
                    "P0V3_CASE_VARIANT" to requireNotNull(case.variant).name,
                    "P0V3_CASE_INVOCATION_ID" to invocation.invocationId, "P0V3_CASE_GENERATION" to binding.generationId,
                    "P0V3_CASE_PHASE" to binding.phase.name, "P0V3_CASE_ARTIFACT_DIR" to dir.toString(),
                    "P0V3_CASE_NATIVE_RESULT" to nativePath.toString(),
                    "P0V3_CASE_CONTEXT" to dir.resolve("context.json").toString()))
                if (case.adapter != null) {
                    builder.environment()["P0V3_CASE_ADAPTER"] = suiteRoot.resolve(case.adapter).toString()
                    builder.environment()["P0V3_CASE_ADAPTER_SHA256"] = dependencies.getValue(case.adapter)
                }
                if (case.url != null) builder.environment()["P0V3_CASE_URL"] = case.url
                process = builder.start()
                val deadline = minOf(suiteDeadline, System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds))
                while (true) {
                    finished = process.waitFor(100, TimeUnit.MILLISECONDS)
                    check(Files.size(log) <= 64L * 1024 * 1024) { "Runner log bound exceeded" }
                    if (finished || System.nanoTime() >= deadline) break
                }
                check(finished) { "Runner timed out; effects may be uncertain" }
                exit = process.exitValue()
                check(exit == 0) { "Runner failed; effects may be uncertain" }
                privateFile(nativePath, 1048576)
                val nativeBytes = Files.readAllBytes(nativePath)
                observationHash = hash(nativeBytes)
                val observation = json.decodeFromString<NativeCaseObservation>(nativeBytes.decodeToString(throwOnInvalidSequence = true))
                require(observation.schemaVersion == 2 && observation.invocationId == invocation.invocationId &&
                    observation.serviceId == case.serviceId && observation.surface == case.surface &&
                    observation.journey == case.journey && observation.variant == case.variant &&
                    observation.generationId == binding.generationId && observation.phase == binding.phase &&
                    observation.assertions.keys == invocation.requiredAssertions && observation.assertions.values.all { it } &&
                    observation.artifacts.size in 1..64) { "Native observations do not satisfy this invocation" }
                var total = 0L
                for ((relative, expectedHash) in observation.artifacts) {
                    val relativePath = Path.of(relative)
                    val path = dir.resolve(relativePath).normalize()
                    require(relative.isNotBlank() && !relativePath.isAbsolute && path.startsWith(dir) && path != dir &&
                        relativePath.normalize() == relativePath && relative !in reserved && hashPattern.matches(expectedHash)) {
                        "Invalid evidence reference"
                    }
                    privateFile(path, 64L * 1024 * 1024)
                    total += Files.size(path)
                    require(total <= 256L * 1024 * 1024 && fileHash(path) == expectedHash) { "Evidence digest or bound mismatch" }
                }
                artifacts = observation.artifacts
                privateFile(dir.resolve("context.json"), 4194304)
                require(fileHash(dir.resolve("context.json")) == invocation.contextSha256) { "Case context changed during execution" }
                require(unchangedDependencies() && fileHash(runner) == runnerHash && hash(Files.readAllBytes(manifestPath)) == invocation.manifestSha256 &&
                    hash(Files.readAllBytes(inventoryPath)) == invocation.inventorySha256) { "Inputs changed during execution" }
            } catch (error: Throwable) {
                failure = error // Persist even interruption/Error; never translate it into a green case.
            } finally {
                if (process?.isAlive == true) {
                    process.toHandle().descendants().use { descendants -> descendants.toList().asReversed().forEach { it.destroyForcibly() } }
                    process.destroyForcibly()
                    if (!process.waitFor(10, TimeUnit.SECONDS)) throw IllegalStateException("Owned runner cleanup incomplete")
                }
            }
            // Persistence failures escape. No returned pass may conceal missing/corrupt outcome evidence.
            privateFile(log, 64L * 1024 * 1024)
            val result = QualifiedCaseResult(invocation, failure == null, finished, exit, fileHash(log),
                observationHash, artifacts, failure?.javaClass?.name)
            save(dir.resolve("result.json"), json.encodeToString(result))
            results += result
            if (failure is InterruptedException) throw failure // executePending persists the phase, then restores interruption.
            if (failure is Error) throw failure
            // Stop on first failure: later effectful cases must not assume failed prerequisites worked.
            if (!result.passed) break
        }
        return results
    }

    /** Rehash retained native evidence before consuming a phase result; a saved green boolean is insufficient. */
    fun verifyPhase(phase: PhaseExecution): List<QualifiedCaseResult> {
        require(phase.passed && phase.cases in 1..256 && phase.resultsSha256?.matches(hashPattern) == true) { "Unqualified phase" }
        val root = Path.of(phase.invocation.artifactRoot)
        require(root.isAbsolute && root == root.toRealPath() && Files.getPosixFilePermissions(root) == dirMode &&
            (Files.getAttribute(root, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid) { "Unsafe phase artifact root" }
        val directories = Files.list(root).use { it.limit(phase.cases.toLong() + 1).sorted().toList() }
        require(directories.size == phase.cases) { "Phase evidence set changed" }
        val results = directories.map { dir ->
            require(Files.isDirectory(dir, NOFOLLOW_LINKS) && dir == dir.toRealPath()) { "Unsafe case directory" }
            val path = dir.resolve("result.json")
            privateFile(path, 1048576)
            val result = json.decodeFromString<QualifiedCaseResult>(Files.readString(path))
            val invocation = result.invocation
            require(result.passed && result.finished && result.exitCode == 0 && result.failureType == null &&
                ((invocation.journey == null) == (invocation.variant == null)) &&
                invocation.binding == phase.invocation.binding && invocation.requiredAssertions.isNotEmpty() &&
                dir.fileName.toString() == invocation.evidenceKey()) { "Foreign or failed case result" }
            if (invocation.contextSha256 != null) {
                val context = dir.resolve("context.json")
                privateFile(context, 4194304)
                require(hashPattern.matches(invocation.contextSha256) && fileHash(context) == invocation.contextSha256) { "Case context changed" }
            }
            val intent = dir.resolve("intent.json")
            privateFile(intent, 1048576)
            require(json.decodeFromString<CaseInvocation>(Files.readString(intent)) == invocation) { "Case intent changed" }
            val log = dir.resolve("runner.log")
            privateFile(log, 64L * 1024 * 1024)
            require(fileHash(log) == result.logSha256) { "Case log changed" }
            val native = dir.resolve("native-result.json")
            privateFile(native, 1048576)
            val nativeBytes = Files.readAllBytes(native)
            require(hash(nativeBytes) == result.observationSha256) { "Native observation changed" }
            val observation = json.decodeFromString<NativeCaseObservation>(nativeBytes.decodeToString(throwOnInvalidSequence = true))
            require(observation.schemaVersion == (if (invocation.variant == null) 1 else 2) && observation.invocationId == invocation.invocationId &&
                observation.journey == invocation.journey && observation.variant == invocation.variant &&
                observation.serviceId == invocation.serviceId && observation.surface == invocation.surface &&
                observation.phase == invocation.binding.phase && observation.generationId == invocation.binding.generationId &&
                observation.assertions.keys == invocation.requiredAssertions && observation.assertions.values.all { it } &&
                observation.artifacts == result.artifactHashes && observation.artifacts.size in 1..64) { "Native observations mismatch" }
            var total = 0L
            for ((relative, expectedHash) in observation.artifacts) {
                val relativePath = Path.of(relative)
                val artifact = dir.resolve(relativePath).normalize()
                require(relative.isNotBlank() && !relativePath.isAbsolute && relativePath.normalize() == relativePath &&
                    artifact.startsWith(dir) && artifact != dir && relative !in reserved && hashPattern.matches(expectedHash)) { "Unsafe artifact reference" }
                privateFile(artifact, 64L * 1024 * 1024)
                total += Files.size(artifact)
                require(total <= 256L * 1024 * 1024 && fileHash(artifact) == expectedHash) { "Native artifact changed" }
            }
            result
        }.sortedWith(compareBy({ it.invocation.serviceId }, { it.invocation.surface.name }, { it.invocation.journey }, { it.invocation.variant?.name }))
        require(hash(json.encodeToString(results).toByteArray()) == phase.resultsSha256) { "Phase results changed" }
        return results
    }

    fun binding(path: Path): ExecutionBinding {
        privateFile(path, 1048576)
        return json.decodeFromString(Files.readString(path))
    }
}
