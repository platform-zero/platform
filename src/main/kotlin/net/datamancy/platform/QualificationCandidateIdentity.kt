package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.zip.ZipFile
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Inputs selected *before* any generation is allocated. No bundle, runtime name, credential or trial receipt. */
internal data class QualificationCandidateSelection(
    val artifacts: ActivationInput,
    val acquiredImages: ActivationInput,
    val products: ActivationInput,
    val manifest: ActivationInput,
    val definition: ActivationInput,
    val sitePolicy: ActivationInput,
)

internal data class IssuedQualificationCandidate(val candidate: JsonObject, val sha256: String,
    /** Engineering definition gaps, never part of the nine-field candidate or qualification evidence. */
    val coverageGaps: List<String> = emptyList())

/** Read-only issuer. Selection and the acceptance definition preflight are owned by Sol; this is not
 * a substitute for the later pinned-controller executor's independent definition/phase verification.
 * In particular no candidate-bound assembly bundle can be an input to candidate issuance.
 */
internal object QualificationCandidateIdentity {
    private val hex = Regex("[a-f0-9]{64}")
    private val json = Json { encodeDefaults = true; explicitNulls = true; ignoreUnknownKeys = false }
    private val registry = Path.of("/mnt/media/p0-v3/release-artifacts")
    private val platformReleases = Path.of("/mnt/media/p0-v3/runtime-supervision/releases")
    private val acceptanceReleases = Path.of("/mnt/media/p0-v3/runtime-supervision/acceptance-releases")
    private val trust = Path.of("/mnt/media/p0-v3/release-trust/qualification-producer-ed25519.pub")
    private val reviewedSeafile = Path.of("/mnt/media/p0-v3/release-trust/seafile-reviewed-producer-key.sha256")
    private val requiredAssets = setOf("qualification-inputs-v2", "qualification-producer-key",
        "mozilla-public-roots", "mozilla-public-roots-provenance",
        "qualification-official-acquisition-result", "qualification-official-final-build-result",
        "seafile-reviewed-producer-key", "seafile-reviewed-source-binding",
        "seafile-signed-producer-closure", "seafile-signed-binary-closure")
    private val requiredAcceptanceClasses = setOf("QualifiedCaseExecutor", "WholeTrialEvaluator",
        "QualificationPolicy", "Coverage", "CompletionRequirements", "QualificationJournal",
        "ReleaseGate", "QualifiedActivation", "MainKt")

    private fun sha(bytes: ByteArray) = ReleaseLocks.sha256(bytes)
    private fun canonical(bytes: ByteArray): JsonObject {
        val text = bytes.decodeToString(throwOnInvalidSequence = true)
        return json.parseToJsonElement(text).jsonObject.also {
            require(it.toString() == text) { "Noncanonical selected definition" }
        }
    }
    private fun source(pin: ActivationInput, max: Int = 4 * 1024 * 1024): ByteArray {
        require(hex.matches(pin.sha256))
        return QualificationSuiteClosure.readPinnedDocument(pin, max)
    }
    private fun privateSource(pin: ActivationInput, max: Int = 4 * 1024 * 1024): ByteArray {
        require(hex.matches(pin.sha256))
        val bytes = ReleasePrivateFiles.read(Path.of(pin.path), max)
        require(sha(bytes) == pin.sha256) { "Selected private definition changed" }
        return bytes
    }
    private fun rootFile(path: Path, max: Int): ByteArray {
        val parent = path.parent
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            parent.toRealPath() == parent && Files.isDirectory(parent, NOFOLLOW_LINKS) &&
            (Files.getAttribute(parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == 0L &&
            (Files.getAttribute(parent, "unix:mode", NOFOLLOW_LINKS) as Number).toInt().and(4095) == 493 &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1L..max.toLong() &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == 0L &&
            (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt().and(4095) == 420 &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L)
        return Files.readAllBytes(path)
    }
    private fun artifactClosure(pin: ActivationInput): ActivationArtifactClosure {
        require(hex.matches(pin.sha256) && Path.of(pin.path) == registry.resolve("${pin.sha256}.json")) {
            "Publish the exact selected artifact closure via QualificationPrerequisites first"
        }
        val bytes = rootFile(Path.of(pin.path), 4 * 1024 * 1024)
        require(sha(bytes) == pin.sha256)
        return json.decodeFromJsonElement<ActivationArtifactClosure>(canonical(bytes)).also {
            require(it.schemaVersion == 1 && it.controllers.keys == setOf("platform", "acceptance") &&
                it.controllers.values.all(hex::matches) && it.images.size in 1..256 &&
                it.images.entries.all { (product, image) -> hex.matches(image.imageId) &&
                    (image.reference.matches(Regex("[a-z0-9][a-z0-9./_:-]*@sha256:[a-f0-9]{64}")) ||
                        product == "qualification-client" && image.reference == "sha256:${image.imageId}") } &&
                it.assets.keys == requiredAssets &&
                it.assets.values.all(hex::matches)) { "Incomplete selected artifact closure" }
        }
    }
    private fun verifyOriginalAssets(closure: ActivationArtifactClosure): AcquiredImage {
        val platformSha = closure.controllers.getValue("platform")
        val envelope = rootFile(platformReleases.resolve(platformSha).resolve("lib/qualification-inputs-v2.json"), 4 * 1024 * 1024)
        val key = rootFile(trust, 4096)
        require(sha(envelope) == closure.assets.getValue("qualification-inputs-v2") &&
            sha(key) == closure.assets.getValue("qualification-producer-key"))
        val (body, roots) = QualificationPrerequisites.verifySigned(envelope, key)
        require(closure.images.getValue("qualification-client") == body.qualificationClient.images.single().let {
            ActivationImagePin(it.pinnedImage, it.imageId)
        } && sha(roots) == closure.assets.getValue("mozilla-public-roots") &&
            sha(json.encodeToString(body.publicRoots.provenance).encodeToByteArray()) ==
                closure.assets.getValue("mozilla-public-roots-provenance"))
        require(body.seafileToolPins != null && body.seafileReviewedSource != null &&
            body.officialAcquisitionResult != null && body.officialImageBuildResult != null) {
            "Candidate requires reviewed original acquisition and actual final-image build"
        }
        val reviewed = rootFile(reviewedSeafile, 128)
        require(sha(reviewed) == closure.assets.getValue("seafile-reviewed-producer-key") &&
            reviewed.decodeToString(throwOnInvalidSequence = true) ==
                "${body.seafileToolPins.producerPublicKeySha256}\n")
        QualificationPrerequisites.verifyPublished(body, closure)
        return body.qualificationClient.images.single()
    }
    internal fun verifyAcquiredInventory(pin: ActivationInput, closure: ActivationArtifactClosure, signedClient: AcquiredImage) {
        val original = json.decodeFromString<AcquiredInventory>(source(pin).decodeToString(throwOnInvalidSequence = true))
        require(QualificationAcquiredImages.validate(original, signedClient) == closure.images) {
            "Selected acquired image inventory differs from published artifact closure"
        }
    }
    private fun jarEntries(root: Path, application: String, packagePrefix: String,
        required: Set<String>): Map<String, String> {
        val jar = root.resolve("lib/$application.jar")
        ZipFile(jar.toFile()).use { zip ->
            val entries = required.associate { name ->
                val path = "$packagePrefix/$name.class"
                val entry = requireNotNull(zip.getEntry(path)) { "Selected $application lacks executable $path" }
                require(entry.size in 1L..16_777_216L && !entry.isDirectory)
                path to sha(zip.getInputStream(entry).use { it.readNBytes(16_777_217) }.also {
                    require(it.size == entry.size.toInt())
                })
            }
            return entries.toSortedMap()
        }
    }
    private fun implementation(closure: ActivationArtifactClosure): String {
        val platformSha = closure.controllers.getValue("platform")
        val acceptanceSha = closure.controllers.getValue("acceptance")
        val platformRoot = platformReleases.resolve(platformSha)
        val acceptanceRoot = acceptanceReleases.resolve(acceptanceSha)
        // The executing packaged graph/issuer must be the exact selected Platform distribution.
        PinnedBackupController.verifyTree(platformRoot, platformSha,
            Path.of(QualificationCandidateIdentity::class.java.protectionDomain.codeSource.location.toURI()), 0)
        PinnedBackupController.verifyDistribution(acceptanceRoot, acceptanceSha, "p0-v3-acceptance")
        val platformClasses = jarEntries(platformRoot, "p0-v3-platform", "net/datamancy/platform",
            setOf("QualificationCandidateIdentity", "QualificationSuiteClosure", "QualificationPrerequisites",
                "GenerationRuntime", "NativeRestoredJourneys"))
        val acceptanceClasses = jarEntries(acceptanceRoot, "p0-v3-acceptance", "net/datamancy/acceptance",
            requiredAcceptanceClasses)
        val preimage = buildJsonObject {
            put("schemaVersion", 1)
            put("platformControllerSha256", platformSha)
            put("acceptanceControllerSha256", acceptanceSha)
            put("platformExecutableClasses", json.encodeToJsonElement(platformClasses))
            put("acceptanceExecutableClasses", json.encodeToJsonElement(acceptanceClasses))
        }
        // Descriptor hashes pin *all* bin/lib distribution bytes, not only these checked entrypoints.
        return sha(preimage.toString().encodeToByteArray())
    }
    private fun configuration(): String {
        // Selection is made by the running, pinned Platform JAR; no generation-dependent assembly
        // or rendered environment/credential/route file enters this preimage.
        val (manifest, resources) = PackagedGraphFragment.pendingV3R10()
        require(manifest.scope == "full-private" && manifest.revision == 10 &&
            manifest.fragments.size == 41 && resources.size >= 41 &&
            resources.values.all(hex::matches)) { "Full selected R10 source templates unavailable" }
        return sha(buildJsonObject {
            put("schemaVersion", 1); put("recipe", "canonical/r10")
            put("resourceHashes", json.encodeToJsonElement(resources.toSortedMap()))
        }.toString().encodeToByteArray())
    }
    /** An incomplete but authentic definition is still an engineering identity, never a BEGIN pass. */
    internal fun preflightGaps(exitCode: Int, output: String, definitionSha256: String): List<String> {
        require(hex.matches(definitionSha256) && exitCode in setOf(0, 1)) {
            "Pinned acceptance definition preflight failed; do not issue candidate"
        }
        val preflight = json.parseToJsonElement(output).jsonObject
        require(preflight.keys == setOf("schemaVersion", "definitionSha256", "coverageGapCount",
            "coverageGaps", "qualificationEvidenceProduced") &&
            preflight.getValue("schemaVersion") == JsonPrimitive(1) &&
            preflight.getValue("definitionSha256") == JsonPrimitive(definitionSha256) &&
            preflight.getValue("qualificationEvidenceProduced") == JsonPrimitive(false)) {
            "Pre-BEGIN definition preimage disagrees with pinned acceptance executor"
        }
        val gaps = preflight.getValue("coverageGaps").jsonArray.map { item ->
            require(item is JsonPrimitive && item.isString && item.content.length in 1..4096)
            item.content
        }
        val count = preflight.getValue("coverageGapCount").jsonPrimitive.int
        require(count == gaps.size && count in 0..4096 &&
            (if (exitCode == 0) count == 0 else count > 0)) {
            "Preflight exit status and complete coverage gap report disagree"
        }
        return gaps
    }
    private fun acceptance(selection: QualificationCandidateSelection, controllerSha256: String): List<String> =
        verifySelectedDefinition(selection.products, selection.manifest, selection.definition,
            acceptanceReleases.resolve(controllerSha256).resolve("bin/p0-v3-acceptance"))

    /** Read-only pre-BEGIN selection review, not candidate issuance or BEGIN authorization.
     * The caller selects the executable from a separately verified controller distribution. */
    internal fun verifySelectedDefinition(products: ActivationInput, manifestPin: ActivationInput,
        definitionPin: ActivationInput, controller: Path): List<String> {
        require(Path.of(definitionPin.path).fileName.toString() == "preflight-definition-v2.json") {
            "Sol must stage the independent pre-BEGIN definition preimage; a phase sidecar is candidate-bound"
        }
        val definitionBytes = privateSource(definitionPin)
        val definition = canonical(definitionBytes)
        require(definition.keys.toList() == listOf("inventorySha256", "manifestSha256", "runnerHashes", "requirementsSha256") &&
            definition.getValue("inventorySha256") == JsonPrimitive(products.sha256) &&
            definition.getValue("manifestSha256") == JsonPrimitive(manifestPin.sha256) &&
            definition.getValue("requirementsSha256").jsonPrimitive.content.matches(hex)) {
            "Selected definition-v2 preflight absent or foreign"
        }
        source(products)
        val manifestBytes = source(manifestPin)
        val hashes = selectedDefinitionSources(manifestBytes, definition.getValue("runnerHashes").jsonObject)
        val manifestPath = Path.of(manifestPin.path)
        val root = manifestPath.parent.parent
        require(manifestPath == root.resolve("cases/manifest.json"))
        val suite = QualificationSuitePin(root, definitionPin, hashes)
        hashes.keys.forEach { require(QualificationSuiteClosure.readPinnedSource(suite, it).isNotEmpty()) }
        // The issuer does NOT accept an operator-authored requirementsSha256. Ask the exact
        // verified acceptance distribution to recompute its policy and full definition from
        // selected source bytes, independently and *before* any candidate or BEGIN exists.
        // Only Sol invokes this read-only preflight; diagnostics remain in its private directory.
        val directory = Path.of(definitionPin.path).parent
        val result = LocalAcceptanceControllerProcess().run(listOf(controller.toString(),
            "definition-preflight", products.path, manifestPin.path), directory)
        return preflightGaps(result.exitCode, result.output, definitionPin.sha256)
    }
    internal fun selectedDefinitionSources(manifestBytes: ByteArray, hashes: JsonObject): Map<String, String> {
        val manifest = json.parseToJsonElement(manifestBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        require(manifest.getValue("schemaVersion") == JsonPrimitive(2))
        val cases = manifest.getValue("cases").jsonArray
        require(cases.size in 1..256)
        val expected = mutableSetOf<String>()
        cases.forEach { case ->
            val row = case.jsonObject
            expected += QualificationSuiteClosure.declaredSourceName(row.getValue("runner"))
            row["adapter"]?.takeUnless { it == JsonNull }?.let { expected += QualificationSuiteClosure.declaredSourceName(it) }
            val files = row["runnerFiles"]?.jsonArray?.map(QualificationSuiteClosure::declaredSourceName).orEmpty()
            require(files.size == files.toSet().size)
            expected += files
        }
        require(expected.size in 1..2048 && hashes.keys == expected &&
            hashes.keys.toList() == hashes.keys.sorted()) { "Definition does not cover declared sources" }
        return hashes.mapValues { (_, digest) ->
            require(digest is JsonPrimitive && digest.isString && hex.matches(digest.content))
            digest.content
        }
    }
    internal fun canonicalCandidate(implementation: String, artifacts: String, configuration: String,
        acceptance: String, sitePolicy: String): IssuedQualificationCandidate {
        require(listOf(implementation, artifacts, configuration, acceptance, sitePolicy).all(hex::matches))
        val candidate = buildJsonObject {
            put("implementationSha256", implementation); put("artifactsSha256", artifacts)
            put("configurationSha256", configuration); put("acceptanceSha256", acceptance)
            put("sitePolicySha256", sitePolicy)
            put("qualificationScope", "LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE")
            put("temporaryCredentialPolicy", "AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED")
            put("independentOffsiteCustodyVerified", false)
            put("offsiteCustodyStatus", "DEFERRED_UNVERIFIED")
        }
        return IssuedQualificationCandidate(candidate, sha(candidate.toString().encodeToByteArray()))
    }
    fun issue(selection: QualificationCandidateSelection): IssuedQualificationCandidate {
        for (pin in listOf(selection.acquiredImages, selection.products, selection.manifest,
            selection.definition, selection.sitePolicy)) {
            val path = Path.of(pin.path)
            require(path.isAbsolute && path.normalize() == path &&
                path.none { it.toString().matches(Regex("q-[a-f0-9]{12}")) } &&
                !path.startsWith(GenerationRuntime.BASE) &&
                !path.startsWith(Path.of("/mnt/media/p0-v3/generation-custody"))) {
                "Candidate selection must precede all per-generation input/receipt/secret custody"
            }
        }
        val closure = artifactClosure(selection.artifacts)
        val implementation = implementation(closure)
        val signedClient = verifyOriginalAssets(closure)
        verifyAcquiredInventory(selection.acquiredImages, closure, signedClient)
        val config = configuration()
        val gaps = acceptance(selection, closure.controllers.getValue("acceptance"))
        val policy = privateSource(selection.sitePolicy, 4 * 1024 * 1024)
        require(policy.isNotEmpty())
        return canonicalCandidate(implementation, selection.artifacts.sha256, config,
            selection.definition.sha256, sha(policy)).copy(coverageGaps = gaps)
    }
    fun verify(selection: QualificationCandidateSelection, expected: IssuedQualificationCandidate) {
        val actual = issue(selection)
        require(expected.candidate == actual.candidate && expected.sha256 == actual.sha256 &&
            expected.coverageGaps == actual.coverageGaps) {
            "Frozen candidate inputs or canonical nine-field identity changed"
        }
    }
}
