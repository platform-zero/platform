package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.net.URI
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.*

@Serializable internal data class QualificationRootProvenance(val sourceUri: String,
    val sourceRevision: String, val sourceSha256: String, val rootsSha256: String)
@Serializable internal data class QualificationRootAsset(val pemBase64: String, val sha256: String,
    val provenance: QualificationRootProvenance)
@Serializable internal data class QualificationSeafileReviewedSource(
    val inRelease: ActivationInput, val sources: ActivationInput,
    val originalTar: ActivationInput, val derivedClosureDirectory: String,
    val packagesGz: ActivationInput? = null, val binaryDebs: List<ActivationInput> = emptyList(),
    val binaryPackageNames: List<String> = emptyList())
@Serializable internal data class QualificationInputBody(val schemaVersion: Int = 2,
    val qualificationClient: AcquiredInventory, val publicRoots: QualificationRootAsset,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val seafileToolPins: NativeSeafileToolPins? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val seafileReviewedSource: QualificationSeafileReviewedSource? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val officialAcquisitionResult: ActivationInput? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val officialImageBuildResult: ActivationInput? = null)
@Serializable internal data class QualificationSignedInputs(val schemaVersion: Int = 2,
    val body: QualificationInputBody, val producerKeySha256: String, val signatureBase64: String)
@Serializable internal data class QualificationStageInputsRequest(val schemaVersion: Int = 1,
    val envelope: ActivationInput, val controllerStage: String)
@Serializable internal data class QualificationPublishArtifactsRequest(val schemaVersion: Int = 1,
    val closure: ActivationInput, val acceptanceControllerSha256: String)
@Serializable internal data class QualificationReviewedDerivedCopyRequest(val schemaVersion: Int = 1,
    val acquisitionId: String, val source: QualificationSeafileReviewedSource,
    val verifiedSource: QualificationSeafileUpstreamProof, val signedClosureSha256: String,
    val relativeFile: String)
@Serializable internal data class QualificationOfficialPhaseReviewRequest(val schemaVersion: Int = 1,
    val phase: String, val acquisitionResult: ActivationInput,
    val inputInventory: ActivationInput, val inputInspect: ActivationInput,
    val baseBuildResult: ActivationInput? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val derivedImageOnlyContext: String? = null)
@Serializable internal data class QualificationOfficialPhaseReview(val schemaVersion: Int = 1,
    val reviewScope: String = "ROOT_REVIEWED_PHASE_SPECIFIC_OFFICIAL_SOURCE_INPUTS",
    val phase: String, val contextPath: String, val acquisitionResultSha256: String,
    val selectionSha256: String, val inputInventorySha256: String, val inputInspectSha256: String,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val baseBuildResultSha256: String? = null, val assetManifestSha256: String,
    val androidRepositorySha256: String, val androidLicenseSha256: String,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val originalContextPath: String? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val imageOnlyRecipeSha256: String? = null)
@Serializable internal data class QualificationPrepareEnvelopeRequest(val schemaVersion: Int = 1,
    val body: QualificationInputBody, val ownerDirectory: String)
@Serializable internal data class QualificationPrepareClosureRequest(val schemaVersion: Int = 1,
    val envelope: ActivationInput, val acquiredImages: ActivationInput,
    val platformControllerSha256: String, val acceptanceControllerSha256: String,
    val ownerDirectory: String)
internal data class QualificationOriginalInputs(val closure: ActivationArtifactClosure,
    val inventory: AcquiredInventory, val roots: ByteArray, val rootsSha256: String,
    val provenance: QualificationRootProvenance, val suite: QualificationSuitePin,
    val seafileToolPins: NativeSeafileToolPins? = null, val reviewedSeafileProducerKeySha256: String? = null)

/** Reads original signed bytes; never mints a key, root, image pin or acquisition receipt. */
internal object QualificationPrerequisites {
    private val json = Json { encodeDefaults = true; explicitNulls = true; ignoreUnknownKeys = false }
    private val hex = Regex("[a-f0-9]{64}")
    private val registry = QualificationPublicationLayout.registry
    private val trust = QualificationPublicationLayout.trust
    // A separately reviewed, candidate-pinned signer fingerprint; never mint a signer here.
    private val seafileReviewer = Path.of("/mnt/media/p0-v3/release-trust/seafile-reviewed-producer-key.sha256")
    private val reviewedDerived = Path.of("/mnt/media/p0-v3/release-trust/seafile-derived-closures")
    private val platform = Path.of("/mnt/media/p0-v3/runtime-supervision/releases")
    private val acceptance = Path.of("/mnt/media/p0-v3/runtime-supervision/acceptance-releases")
    private val assets = setOf("qualification-inputs-v2", "qualification-producer-key",
        "mozilla-public-roots", "mozilla-public-roots-provenance")
    private fun ownedFile(path: Path, owner: Long, mode: Int, limit: Int): ByteArray {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1..limit &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
            (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt().and(4095) == mode &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L)
        return Files.readAllBytes(path)
    }
    /** Root publisher may read the already-owned actor's private qca/build records
     * with explicit owner/path/mode checks; rootless readers still require their
     * own UID. Never recast an actor receipt as a root-owned approval. */
    private fun actorRecord(path: Path, maximum: Int): ByteArray {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            path.startsWith(GenerationRuntime.BASE) && maximum in 1..4 * 1024 * 1024)
        val parent = path.parent
        require(parent.toRealPath() == parent && Files.isDirectory(parent, NOFOLLOW_LINKS) &&
            parent.parent in setOf(GenerationRuntime.BASE.resolve("qualification-client-acquisitions"),
                GenerationRuntime.BASE.resolve("qualification-client-builds")) &&
            parent.fileName.toString().matches(Regex("(?:qca|qcb|qcb-base|qcb-jdk)-[a-f0-9]{12}")) &&
            Files.getPosixFilePermissions(parent, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------"))
        val owner = (Files.getAttribute(parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong()
        require((owner == UnixSystem().uid || UnixSystem().uid == 0L) &&
            (Files.getAttribute(parent.parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1..maximum &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
            Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rw-------"))
        return Files.readAllBytes(path)
    }
    private fun canonical(bytes: ByteArray): JsonObject {
        require(bytes.size in 1..4 * 1024 * 1024)
        val text = bytes.decodeToString(throwOnInvalidSequence = true)
        val objectValue = json.parseToJsonElement(text).jsonObject
        require(objectValue.toString() == text) { "Signed source must not contain duplicate or noncanonical fields" }
        return objectValue
    }
    private fun publicKey(bytes: ByteArray): java.security.PublicKey {
        // These are encodings of an already approved, hash-pinned ORIGINAL public key,
        // never an alternate trust anchor or a generated signing identity.
        val prefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
        val der = if (bytes.size == 32) prefix + bytes else {
            val text = bytes.decodeToString(throwOnInvalidSequence = true).trim()
            when {
                text.startsWith("-----BEGIN PUBLIC KEY-----\n") &&
                    text.endsWith("\n-----END PUBLIC KEY-----") -> {
                    val body = text.removePrefix("-----BEGIN PUBLIC KEY-----\n")
                        .removeSuffix("\n-----END PUBLIC KEY-----")
                    require(body.matches(Regex("[A-Za-z0-9+/=\\r\\n]{40,512}")))
                    Base64.getMimeDecoder().decode(body)
                }
                text.matches(Regex("ssh-ed25519 [A-Za-z0-9+/=]{60,128}(?: [A-Za-z0-9_.@-]{1,96})?")) -> {
                    val blob = Base64.getDecoder().decode(text.split(' ')[1])
                    val header = byteArrayOf(0, 0, 0, 11) + "ssh-ed25519".encodeToByteArray() +
                        byteArrayOf(0, 0, 0, 32)
                    require(blob.size == header.size + 32 && blob.take(header.size) == header.toList())
                    prefix + blob.copyOfRange(header.size, blob.size)
                }
                else -> throw IllegalArgumentException("Original producer key format refused")
            }
        }
        return KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(der))
    }
    /** Synthetic fixtures may supply only a verified original key and exact signed bytes. */
    internal fun verifySigned(envelopeBytes: ByteArray, keyBytes: ByteArray): Pair<QualificationInputBody, ByteArray> {
        val original = canonical(envelopeBytes)
        require(original.keys == setOf("schemaVersion", "body", "producerKeySha256", "signatureBase64"))
        val signed = json.decodeFromJsonElement<QualificationSignedInputs>(original)
        require(signed.schemaVersion == 2 && signed.body.schemaVersion == 2 &&
            signed.producerKeySha256 == ReleaseLocks.sha256(keyBytes) && hex.matches(signed.producerKeySha256) &&
            (signed.body.seafileToolPins == null) == (signed.body.seafileReviewedSource == null) &&
            (signed.body.officialAcquisitionResult == null) == (signed.body.officialImageBuildResult == null) &&
            original.getValue("body").jsonObject.keys == setOf("schemaVersion", "qualificationClient", "publicRoots") +
                (if (signed.body.seafileToolPins == null) emptySet() else setOf("seafileToolPins", "seafileReviewedSource")) +
                (if (signed.body.officialAcquisitionResult == null) emptySet() else
                    setOf("officialAcquisitionResult", "officialImageBuildResult")) &&
            original.getValue("body").toString() == json.encodeToString(signed.body))
        val signature = Base64.getDecoder().decode(signed.signatureBase64)
        require(signature.size == 64 && Signature.getInstance("Ed25519").let {
            it.initVerify(publicKey(keyBytes)); it.update(original.getValue("body").toString().encodeToByteArray())
            it.verify(signature)
        }) { "Original qualification producer signature refused" }
        val inventory = signed.body.qualificationClient
        require(inventory.schemaVersion == 1 && inventory.status == "acquired" &&
            inventory.images.size == 1 && inventory.images.single().let { image ->
                image.product == "qualification-client" && image.os == "linux" && image.architecture == "amd64" &&
                    hex.matches(image.imageId) && image.selectedManifestDigest.matches(Regex("sha256:[a-f0-9]{64}")) &&
                    (image.source != "FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
                        image.pinnedImage.endsWith("@${image.selectedManifestDigest}") &&
                        image.pinnedImage in image.repoDigests &&
                        image.pinnedImage.matches(Regex("[a-z0-9.-]+/[a-zA-Z0-9/_.-]+@sha256:[a-f0-9]{64}")) ||
                        image.source == "FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
                        image.reference.matches(Regex("localhost/p0v3-qualified-client:build-qcb-[a-f0-9]{12}")) &&
                        image.pinnedImage == "sha256:${image.imageId}" && image.repoDigests.isEmpty())
            }) { "Only actually acquired pinned native QClient image is admitted" }
        val root = signed.body.publicRoots
        val provenance = root.provenance
        val uri = URI(provenance.sourceUri)
        require(uri.scheme == "https" && uri.host in setOf("hg.mozilla.org", "raw.githubusercontent.com") &&
            uri.rawUserInfo == null && uri.port == -1 && uri.fragment == null &&
            provenance.sourceRevision.matches(Regex("[a-fA-F0-9]{12,64}")) &&
            hex.matches(provenance.sourceSha256) && hex.matches(root.sha256) &&
            root.sha256 == provenance.rootsSha256)
        val roots = Base64.getDecoder().decode(root.pemBase64)
        require(roots.size in 1..1048576 && ReleaseLocks.sha256(roots) == root.sha256 &&
            roots.decodeToString(throwOnInvalidSequence = true).contains("-----BEGIN CERTIFICATE-----")) {
            "Mozilla original public roots or signed provenance changed"
        }
        return signed.body to roots
    }
    private fun rootFile(path: Path, maximum: Int): ByteArray {
        QualificationPublicationLayout.requireDirectory(path.parent, mode = 493)
        return ownedFile(path, 0, 420, maximum)
    }
    /** Publisher and reader BOTH reopen the same real Debian signed original and
     * first-party signed derived closure. Signed hashes alone or a generated Ed25519
     * key cannot stand in for the separate root-reviewed producer fingerprint. */
    private fun reviewedSeafile(body: QualificationInputBody, closure: ActivationArtifactClosure): String? {
        val pins = body.seafileToolPins ?: return null.also { require(body.seafileReviewedSource == null) }
        val proof = requireNotNull(body.seafileReviewedSource)
        val reviewedRoot = Path.of(proof.derivedClosureDirectory)
        require(reviewedRoot.isAbsolute && reviewedRoot.normalize() == reviewedRoot &&
            reviewedRoot.parent == reviewedDerived &&
            reviewedRoot.fileName.toString() == pins.signedClosureSha256 &&
            reviewedDerived.toRealPath() == reviewedDerived &&
            Files.isDirectory(reviewedDerived, NOFOLLOW_LINKS) &&
            (Files.getAttribute(reviewedDerived, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == 0L &&
            Files.getPosixFilePermissions(reviewedDerived, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwxr-xr-x"))
        // The root publisher checks the original 0700 reviewer directory. The
        // unprivileged runtime checks the signed, root-publisher-copied private
        // context instead; it never reaches through the root-owned boundary.
        val root = if (UnixSystem().uid == 0L) reviewedRoot else {
            val acquisition = requireNotNull(body.officialAcquisitionResult)
            val operation = Path.of(acquisition.path).parent
            require(operation.parent == GenerationRuntime.BASE.resolve("qualification-client-acquisitions") &&
                operation.fileName.toString().matches(Regex("qca-[a-f0-9]{12}")))
            operation.resolve("context/assets/qualified-tools/seafile-v9.0.15")
        }
        require(root.toRealPath() == root && Files.isDirectory(root, NOFOLLOW_LINKS) &&
            (Files.getAttribute(root, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() ==
                UnixSystem().uid &&
            Files.getPosixFilePermissions(root, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rwx------"))
        val reviewed = rootFile(seafileReviewer, 128)
        require(closure.assets.getValue("seafile-reviewed-producer-key") == ReleaseLocks.sha256(reviewed) &&
            closure.assets.getValue("seafile-reviewed-source-binding") ==
                ReleaseLocks.sha256(json.encodeToString(proof).encodeToByteArray()) &&
            closure.assets.getValue("seafile-signed-producer-closure") == pins.signedClosureSha256)
        require(listOf(pins.seafCliSha256, pins.seafDaemonSha256, pins.seafileInitSha256,
            pins.seafileRpcSha256, pins.pysearpcInitSha256, pins.signedClosureSha256,
            pins.producerPublicKeySha256, pins.producerSignatureSha256, pins.opensslSha256)
            .all(hex::matches))
        val keyDigest = reviewed.decodeToString(throwOnInvalidSequence = true).trimEnd('\n')
        require(keyDigest.matches(hex) && reviewed.contentEquals("$keyDigest\n".encodeToByteArray()) &&
            keyDigest == pins.producerPublicKeySha256)
        fun part(name: String, expected: String): ByteArray = ReleasePrivateFiles.read(root.resolve(name), 1048576)
            .also { require(ReleaseLocks.sha256(it) == expected) }
        val signedIndex = requireNotNull(proof.packagesGz) {
            "Signed Debian binary index is mandatory for an installed Seafile closure"
        }
        require(proof.binaryPackageNames.size in 4..512 &&
            proof.binaryPackageNames.size == proof.binaryPackageNames.toSet().size &&
            proof.binaryDebs.size == proof.binaryPackageNames.size)
        val binaryProof = QualificationSeafileUpstreamSource.verifyDependencyBinaries(
            QualificationSeafileBinarySelection(
                QualificationSeafileUpstreamSelection(proof.inRelease, proof.sources, proof.originalTar),
                signedIndex, proof.binaryDebs), proof.binaryPackageNames.toSet())
        require(closure.assets.getValue("seafile-signed-binary-closure") ==
            ReleaseLocks.sha256(json.encodeToString(binaryProof).encodeToByteArray())) {
            "Original dependency packages diverged from candidate-pinned Debian provenance"
        }
        val validated = QualificationLocalProducerTrust.verifyReviewedAsSubsetOfCurrentOriginals(
            part("signed-producer-closure.json", pins.signedClosureSha256),
            part("signed-producer-key.pem", pins.producerPublicKeySha256),
            part("signed-producer-closure.sig", pins.producerSignatureSha256),
            QualificationSeafileBinarySelection(
                QualificationSeafileUpstreamSelection(proof.inRelease, proof.sources, proof.originalTar),
                signedIndex, proof.binaryDebs), proof.binaryPackageNames.toSet(), root)
        require(validated.producerScope == "FIRST_PARTY_LOCAL" && !validated.sourceToBinaryReproduced &&
            validated.files["app/seaf-cli"] == pins.seafCliSha256 &&
            validated.files["bin/seaf-daemon"] == pins.seafDaemonSha256 &&
            validated.files["python/seafile/__init__.py"] == pins.seafileInitSha256 &&
            validated.files["python/seafile/rpcclient.py"] == pins.seafileRpcSha256 &&
            validated.files["python/pysearpc/__init__.py"] == pins.pysearpcInitSha256)
        return keyDigest
    }
    /** Root publisher reopens the final OCI index, selected manifest and config from
     * the actor-owned private export; rootless reader also invokes Apps' complete
     * local proof. This does not replace the builder's full layer/native readback. */
    private fun localOciProof(image: AcquiredImage, build: Path) {
        require(image.source == "FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
            build == GenerationRuntime.BASE.resolve("qualification-client-builds")
                .resolve(image.reference.removePrefix("localhost/p0v3-qualified-client:build-")))
        val owner = (Files.getAttribute(build, "unix:uid", NOFOLLOW_LINKS) as Number).toLong()
        val oci = build.resolve("oci")
        fun file(relative: String, maximum: Int): ByteArray {
            val path = oci.resolve(relative)
            require(path.normalize() == path && path.startsWith(oci) && path.toRealPath() == path &&
                Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.size(path) in 1..maximum &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
                Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) ==
                    PosixFilePermissions.fromString("rw-------"))
            var parent = path.parent
            while (parent != build) {
                require(parent.toRealPath() == parent && Files.isDirectory(parent, NOFOLLOW_LINKS) &&
                    (Files.getAttribute(parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                    Files.getPosixFilePermissions(parent, NOFOLLOW_LINKS) ==
                        PosixFilePermissions.fromString("rwx------"))
                parent = parent.parent
            }
            return Files.readAllBytes(path)
        }
        val layout = json.parseToJsonElement(file("oci-layout",4096).decodeToString(
            throwOnInvalidSequence = true)).jsonObject
        require(layout.getValue("imageLayoutVersion").jsonPrimitive.content == "1.0.0")
        val index = json.parseToJsonElement(file("index.json",1048576).decodeToString(
            throwOnInvalidSequence = true)).jsonObject
        require(index.getValue("schemaVersion").jsonPrimitive.int == 2)
        val descriptor = index.getValue("manifests").jsonArray.single().jsonObject
        val selected = image.selectedManifestDigest.removePrefix("sha256:")
        require(selected.matches(hex) && descriptor.getValue("digest").jsonPrimitive.content ==
            image.selectedManifestDigest)
        val manifest = file("blobs/sha256/$selected", 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(manifest) == selected &&
            descriptor.getValue("size").jsonPrimitive.long == manifest.size.toLong())
        val row = json.parseToJsonElement(manifest.decodeToString(throwOnInvalidSequence = true)).jsonObject
        require(row.getValue("schemaVersion").jsonPrimitive.int == 2 &&
            row.getValue("mediaType").jsonPrimitive.content ==
                "application/vnd.oci.image.manifest.v1+json")
        val config = row.getValue("config").jsonObject
        val bytes = file("blobs/sha256/${image.imageId}", 16 * 1024 * 1024)
        require(config.getValue("digest").jsonPrimitive.content == "sha256:${image.imageId}" &&
            config.getValue("size").jsonPrimitive.long == bytes.size.toLong() &&
            ReleaseLocks.sha256(bytes) == image.imageId)
        val native = json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        require(native.getValue("os").jsonPrimitive.content == "linux" &&
            native.getValue("architecture").jsonPrimitive.content == "amd64")
    }
    internal data class FinalImageLineage(val acquisition: ActivationInput,
        val review: QualificationOfficialPhaseReview)

    internal fun reviewedOriginalContext(context: Path, review: QualificationOfficialPhaseReview): Path {
        require(review.contextPath==context.toString())
        val original=when(review.schemaVersion) {
            1 -> context.also {
                require(review.originalContextPath==null && review.imageOnlyRecipeSha256==null)
            }
            2 -> QualificationImageOnlyDerivedReview.original.also {
                require(context==QualificationImageOnlyDerivedReview.derived &&
                    review.originalContextPath==it.toString() &&
                    review.imageOnlyRecipeSha256==QualificationImageOnlyDerivedReview.RECIPE &&
                    review.assetManifestSha256==QualificationImageOnlyDerivedReview.MANIFEST)
            }
            else -> error("Unsupported official phase review schema")
        }
        require(original.isAbsolute && original.normalize()==original &&
            original.parent?.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions") &&
            original.parent.fileName.toString().matches(Regex("qca-[a-f0-9]{12}")) &&
            original.fileName.toString()=="context")
        return original
    }

    private fun phaseReview(pin: ActivationInput): QualificationOfficialPhaseReview {
        require(hex.matches(pin.sha256) && Path.of(pin.path)==
            QualificationClientOfficialAssetAcquisition.selectionPath(pin.sha256)
                .parent.resolve("${pin.sha256}.review.json"))
        val bytes=rootFile(Path.of(pin.path),65536)
        require(ReleaseLocks.sha256(bytes)==pin.sha256)
        return json.decodeFromString(bytes.decodeToString(throwOnInvalidSequence=true))
    }

    /** Shared build/inventory/consumer chain: the IMAGE review names the same original
     * and asset revision as the verified BASE it selected; neither path is inferred
     * from an arbitrary context parent or from a caller-signed digest alone. */
    internal fun finalImageLineage(request: QualificationClientBuildRequest): FinalImageLineage {
        val baseId=requireNotNull(request.baseBuildId)
        require(request.schemaVersion==1 && request.phase=="IMAGE" &&
            request.buildId.matches(Regex("qcb-[a-f0-9]{12}")) && baseId.matches(Regex("qcb-base-[a-f0-9]{12}")))
        val root=GenerationRuntime.BASE.resolve("qualification-client-builds")
        require(request.context==root.resolve(request.buildId).resolve("context").toString())
        val base=root.resolve(baseId)
        val context=Path.of(request.assetContext)
        val review=phaseReview(request.officialAuthority)
        val original=reviewedOriginalContext(context,review)
        val operation=original.parent
        val acquisitionPath=operation.resolve("acquisition.result.json")
        val acquiredBytes=actorRecord(acquisitionPath,65536)
        val acquisition=ActivationInput(acquisitionPath.toString(),ReleaseLocks.sha256(acquiredBytes))
        val acquired=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            acquiredBytes.decodeToString(throwOnInvalidSequence=true))
        require(acquired.schemaVersion==1 && acquired.id==operation.fileName.toString() &&
            acquired.materializedContextReady && acquired.sdkLicenseReviewed && !acquired.metadataObservationOnly &&
            acquired.stagedContextPath==original.toString() && hex.matches(acquired.selectedSha256) &&
            review.reviewScope=="ROOT_REVIEWED_PHASE_SPECIFIC_OFFICIAL_SOURCE_INPUTS" &&
            review.phase=="IMAGE" && review.acquisitionResultSha256==acquisition.sha256 &&
            review.selectionSha256==acquired.selectedSha256)
        val baseRequest=json.decodeFromString<QualificationClientBuildRequest>(actorRecord(base.resolve("request.json"),
            65536).decodeToString(throwOnInvalidSequence=true))
        val baseReview=phaseReview(baseRequest.officialAuthority)
        require(baseRequest.schemaVersion==1 && baseRequest.phase=="BASE" && baseRequest.buildId==baseId &&
            baseRequest.baseBuildId==null && baseRequest.context==request.assetContext &&
            baseRequest.assetContext==request.assetContext &&
            baseRequest.upstreamInRelease==request.upstreamInRelease &&
            baseRequest.upstreamSources==request.upstreamSources &&
            baseRequest.upstreamOriginalTar==request.upstreamOriginalTar &&
            baseReview.phase=="BASE" && baseReview.baseBuildResultSha256==null &&
            baseReview==review.copy(phase="BASE",baseBuildResultSha256=null,
                inputInventorySha256=requireNotNull(baseRequest.inputInventory).sha256,
                inputInspectSha256=requireNotNull(baseRequest.inputInspect).sha256) &&
            reviewedOriginalContext(context,baseReview)==original)
        val baseBytes=actorRecord(base.resolve("verification.result.json"),65536)
        val verified=json.decodeFromString<QualificationClientBuildResult>(baseBytes.decodeToString(throwOnInvalidSequence=true))
        require(verified.schemaVersion==1 && verified.phase=="BASE" && verified.buildId==baseId &&
            verified.tag=="localhost/p0v3-qualified-client-base:build-$baseId" && hex.matches(verified.imageId) &&
            verified.localImage=="sha256:${verified.imageId}" &&
            verified.manifestDigest.matches(Regex("sha256:[a-f0-9]{64}")) &&
            (verified.pinnedImage==null || verified.pinnedImage=="localhost/p0v3-qualified-client-base@${verified.manifestDigest}") &&
            ReleaseLocks.sha256(baseBytes)==review.baseBuildResultSha256)
        val inventory=requireNotNull(request.inputInventory)
        val inspect=requireNotNull(request.inputInspect)
        val prepared=json.decodeFromString<QualificationClientPreparedBaseInputs>(actorRecord(
            base.resolve("image-parent-prepared.json"),65536).decodeToString(throwOnInvalidSequence=true))
        require(prepared==QualificationClientPreparedBaseInputs(baseBuildId=baseId,inventory=inventory,inspect=inspect) &&
            inventory.path==base.resolve("image-parent-inventory.json").toString() &&
            inspect.path==base.resolve("image-parent-inspect.stdout").toString() &&
            review.inputInventorySha256==inventory.sha256 && review.inputInspectSha256==inspect.sha256)
        val parentInventory=actorRecord(Path.of(inventory.path),65536)
        require(ReleaseLocks.sha256(parentInventory)==inventory.sha256 &&
            json.decodeFromString<AcquiredInventory>(parentInventory.decodeToString(throwOnInvalidSequence=true))==
                AcquiredInventory(1,"acquired",listOf(AcquiredImage("qualification-client-base",
                    "FIRST_PARTY_LOCAL_QCLIENT_BASE",verified.tag,requireNotNull(verified.localImage),verified.imageId,
                    emptyList(),verified.manifestDigest,"amd64","linux"))))
        val parentInspect=actorRecord(Path.of(inspect.path),65536)
        require(ReleaseLocks.sha256(parentInspect)==inspect.sha256)
        val argv=listOf("image","inspect",verified.localImage)
        val intent=actorRecord(base.resolve("image-parent-inspect.intent.json"),65536)
        val ack=json.decodeFromString<QualificationClientBuildCommandAck>(actorRecord(
            base.resolve("image-parent-inspect.ack.json"),65536).decodeToString(throwOnInvalidSequence=true))
        require(intent.contentEquals(json.encodeToString(argv).encodeToByteArray()) &&
            ack==QualificationClientBuildCommandAck(phase="image-parent-inspect",argvSha256=ReleaseLocks.sha256(intent),
                exitCode=0,stdoutSha256=inspect.sha256))
        for ((relative, digest, limit) in listOf(
            Triple("assets/source-manifest.json",review.assetManifestSha256,4194304),
            Triple("official/android-repository.xml",review.androidRepositorySha256,64*1048576),
            Triple("official/android-sdk-license.txt",review.androidLicenseSha256,4194304))) {
            val file=context.resolve(relative)
            require(file.toRealPath()==file && Files.isRegularFile(file,NOFOLLOW_LINKS) &&
                Files.size(file) in 1..limit.toLong() && hex.matches(digest) &&
                ReleaseLocks.sha256(Files.readAllBytes(file))==digest)
        }
        if(review.schemaVersion==2) QualificationImageOnlyDerivedReview.verify(context,original,
            (Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong())
        return FinalImageLineage(acquisition,review)
    }

    internal fun verifiedFinalImageLineage(request: QualificationClientBuildRequest,
        result: QualificationClientBuildResult): FinalImageLineage {
        require(result.phase=="IMAGE" && result.buildId==request.buildId)
        val lineage=finalImageLineage(request)
        // All local images must bind the current native launcher and tool closure.
        // An older phase review is never an exemption from checking installed bytes.
        run {
            val build=Path.of(request.context).parent
            val phase="image-contained-byte-readback"
            val manifest=Path.of(request.assetContext).resolve("assets/source-manifest.json")
            val bytes=Files.readAllBytes(manifest)
            require(ReleaseLocks.sha256(bytes)==lineage.review.assetManifestSha256)
            val assets=json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
                .getValue("assets").jsonArray.map { it.jsonObject }
            val byPath=assets.associate { it.getValue("imagePath").jsonPrimitive.content to
                it.getValue("sha256").jsonPrimitive.content }
            require(assets.size in QualificationClientImageBuild.toolPaths.size..200000 && byPath.size==assets.size && request.toolPins==
                QualificationClientImageBuild.toolPaths.mapValues { byPath.getValue(it.value) })
            val intent=actorRecord(build.resolve("$phase.intent.json"),65536)
            val stdout=actorRecord(build.resolve("$phase.stdout"),4096)
            val ack=json.decodeFromString<QualificationClientBuildCommandAck>(actorRecord(
                build.resolve("$phase.ack.json"),65536).decodeToString(throwOnInvalidSequence=true))
            require(intent.contentEquals(json.encodeToString(QualificationClientBuildExecution.finalReadbackArgv(
                request.buildId,result.imageId,lineage.review.assetManifestSha256,assets.size)).encodeToByteArray()) &&
                ack==QualificationClientBuildCommandAck(phase=phase,argvSha256=ReleaseLocks.sha256(intent),
                    exitCode=0,stdoutSha256=ReleaseLocks.sha256(stdout)))
            QualificationClientBuildExecution.verifyFinalProbe(RuntimeCommandResult(ack.exitCode,
                stdout.decodeToString(throwOnInvalidSequence=true)),request.toolPins,
                lineage.review.assetManifestSha256,assets.size)
        }
        return lineage
    }

    /** Final-image provenance consumes the EXISTING one-use acquisition/build receipts,
     * not caller-supplied source URLs or archive hashes. Native OCI inspection is
     * retained by the builder; this reader binds those bytes to the signed candidate. */
    private fun reviewedOfficial(body: QualificationInputBody, closure: ActivationArtifactClosure) {
        val acquisitionPin = body.officialAcquisitionResult ?: run {
            require(body.officialImageBuildResult == null && body.seafileToolPins == null)
            return
        }
        val buildPin = requireNotNull(body.officialImageBuildResult)
        fun original(pin: ActivationInput, expected: Path, maximum: Int): ByteArray {
            require(Path.of(pin.path) == expected && hex.matches(pin.sha256))
            val bytes = actorRecord(expected, maximum)
            require(ReleaseLocks.sha256(bytes) == pin.sha256)
            return bytes
        }
        require(closure.assets.getValue("qualification-official-acquisition-result")==acquisitionPin.sha256)
        val buildPath = Path.of(buildPin.path)
        val build = buildPath.parent
        require(build.parent == GenerationRuntime.BASE.resolve("qualification-client-builds") &&
            build.fileName.toString().matches(Regex("qcb-[a-f0-9]{12}")) &&
            buildPath == build.resolve("verification.result.json"))
        val verified = json.decodeFromString<QualificationClientBuildResult>(
            original(buildPin, buildPath, 65536).decodeToString(throwOnInvalidSequence = true))
        val finalInventory = actorRecord(build.resolve("final-inventory.json"), 65536)
        require(finalInventory.contentEquals(json.encodeToString(body.qualificationClient).encodeToByteArray()) &&
            json.decodeFromString<AcquiredInventory>(finalInventory.decodeToString(
                throwOnInvalidSequence = true)) == body.qualificationClient) {
            "Signed QClient inventory must be exact immutable Apps/Runtime final-image producer bytes"
        }
        val image = body.qualificationClient.images.single()
        require(verified.schemaVersion == 1 && verified.phase == "IMAGE" &&
            verified.buildId == build.fileName.toString() && verified.imageId == image.imageId &&
            verified.manifestDigest == image.selectedManifestDigest &&
            verified.localImage == "sha256:${verified.imageId}" &&
            image.source == "FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
            image.pinnedImage == verified.localImage && image.repoDigests.isEmpty() &&
            (verified.pinnedImage == null || verified.pinnedImage ==
                "localhost/p0v3-qualified-client@${verified.manifestDigest}") &&
            closure.assets.getValue("qualification-official-final-build-result") == buildPin.sha256)
        require(verified.tag==image.reference)
        val buildRequest=json.decodeFromString<QualificationClientBuildRequest>(
            actorRecord(build.resolve("request.json"),65536).decodeToString(throwOnInvalidSequence=true))
        require(buildRequest.buildId==verified.buildId)
        val lineage=verifiedFinalImageLineage(buildRequest,verified)
        require(lineage.acquisition==acquisitionPin)
        val (acquired,_)=verifiedOfficialOriginals(acquisitionPin)
        QualificationClientBaseMaterialization.validateStagedContext(Path.of(acquired.stagedContextPath))
        localOciProof(image,build)
    }
    /** Existing root publisher's bounded one-use READ from the root-owned 0700
     * reviewed closure into the already-owned private acquisition context. No
     * original chmod/chown, arbitrary root export, service or replacement path.
     * Recovery invokes this exact method through its pinned scoped root controller. */
    fun exportReviewedDerived(request: QualificationReviewedDerivedCopyRequest): ActivationInput {
        require(request.schemaVersion == 1 && UnixSystem().uid == 0L &&
            request.acquisitionId.matches(Regex("qca-[a-f0-9]{12}")) &&
            hex.matches(request.signedClosureSha256) &&
            request.source.derivedClosureDirectory ==
                reviewedDerived.resolve(request.signedClosureSha256).toString() &&
            request.relativeFile.matches(Regex("(?:app|bin|lib|python)/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*|signed-producer-(?:closure\\.json|closure\\.sig|key\\.pem)")) &&
            request.relativeFile.split('/').none { it == "." || it == ".." })
        val operation = GenerationRuntime.BASE.resolve("qualification-client-acquisitions")
            .resolve(request.acquisitionId)
        require(operation.toRealPath() == operation && Files.isDirectory(operation, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(operation, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------"))
        val owner = (Files.getAttribute(operation, "unix:uid", NOFOLLOW_LINKS) as Number).toLong()
        require(owner != 0L &&
            (Files.getAttribute(operation.parent, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
            Files.getPosixFilePermissions(operation.parent, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------"))
        fun checkedOriginal(pin: ActivationInput, digest: String, maximum: Long) {
            val path = Path.of(pin.path)
            require(path.parent == operation && path.fileName.toString().matches(
                Regex("[a-z][a-z0-9-]{1,63}\\.original")) && pin.sha256 == digest &&
                Files.isRegularFile(path, NOFOLLOW_LINKS) && path.toRealPath() == path &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
                Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) ==
                    PosixFilePermissions.fromString("rw-------") && Files.size(path) in 1..maximum)
            val sha = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
                val buffer = ByteArray(1048576)
                while (true) { val count = input.read(buffer); if (count < 0) break; sha.update(buffer, 0, count) }
            }
            require(sha.digest().joinToString("") { "%02x".format(it) } == digest)
        }
        val proof = request.verifiedSource
        require(proof.schemaVersion == 1 && proof.scope == "DEBIAN_ARCHIVE_SIGNED_SOURCE_NOT_VENDOR_SIGNED" &&
            proof.upstream == "haiwen/seafile" && proof.version == "v9.0.15" &&
            proof.distribution == "sid" && proof.sourcePackage == "seafile" &&
            proof.originalTarBytes in 1L..(1024L * 1024 * 1024) &&
            proof.archiveKeyringSha256 == ReleaseLocks.sha256(Files.readAllBytes(
                Path.of("/usr/share/keyrings/debian-archive-keyring.pgp"))))
        checkedOriginal(request.source.inRelease, proof.inReleaseSha256, 4194304L)
        checkedOriginal(request.source.sources, proof.sourcesSha256, 134217728L)
        checkedOriginal(request.source.originalTar, proof.originalTarSha256, proof.originalTarBytes)
        require(Files.size(Path.of(request.source.originalTar.path)) == proof.originalTarBytes)
        val root = reviewedDerived.resolve(request.signedClosureSha256)
        require(reviewedDerived.toRealPath() == reviewedDerived &&
            (Files.getAttribute(reviewedDerived, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == 0L &&
            Files.getPosixFilePermissions(reviewedDerived, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwxr-xr-x") &&
            root.toRealPath() == root && Files.isDirectory(root, NOFOLLOW_LINKS) &&
            (Files.getAttribute(root, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == 0L &&
            Files.getPosixFilePermissions(root, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------"))
        fun signed(name: String): ByteArray {
            val file = root.resolve(name)
            require(Files.isRegularFile(file, NOFOLLOW_LINKS) && file.toRealPath() == file &&
                (Files.getAttribute(file, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == 0L &&
                (Files.getAttribute(file, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
                Files.size(file) in 1..1048576)
            return Files.readAllBytes(file)
        }
        val closure = signed("signed-producer-closure.json")
        require(ReleaseLocks.sha256(closure) == request.signedClosureSha256)
        val key = signed("signed-producer-key.pem")
        val signature = signed("signed-producer-closure.sig")
        val index = requireNotNull(request.source.packagesGz)
        val names = request.source.binaryPackageNames.toSet()
        require(names.size in 5..240 && names.size == request.source.binaryDebs.size)
        val actual = QualificationLocalProducerTrust.verifyReviewedAsSubsetOfCurrentOriginals(
            closure,key,signature,QualificationSeafileBinarySelection(
                QualificationSeafileUpstreamSelection(request.source.inRelease,
                    request.source.sources,request.source.originalTar),index,
                request.source.binaryDebs),names,root)
        require(actual.upstreamEvidence==proof)
        val allowed = actual.files + mapOf("signed-producer-closure.json" to ReleaseLocks.sha256(closure),
            "signed-producer-key.pem" to ReleaseLocks.sha256(key),
            "signed-producer-closure.sig" to ReleaseLocks.sha256(signature))
        val expected = requireNotNull(allowed[request.relativeFile])
        val source = root.resolve(request.relativeFile)
        val base = operation.resolve("context/assets/qualified-tools/seafile-v9.0.15")
        require(base.toRealPath() == base && Files.isDirectory(base, NOFOLLOW_LINKS) &&
            (Files.getAttribute(base, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
            Files.getPosixFilePermissions(base, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------"))
        val target = base.resolve(request.relativeFile)
        require(target.normalize() == target && target.startsWith(base) && !Files.exists(target, NOFOLLOW_LINKS))
        var ancestor = target.parent
        while (ancestor != base) {
            require(ancestor.toRealPath() == ancestor && Files.isDirectory(ancestor, NOFOLLOW_LINKS) &&
                (Files.getAttribute(ancestor, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                Files.getPosixFilePermissions(ancestor, NOFOLLOW_LINKS) ==
                    PosixFilePermissions.fromString("rwxr-xr-x"))
            ancestor = ancestor.parent
        }
        val id = ReleaseLocks.sha256(request.relativeFile.encodeToByteArray())
        val intent = operation.resolve("reviewed-derived-$id.intent.json")
        val ack = operation.resolve("reviewed-derived-$id.ack.json")
        require(!Files.exists(intent, NOFOLLOW_LINKS) && !Files.exists(ack, NOFOLLOW_LINKS))
        fun record(path: Path, bytes: ByteArray) {
            require(bytes.size in 1..65536)
            FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { output ->
                val data = ByteBuffer.wrap(bytes)
                while (data.hasRemaining()) output.write(data)
                output.force(true)
            }
            Files.setOwner(path, Files.getOwner(operation, NOFOLLOW_LINKS))
            require((Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) ==
                    PosixFilePermissions.fromString("rw-------"))
            ReleasePrivateFiles.sync(operation)
        }
        record(intent, json.encodeToString(request).encodeToByteArray())
        val sha = MessageDigest.getInstance("SHA-256")
        var size = 0L
        FileChannel.open(target, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { output ->
            Files.newInputStream(source, NOFOLLOW_LINKS).use { input ->
                val buffer = ByteArray(1048576)
                while (true) {
                    val count = input.read(buffer); if (count < 0) break
                    require(count > 0 && size + count <= 268435456L &&
                        Files.getFileStore(target).usableSpace >= 10240L * 1048576 + count)
                    sha.update(buffer, 0, count); size += count
                    val chunk = ByteBuffer.wrap(buffer, 0, count)
                    while (chunk.hasRemaining()) output.write(chunk)
                }
            }
            output.force(true)
        }
        val digest = sha.digest().joinToString("") { "%02x".format(it) }
        require(digest == expected && size == Files.size(source))
        Files.setOwner(target, Files.getOwner(operation, NOFOLLOW_LINKS))
        require((Files.getAttribute(target, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
            Files.getPosixFilePermissions(target, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rw-------"))
        ReleasePrivateFiles.sync(target.parent)
        record(ack, json.encodeToString(mapOf("relativeFile" to request.relativeFile,
            "sha256" to digest, "bytes" to size.toString(), "sourceClosureSha256" to
                request.signedClosureSha256)).encodeToByteArray())
        return ActivationInput(target.toString(), digest)
    }
    /** Phase BASE precedes any base image; phase IMAGE requires its ACTUAL retained
     * BASE build result. Both are immutable separate records in the EXISTING root
     * reviewed-selection directory, never a rewritten singleton authority. */
    /** The exact production review gates, independently callable read-only before
     * a fresh publication intent. Evaluation writes no trust record or image. */
    internal fun evaluateOfficialPhaseReview(request: QualificationOfficialPhaseReviewRequest): Pair<Path,ByteArray> {
        require(request.schemaVersion in setOf(1,2) && UnixSystem().uid == 0L &&
            (request.schemaVersion==2)==(request.derivedImageOnlyContext!=null) &&
            request.phase in setOf("BASE", "IMAGE") &&
            (request.baseBuildResult == null) == (request.phase == "BASE"))
        val (acquired,selection)=verifiedOfficialOriginals(request.acquisitionResult)
        return evaluatePhaseInputs(request,acquired,selection)
    }

    /** Both official review and signed provenance follow actual original HTTP ACKs,
     * including retained COPY/metadata predecessors which have NO new HTTP ACK. */
    internal fun verifiedOfficialOriginals(pin: ActivationInput):
        Pair<QualificationOfficialAcquisitionResult,QualificationOfficialSelection> {
        val path=Path.of(pin.path)
        val operation=path.parent
        require(operation.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions") &&
            operation.fileName.toString().matches(Regex("qca-[a-f0-9]{12}")) &&
            path==operation.resolve("acquisition.result.json") && hex.matches(pin.sha256))
        val bytes=actorRecord(path,65536)
        require(ReleaseLocks.sha256(bytes)==pin.sha256)
        val owner=(Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()
        require(owner!=0L)
        val acquired=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            bytes.decodeToString(throwOnInvalidSequence=true))
        val context = operation.resolve("context")
        require(acquired.schemaVersion == 1 && acquired.id == operation.fileName.toString() &&
            acquired.materializedContextReady && acquired.sdkLicenseReviewed &&
            !acquired.metadataObservationOnly && acquired.stagedContextPath == context.toString() &&
            hex.matches(acquired.selectedSha256))
        val rootSelection = QualificationClientOfficialAssetAcquisition.selectionPath(acquired.selectedSha256)
        val selected = rootFile(rootSelection, 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(selected) == acquired.selectedSha256 &&
            actorRecord(operation.resolve("selection.json"),4*1024*1024).contentEquals(selected))
        val selection = json.decodeFromString<QualificationOfficialSelection>(
            selected.decodeToString(throwOnInvalidSequence = true))
        QualificationClientOfficialAssetAcquisition.real(floors = {}).validate(selection)
        require(selection.mode == "VERIFIED_ORIGINALS" && selection.sdkLicenseReviewed &&
            selection.contextFiles.isNotEmpty() && selection.assets.map { it.id }.toSet() == acquired.artifacts.keys)
        fun actorOriginalHash(file:Path, size:Long):String {
            require(file.toRealPath()==file && Files.isRegularFile(file,NOFOLLOW_LINKS) &&
                Files.size(file)==size && size in 1..(8L*1024*1024*1024) &&
                (Files.getAttribute(file,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
                (Files.getAttribute(file,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.getPosixFilePermissions(file,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rw-------"))
            val sha=MessageDigest.getInstance("SHA-256")
            Files.newInputStream(file,NOFOLLOW_LINKS).use { input ->
                val bytes=ByteArray(1048576)
                while(true) { val n=input.read(bytes);if(n<0) break;sha.update(bytes,0,n) }
            }
            return sha.digest().joinToString("") { "%02x".format(it) }
        }
        fun successfulSourceAck(asset:QualificationOfficialAsset,id:String,
            sourceSelectionSha:String,resultSha:String,wrapperSha:String?=null):ByteArray {
            val old=operation.parent.resolve(id)
            val previous=actorRecord(old.resolve("selection.json"),4*1024*1024)
            require(ReleaseLocks.sha256(previous)==sourceSelectionSha &&
                rootFile(QualificationClientOfficialAssetAcquisition.selectionPath(sourceSelectionSha),
                    4*1024*1024).contentEquals(previous))
            val oldAsset=json.decodeFromString<QualificationOfficialSelection>(previous.decodeToString())
                .assets.single { it.id==asset.id }
            val layouts=mapOf("sdk-build-tools-36" to "android-16/",
                "sdk-cmdline-tools" to "cmdline-tools/","sdk-emulator" to "emulator/",
                "sdk-platform-tools" to "platform-tools/","sdk-platform-34" to "android-34/",
                "sdk-platform-36" to "android-36/","sdk-image-34" to "x86_64/",
                "sdk-image-36" to "x86_64/")
            require(oldAsset.copy(androidArchiveRoot=layouts[asset.id] ?: oldAsset.androidArchiveRoot)==asset &&
                (asset.id !in layouts || oldAsset.androidArchiveRoot=="" &&
                    asset.androidArchiveRoot==layouts.getValue(asset.id)))
            val resultBytes=actorRecord(old.resolve("acquisition.result.json"),65536)
            val oldResult=json.decodeFromString<QualificationOfficialAcquisitionResult>(resultBytes.decodeToString())
            require(ReleaseLocks.sha256(resultBytes)==resultSha && oldResult.id==id &&
                oldResult.selectedSha256==sourceSelectionSha && !oldResult.metadataObservationOnly)
            val oldAck=actorRecord(old.resolve("${asset.id}.ack.json"),8192)
            val transfer=json.decodeFromString<QualificationOfficialTransferAck>(oldAck.decodeToString())
            require(oldAck.contentEquals(actorRecord(old.resolve("${asset.id}.verified.json"),8192)) &&
                json.decodeFromString<QualificationOfficialAsset>(actorRecord(
                    old.resolve("${asset.id}.intent.json"),8192).decodeToString())==oldAsset &&
                transfer.id==asset.id && transfer.httpStatus==200 &&
                transfer.bytes==asset.expectedBytes && oldResult.artifacts[asset.id]==transfer.actualSha256 &&
                actorOriginalHash(old.resolve("${asset.id}.original"),transfer.bytes)==transfer.actualSha256)
            if(wrapperSha!=null) {
                val wrapper=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/official-run-$id/ack.json")
                require(wrapper.toRealPath()==wrapper && Files.isRegularFile(wrapper,NOFOLLOW_LINKS) &&
                    (Files.getAttribute(wrapper,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
                    (Files.getAttribute(wrapper,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                    Files.getPosixFilePermissions(wrapper,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rw-------"))
                val wrapperBytes=Files.readAllBytes(wrapper)
                val observed=json.parseToJsonElement(wrapperBytes.decodeToString()).jsonObject
                require(ReleaseLocks.sha256(wrapperBytes)==wrapperSha &&
                    observed.getValue("actualExit").jsonPrimitive.int==0)
            }
            return oldAck
        }
        for (asset in selection.assets) {
            val digest=requireNotNull(acquired.artifacts[asset.id])
            val localAck=operation.resolve("${asset.id}.verified.json")
            val copy=operation.resolve("${asset.id}.copy-predecessor.json")
            val ackBytes=when {
                asset.category=="JDK_UPSTREAM_METADATA" -> {
                    val old=operation.parent.resolve("qca-a1f38c9e06c5")
                    val oldResult=actorRecord(old.resolve("acquisition.result.json"),65536)
                    val prior=actorRecord(old.resolve("${asset.id}.ack.json"),8192)
                    val predecessor=json.decodeFromString<Map<String,String>>(actorRecord(
                        operation.resolve("jdk-metadata-predecessor.json"),8192).decodeToString())
                    require(predecessor==mapOf("sourceAcquisitionId" to "qca-a1f38c9e06c5",
                        "sourceSelectionSha256" to "f5f06e926d30910c047ba78e4c975a300372ab113e54f680fa9644559d431852",
                        "sourceMetadataSha256" to asset.expectedSha256,
                        "sourceTransferAckSha256" to ReleaseLocks.sha256(prior),
                        "sourceResultSha256" to ReleaseLocks.sha256(oldResult),
                        "newHttpAttempt" to "false") && !Files.exists(localAck,NOFOLLOW_LINKS) &&
                        !Files.exists(copy,NOFOLLOW_LINKS) &&
                        !Files.exists(operation.resolve("${asset.id}.ack.json"),NOFOLLOW_LINKS))
                    val priorResult=json.decodeFromString<QualificationOfficialAcquisitionResult>(oldResult.decodeToString())
                    val priorSelection=actorRecord(old.resolve("selection.json"),16384)
                    val priorSelected=json.decodeFromString<QualificationOfficialSelection>(
                        priorSelection.decodeToString())
                    val originalIndex=priorSelected.assets.single { it.id==asset.id }
                    val priorAck=json.decodeFromString<QualificationOfficialTransferAck>(prior.decodeToString())
                    require(ReleaseLocks.sha256(priorSelection)==predecessor.getValue("sourceSelectionSha256") &&
                        rootFile(QualificationClientOfficialAssetAcquisition.selectionPath(
                            predecessor.getValue("sourceSelectionSha256")),16384).contentEquals(priorSelection) &&
                        priorSelected.mode=="METADATA_OBSERVATION" &&
                        originalIndex.id==asset.id && originalIndex.category==asset.category &&
                        originalIndex.url==asset.url && originalIndex.expectedBytes==0L &&
                        originalIndex.expectedSha256=="" &&
                        json.decodeFromString<QualificationOfficialAsset>(actorRecord(
                            old.resolve("${asset.id}.intent.json"),8192).decodeToString())==originalIndex &&
                        priorResult.id=="qca-a1f38c9e06c5" && priorResult.metadataObservationOnly &&
                        priorResult.artifacts==mapOf(asset.id to digest) &&
                        priorAck.metadataObservationOnly && priorAck.actualSha256==digest &&
                        prior.contentEquals(actorRecord(old.resolve("${asset.id}.verified.json"),8192)) &&
                        actorOriginalHash(old.resolve("${asset.id}.original"),asset.expectedBytes)==digest)
                    prior
                }
                Files.exists(copy,NOFOLLOW_LINKS) -> {
                    require(!Files.exists(localAck,NOFOLLOW_LINKS) &&
                        !Files.exists(operation.resolve("${asset.id}.ack.json"),NOFOLLOW_LINKS))
                    val proof=json.decodeFromString<QualificationOfficialOriginalCopyEvidence>(
                        actorRecord(copy,8192).decodeToString())
                    require(proof.assetId==asset.id && proof.category==asset.category &&
                        proof.url==asset.url && proof.selectedSha256==acquired.selectedSha256 &&
                        !proof.newHttpAttempt && proof.copyComplete && proof.originalSha256==digest &&
                        proof.bytes==asset.expectedBytes && proof.sourceAcquisitionId in setOf(
                            "qca-9c042b37d7ba","qca-45aa6b3dcb65","qca-63783ad6723d"))
                    val intent=json.decodeFromString<Map<String,String>>(actorRecord(
                        operation.resolve("${asset.id}.copy-intent.json"),8192).decodeToString())
                    require(intent==mapOf("sourceAcquisitionId" to proof.sourceAcquisitionId,
                        "sourceTransferAckSha256" to proof.sourceTransferAckSha256,
                        "assetId" to asset.id,"newHttpAttempt" to "false"))
                    val prior=successfulSourceAck(asset,proof.sourceAcquisitionId,
                        proof.sourceSelectionSha256,proof.sourceResultSha256,proof.sourceWrapperAckSha256)
                    require(ReleaseLocks.sha256(prior)==proof.sourceTransferAckSha256)
                    prior
                }
                else -> {
                    require(!Files.exists(copy,NOFOLLOW_LINKS))
                    val prior=actorRecord(localAck,8192)
                    require(prior.contentEquals(actorRecord(operation.resolve("${asset.id}.ack.json"),8192)))
                    prior
                }
            }
            val ack=json.decodeFromString<QualificationOfficialTransferAck>(
                ackBytes.decodeToString(throwOnInvalidSequence=true))
            require(ack.schemaVersion==1 && ack.id==asset.id && ack.httpStatus==200 && ack.actualSha256==digest &&
                ack.bytes==asset.expectedBytes &&
                ack.metadataObservationOnly==(asset.category=="JDK_UPSTREAM_METADATA") &&
                (asset.expectedSha256==digest || asset.category=="ANDROID_SDK_ARCHIVE" &&
                    asset.expectedSha256.isEmpty() && ack.actualSha1==asset.publishedSha1 &&
                    asset.reviewedMetadataSha256 in acquired.artifacts.values) &&
                actorOriginalHash(operation.resolve("${asset.id}.original"),ack.bytes)==digest)
        }
        return acquired to selection
    }

    private fun evaluatePhaseInputs(request: QualificationOfficialPhaseReviewRequest,
        acquired: QualificationOfficialAcquisitionResult, selection: QualificationOfficialSelection): Pair<Path,ByteArray> {
        val operation=Path.of(request.acquisitionResult.path).parent
        val context=operation.resolve("context")
        val owner=(Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()
        val rootSelection=QualificationClientOfficialAssetAcquisition.selectionPath(acquired.selectedSha256)
        fun actor(pin:ActivationInput,max:Int):ByteArray {
            val path=Path.of(pin.path)
            return actorRecord(path,max).also {
                require(ReleaseLocks.sha256(it)==pin.sha256 &&
                    (Files.getAttribute(path.parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner)
            }
        }
        val byKind = selection.assets.groupBy { it.category }
        fun retained(kind: String): ActivationInput {
            val asset = requireNotNull(byKind[kind]?.singleOrNull())
            return ActivationInput(operation.resolve("${asset.id}.original").toString(),
                requireNotNull(acquired.artifacts[asset.id]))
        }
        val source = QualificationSeafileUpstreamSelection(retained("SEAFILE_DEBIAN_INRELEASE"),
            retained("SEAFILE_DEBIAN_SOURCES"), retained("SEAFILE_ORIGINAL_TAR"))
        val binaries = requireNotNull(byKind["SEAFILE_DEBIAN_BINARY_PACKAGE"])
        val rows = QualificationSeafileUpstreamSource.verifyDependencyBinaries(
            QualificationSeafileBinarySelection(source, retained("SEAFILE_DEBIAN_PACKAGES"),
                binaries.map { asset -> ActivationInput(operation.resolve("${asset.id}.original").toString(),
                    requireNotNull(acquired.artifacts[asset.id])) }), binaries.map { it.packageName }.toSet())
        require(rows.size == binaries.size && binaries.all { asset ->
            rows.singleOrNull { it.packageName == asset.packageName }?.let {
                asset.expectedSha256 == it.archiveSha256 && asset.expectedBytes == it.archiveBytes
            } == true })
        val reviewed = QualificationLocalProducerTrust.reviewedDerivedFiles(
            reviewedDerived.resolve(selection.derivedClosureSha256).toString(),
            selection.derivedClosureSha256,
            QualificationSeafileBinarySelection(source, retained("SEAFILE_DEBIAN_PACKAGES"),
                binaries.map { asset -> ActivationInput(operation.resolve("${asset.id}.original").toString(),
                    requireNotNull(acquired.artifacts[asset.id])) }), binaries.map { it.packageName }.toSet())
        val copied = selection.contextFiles.filter {
            it.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/") }
        require(copied.size == reviewed.size && copied.all { file ->
            file.archiveFormat == "LOCAL_VERIFIED" && file.origin == "first-party-derived" &&
                reviewed[file.archiveMember] == file.installedSha256
        })
        QualificationClientBaseMaterialization.validateStagedContext(context)
        val reviewedContext=if(request.schemaVersion==2) {
            val derived=Path.of(requireNotNull(request.derivedImageOnlyContext))
            QualificationImageOnlyDerivedReview.verify(derived,context,owner)
            derived
        } else context
        val inventory = actor(request.inputInventory, 4 * 1024 * 1024)
        val inspect = actor(request.inputInspect, 65536)
        val inspectPath = Path.of(request.inputInspect.path)
        val inspectedParent = inspectPath.parent
        require(inspectedParent.parent == GenerationRuntime.BASE.resolve("qualification-client-builds") &&
            inspectPath == inspectedParent.resolve(if (request.phase == "BASE")
                "parent-inspect.stdout" else "image-parent-inspect.stdout") &&
            inspectedParent.fileName.toString().matches(if (request.phase == "BASE")
                Regex("qcb-jdk-[a-f0-9]{12}") else Regex("qcb-base-[a-f0-9]{12}")) &&
            Path.of(request.inputInventory.path) == inspectedParent.resolve(if (request.phase == "BASE")
                "inventory.json" else "image-parent-inventory.json"))
        if (request.phase == "BASE") {
            val parent = json.decodeFromString<QualificationClientJdkParentResult>(
                actorRecord(inspectedParent.resolve("verification.result.json"), 65536)
                    .decodeToString(throwOnInvalidSequence = true))
            require(parent.id == inspectedParent.fileName.toString() &&
                parent.acquisitionId == operation.fileName.toString() &&
                parent.inventory == request.inputInventory && parent.inspect == request.inputInspect)
        } else {
            val prepared = json.decodeFromString<QualificationClientPreparedBaseInputs>(
                actorRecord(inspectedParent.resolve("image-parent-prepared.json"), 65536)
                    .decodeToString(throwOnInvalidSequence = true))
            require(prepared.baseBuildId == inspectedParent.fileName.toString() &&
                prepared.inventory == request.inputInventory && prepared.inspect == request.inputInspect)
        }
        val ackPath = inspectedParent.resolve(if (request.phase == "BASE")
            "parent-inspect.ack.json" else "image-parent-inspect.ack.json")
        val commandAck = json.decodeFromString<QualificationClientBuildCommandAck>(
            actorRecord(ackPath, 65536).decodeToString(throwOnInvalidSequence = true))
        val argv = listOf("image", "inspect", if (request.phase == "BASE")
            selection.jdkParentPinnedImage else "sha256:" +
                json.decodeFromString<QualificationClientBuildResult>(
                    actorRecord(Path.of(requireNotNull(request.baseBuildResult).path), 65536)
                        .decodeToString(throwOnInvalidSequence = true)).imageId)
        val intent = actorRecord(inspectedParent.resolve(if (request.phase == "BASE")
            "parent-inspect.intent.json" else "image-parent-inspect.intent.json"), 65536)
        require(intent.contentEquals(json.encodeToString(argv).encodeToByteArray()) &&
            commandAck.schemaVersion == 1 && commandAck.phase ==
                (if (request.phase == "BASE") "parent-inspect" else "image-parent-inspect") &&
            commandAck.exitCode == 0 && commandAck.stdoutSha256 == request.inputInspect.sha256 &&
            commandAck.argvSha256 == ReleaseLocks.sha256(intent))
        val image = json.decodeFromString<AcquiredInventory>(inventory.decodeToString(
            throwOnInvalidSequence = true))
        require(image.schemaVersion == 1 && image.status == "acquired" && image.images.size == 1 &&
            image.images.single().imageId.matches(hex) && image.images.single().os == "linux" &&
            image.images.single().architecture == "amd64")
        val native = json.parseToJsonElement(inspect.decodeToString(throwOnInvalidSequence = true))
            .jsonArray.single().jsonObject
        require(native.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") ==
            image.images.single().imageId && native.getValue("Os").jsonPrimitive.content == "linux" &&
            native.getValue("Architecture").jsonPrimitive.content == "amd64")
        val baseSha = if (request.phase == "BASE") {
            require(image.images.single().product == "qualification-client-debian-parent" &&
                image.images.single().pinnedImage == selection.jdkParentPinnedImage &&
                image.images.single().reference == selection.jdkParentReference &&
                image.images.single().pinnedImage in image.images.single().repoDigests &&
                native.getValue("RepoDigests").jsonArray.map { it.jsonPrimitive.content }
                    .contains(image.images.single().pinnedImage))
            null
        } else {
            val pin = requireNotNull(request.baseBuildResult)
            val path = Path.of(pin.path)
            require(path.parent.parent == GenerationRuntime.BASE.resolve("qualification-client-builds") &&
                path.parent.fileName.toString().matches(Regex("qcb-base-[a-f0-9]{12}")) &&
                path == inspectedParent.resolve("verification.result.json"))
            val baseRequest=json.decodeFromString<QualificationClientBuildRequest>(actorRecord(
                inspectedParent.resolve("request.json"),65536).decodeToString(throwOnInvalidSequence=true))
            val baseReview=phaseReview(baseRequest.officialAuthority)
            require(baseRequest.schemaVersion==1 && baseRequest.phase=="BASE" &&
                baseRequest.buildId==inspectedParent.fileName.toString() &&
                baseRequest.context==reviewedContext.toString() && baseRequest.assetContext==baseRequest.context &&
                baseReview.schemaVersion==request.schemaVersion && baseReview.phase=="BASE" &&
                baseReview.acquisitionResultSha256==request.acquisitionResult.sha256 &&
                baseReview.selectionSha256==acquired.selectedSha256 &&
                reviewedOriginalContext(reviewedContext,baseReview)==context)
            val base = json.decodeFromString<QualificationClientBuildResult>(
                actor(pin, 65536).decodeToString(throwOnInvalidSequence = true))
            require(base.schemaVersion == 1 && base.phase == "BASE" &&
                base.buildId == path.parent.fileName.toString() &&
                base.imageId == image.images.single().imageId &&
                base.manifestDigest == image.images.single().selectedManifestDigest &&
                base.tag == image.images.single().reference &&
                base.localImage == "sha256:${base.imageId}" &&
                image.images.single().source == "FIRST_PARTY_LOCAL_QCLIENT_BASE" &&
                image.images.single().product == "qualification-client-base" &&
                image.images.single().pinnedImage == base.localImage &&
                image.images.single().repoDigests.isEmpty() &&
                // The optional observed RepoDigest is NOT the image-ID reference
                // used by the immutable local BASE inventory. Apps' BASE builder
                // checked a genuine native RepoDigest when it issued this result.
                (base.pinnedImage == null || base.pinnedImage ==
                    "localhost/p0v3-qualified-client-base@${base.manifestDigest}"))
            pin.sha256
        }
        val fileHashes = mapOf("assetManifestSha256" to "assets/source-manifest.json",
            "androidRepositorySha256" to "official/android-repository.xml",
            "androidLicenseSha256" to "official/android-sdk-license.txt").mapValues { (name, relative) ->
            val path = reviewedContext.resolve(relative)
            val max = if (name == "androidRepositorySha256") 64L * 1024 * 1024 else 4194304L
            require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
                Files.size(path) in 1..max)
            ReleaseLocks.sha256(Files.readAllBytes(path))
        }
        val record = QualificationOfficialPhaseReview(schemaVersion=request.schemaVersion,phase = request.phase,
            contextPath = reviewedContext.toString(), acquisitionResultSha256 = request.acquisitionResult.sha256,
            selectionSha256 = acquired.selectedSha256,
            inputInventorySha256 = request.inputInventory.sha256,
            inputInspectSha256 = request.inputInspect.sha256, baseBuildResultSha256 = baseSha,
            assetManifestSha256 = fileHashes.getValue("assetManifestSha256"),
            androidRepositorySha256 = fileHashes.getValue("androidRepositorySha256"),
            androidLicenseSha256 = fileHashes.getValue("androidLicenseSha256"),
            originalContextPath=if(request.schemaVersion==2) context.toString() else null,
            imageOnlyRecipeSha256=if(request.schemaVersion==2) QualificationImageOnlyDerivedReview.RECIPE else null)
        val bytes = json.encodeToString(record).encodeToByteArray()
        val digest = ReleaseLocks.sha256(bytes)
        val target = rootSelection.parent.resolve("$digest.review.json")
        require(!Files.exists(target, NOFOLLOW_LINKS))
        return target to bytes
    }
    fun publishOfficialPhaseReview(request: QualificationOfficialPhaseReviewRequest): ActivationInput {
        val (target,bytes)=evaluateOfficialPhaseReview(request)
        val digest=ReleaseLocks.sha256(bytes)
        FileChannel.open(target, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--"))).use { output ->
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) output.write(buffer)
            output.force(true)
        }
        // Only the NEW review record becomes readable to the unprivileged builder.
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-r--r--"))
        ReleasePrivateFiles.sync(target.parent)
        require(rootFile(target, 65536).contentEquals(bytes))
        return ActivationInput(target.toString(), digest)
    }
    private fun closureAssets(body: QualificationInputBody, key: ByteArray,
        envelopeSha256: String): Map<String, String> {
        val pins = requireNotNull(body.seafileToolPins)
        val proof = requireNotNull(body.seafileReviewedSource)
        val names = proof.binaryPackageNames.toSet()
        require(names.size == proof.binaryPackageNames.size && names.size == proof.binaryDebs.size)
        val binary = QualificationSeafileUpstreamSource.verifyDependencyBinaries(
            QualificationSeafileBinarySelection(QualificationSeafileUpstreamSelection(
                proof.inRelease, proof.sources, proof.originalTar),
                requireNotNull(proof.packagesGz), proof.binaryDebs), names)
        val reviewed = rootFile(seafileReviewer, 128)
        require(reviewed.contentEquals("${pins.producerPublicKeySha256}\n".encodeToByteArray()))
        return sortedMapOf(
            "qualification-inputs-v2" to envelopeSha256,
            "qualification-producer-key" to ReleaseLocks.sha256(key),
            "qualification-official-acquisition-result" to requireNotNull(body.officialAcquisitionResult).sha256,
            "qualification-official-final-build-result" to requireNotNull(body.officialImageBuildResult).sha256,
            "mozilla-public-roots" to body.publicRoots.sha256,
            "mozilla-public-roots-provenance" to ReleaseLocks.sha256(
                json.encodeToString(body.publicRoots.provenance).encodeToByteArray()),
            "seafile-reviewed-producer-key" to ReleaseLocks.sha256(reviewed),
            "seafile-reviewed-source-binding" to ReleaseLocks.sha256(json.encodeToString(proof).encodeToByteArray()),
            "seafile-signed-producer-closure" to pins.signedClosureSha256,
            "seafile-signed-binary-closure" to ReleaseLocks.sha256(json.encodeToString(binary).encodeToByteArray()))
    }
    /** One-use root-owned producer using the EXISTING separately reviewed signer.
     * The scoped caller supplies its already-authorized PrivateKey handle; no key is
     * generated, logged, exported or accepted from this request JSON. No envelope
     * is written until its exact final image and original dependency closure pass. */
    fun prepareEnvelope(request: QualificationPrepareEnvelopeRequest, signer: PrivateKey): ActivationInput {
        require(request.schemaVersion == 1 && UnixSystem().uid == 0L)
        val directory = Path.of(request.ownerDirectory)
        ReleasePrivateFiles.directory(directory)
        val intent = directory.resolve("qualification-inputs-v2.intent.json")
        ReleasePrivateFiles.save(intent, json.encodeToString(request).encodeToByteArray())
        val key = rootFile(trust, 4096)
        val body = request.body
        require(body.schemaVersion == 2 && body.seafileToolPins != null &&
            body.seafileReviewedSource != null && body.officialAcquisitionResult != null &&
            body.officialImageBuildResult != null &&
            body.qualificationClient.images.size == 1)
        val bodyBytes = json.encodeToString(body).encodeToByteArray()
        require(bodyBytes.size in 1..3 * 1024 * 1024)
        val signature = Signature.getInstance("Ed25519").apply {
            initSign(signer); update(bodyBytes)
        }.sign()
        val envelope = json.encodeToString(QualificationSignedInputs(body = body,
            producerKeySha256 = ReleaseLocks.sha256(key),
            signatureBase64 = Base64.getEncoder().encodeToString(signature))).encodeToByteArray()
        require(verifySigned(envelope, key).first == body)
        val assets = closureAssets(body, key, ReleaseLocks.sha256(envelope))
        val image = body.qualificationClient.images.single()
        verifyPublished(body, ActivationArtifactClosure(controllers = emptyMap(),
            images = mapOf("qualification-client" to ActivationImagePin(image.pinnedImage, image.imageId)),
            assets = assets))
        val destination = directory.resolve("qualification-inputs-v2.json")
        ReleasePrivateFiles.save(destination, envelope)
        return ActivationInput(destination.toString(), ReleaseLocks.sha256(envelope))
    }
    /** Immutable prepublication artifact closure assembled from the ACTUAL signed
     * envelope, 39+ acquired image inventory and two independently verified controller
     * distributions. The existing publish() is still the only registry publisher. */
    fun prepareClosure(request: QualificationPrepareClosureRequest): ActivationInput {
        require(request.schemaVersion == 1 && UnixSystem().uid == 0L &&
            listOf(request.platformControllerSha256, request.acceptanceControllerSha256).all(hex::matches))
        val directory = Path.of(request.ownerDirectory)
        ReleasePrivateFiles.directory(directory)
        ReleasePrivateFiles.save(directory.resolve("qualification-artifacts.intent.json"),
            json.encodeToString(request).encodeToByteArray())
        val key = rootFile(trust, 4096)
        val raw = ReleasePrivateFiles.read(Path.of(request.envelope.path), 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(raw) == request.envelope.sha256)
        val (body, _) = verifySigned(raw, key)
        val imageBytes = QualificationSuiteClosure.readPinnedDocument(request.acquiredImages, 4 * 1024 * 1024)
        val acquired = json.decodeFromString<AcquiredInventory>(imageBytes.decodeToString(throwOnInvalidSequence = true))
        val imagePins = QualificationAcquiredImages.validate(acquired, body.qualificationClient.images.single())
        PinnedBackupController.verify(request.platformControllerSha256)
        PinnedBackupController.verifyDistribution(acceptance.resolve(request.acceptanceControllerSha256),
            request.acceptanceControllerSha256, "p0-v3-acceptance")
        val staged = ownedFile(platform.resolve(request.platformControllerSha256).resolve(
            "lib/qualification-inputs-v2.json"), 0, 420, 4 * 1024 * 1024)
        require(staged.contentEquals(raw))
        val closure = ActivationArtifactClosure(controllers = mapOf("platform" to request.platformControllerSha256,
            "acceptance" to request.acceptanceControllerSha256),
            images = imagePins,
            assets = closureAssets(body, key, request.envelope.sha256))
        verifyPublished(body, closure)
        val bytes = json.encodeToString(closure).encodeToByteArray()
        val target = directory.resolve("qualification-artifacts.json")
        ReleasePrivateFiles.save(target, bytes)
        return ActivationInput(target.toString(), ReleaseLocks.sha256(bytes))
    }
    /** Shared issuer/publisher/reader gate: no candidate can be issued on a
     * signed envelope alone without the ACTUAL retained final-image build proof. */
    internal fun verifyPublished(body: QualificationInputBody, closure: ActivationArtifactClosure): String? {
        reviewedOfficial(body, closure)
        return reviewedSeafile(body, closure)
    }
    fun read(scope: QualificationControlScope): QualificationOriginalInputs {
        require(scope.schemaVersion == 1 && scope.controllerSha256.matches(hex))
        // Actual requested candidate and source suite, not installed bin/lib controller custody.
        val suite = QualificationSuiteClosure.read(scope)
        val binding = Json.parseToJsonElement(ReleasePrivateFiles.read(Path.of(scope.binding.path), 1048576)
            .also { require(ReleaseLocks.sha256(it) == scope.binding.sha256) }.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val candidate = binding.getValue("candidate").jsonObject
        val hash = candidate.getValue("artifactsSha256").jsonPrimitive.content
        require(hash.matches(hex))
        val closureBytes = rootFile(QualificationPublicationLayout.registryFile(registry, hash), 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(closureBytes) == hash)
        val closure = json.decodeFromJsonElement<ActivationArtifactClosure>(canonical(closureBytes))
        require(closure.schemaVersion == 1 && closure.controllers.keys == setOf("platform", "acceptance") &&
            closure.controllers.getValue("acceptance") == scope.controllerSha256 &&
            assets.all { it in closure.assets } && closure.images.containsKey("qualification-client"))
        val platformSha = closure.controllers.getValue("platform")
        require(platformSha.matches(hex))
        PinnedBackupController.verify(platformSha)
        PinnedBackupController.verifyDistribution(acceptance.resolve(scope.controllerSha256),
            scope.controllerSha256, "p0-v3-acceptance")
        val source = platform.resolve(platformSha).resolve("lib/qualification-inputs-v2.json")
        val envelope = ownedFile(source, 0, 420, 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(envelope) == closure.assets.getValue("qualification-inputs-v2"))
        val key = rootFile(trust, 4096)
        require(ReleaseLocks.sha256(key) == closure.assets.getValue("qualification-producer-key"))
        val (body, roots) = verifySigned(envelope, key)
        val image = body.qualificationClient.images.single()
        require(closure.images.getValue("qualification-client") == ActivationImagePin(image.pinnedImage, image.imageId) &&
            closure.assets.getValue("mozilla-public-roots") == body.publicRoots.sha256 &&
            closure.assets.getValue("mozilla-public-roots-provenance") ==
                ReleaseLocks.sha256(json.encodeToString(body.publicRoots.provenance).encodeToByteArray()))
        val reviewed = verifyPublished(body, closure)
        return QualificationOriginalInputs(closure, body.qualificationClient, roots,
            body.publicRoots.sha256, body.publicRoots.provenance, suite, body.seafileToolPins, reviewed)
    }
    /** Explicit privileged publication by the pinned Platform controller itself, not a
     * chmod assumption, helper shell, overwrite, or operator-authored closure trust claim. */
    fun publish(request: QualificationPublishArtifactsRequest): ActivationInput {
        require(request.schemaVersion == 1 && UnixSystem().uid == 0L &&
            request.closure.sha256.matches(hex) && request.acceptanceControllerSha256.matches(hex))
        val source = ReleasePrivateFiles.read(Path.of(request.closure.path), 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(source) == request.closure.sha256)
        val closure = json.decodeFromJsonElement<ActivationArtifactClosure>(canonical(source))
        require(closure.schemaVersion == 1 && closure.controllers.keys == setOf("platform", "acceptance") &&
            closure.controllers.getValue("acceptance") == request.acceptanceControllerSha256 &&
            assets.all { it in closure.assets } && "qualification-client" in closure.images)
        val platformSha = closure.controllers.getValue("platform")
        PinnedBackupController.verify(platformSha)
        PinnedBackupController.verifyDistribution(acceptance.resolve(request.acceptanceControllerSha256),
            request.acceptanceControllerSha256, "p0-v3-acceptance")
        val envelope = ownedFile(platform.resolve(platformSha).resolve("lib/qualification-inputs-v2.json"),
            0, 420, 4 * 1024 * 1024)
        val key = rootFile(trust, 4096)
        require(closure.assets.getValue("qualification-inputs-v2") == ReleaseLocks.sha256(envelope) &&
            closure.assets.getValue("qualification-producer-key") == ReleaseLocks.sha256(key))
        val (body, roots) = verifySigned(envelope, key)
        verifyPublished(body, closure)
        require(closure.images.getValue("qualification-client") == body.qualificationClient.images.single().let {
            ActivationImagePin(it.pinnedImage, it.imageId)
        } && closure.assets.getValue("mozilla-public-roots") == ReleaseLocks.sha256(roots) &&
            closure.assets.getValue("mozilla-public-roots-provenance") ==
                ReleaseLocks.sha256(json.encodeToString(body.publicRoots.provenance).encodeToByteArray()))
        val parent = registry.parent
        QualificationPublicationLayout.requireDirectory(parent, mode = null)
        if (!Files.exists(registry, NOFOLLOW_LINKS)) {
            Files.createDirectory(registry,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x")))
            ReleasePrivateFiles.sync(parent)
        }
        QualificationPublicationLayout.requireDirectory(registry, mode = 493)
        val target = QualificationPublicationLayout.registryFile(registry, request.closure.sha256)
        FileChannel.open(target, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--"))).use { channel ->
            val buffer = ByteBuffer.wrap(source); while (buffer.hasRemaining()) channel.write(buffer)
            channel.force(true)
        }
        ReleasePrivateFiles.sync(registry)
        require(rootFile(target, 4 * 1024 * 1024).contentEquals(source))
        return ActivationInput(target.toString(), request.closure.sha256)
    }
    fun stageRoots(case: Path, inputs: QualificationOriginalInputs): ActivationInput {
        ReleasePrivateFiles.directory(case)
        require(inputs.roots.size in 1..1048576 && ReleaseLocks.sha256(inputs.roots) == inputs.rootsSha256)
        val destination = case.resolve("controller-mozilla-roots.pem")
        ReleasePrivateFiles.save(destination, inputs.roots)
        return ActivationInput(destination.toString(), inputs.rootsSha256)
    }
    fun stage(request: QualificationStageInputsRequest): Path {
        require(request.schemaVersion == 1 && request.envelope.sha256.matches(hex))
        val source = Path.of(request.envelope.path)
        val bytes = ReleasePrivateFiles.read(source, 4 * 1024 * 1024)
        require(ReleaseLocks.sha256(bytes) == request.envelope.sha256)
        require(canonical(bytes).keys == setOf("schemaVersion", "body", "producerKeySha256", "signatureBase64")) {
            "An unsigned review body cannot enter the controller distribution"
        }
        verifySigned(bytes, rootFile(trust, 4096))
        val target = Path.of(request.controllerStage)
        val before = QualificationControllerStage.inspect(target, QualificationControllerStage.PLATFORM)
        return QualificationControllerStage.stageVerifiedEnvelope(target, before, bytes)
    }
}
