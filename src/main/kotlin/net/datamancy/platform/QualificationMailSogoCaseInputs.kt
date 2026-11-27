package net.datamancy.platform

import java.io.ByteArrayInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.*

/** Only C1 supplies verified phase roots, closed-case identities and retained owner quiescence.
 * This producer never accepts an original oracle, credential, CID or stop assertion from a context map. */
internal object QualificationMailSogoCaseInputs {
    private val json = Json { encodeDefaults = true; ignoreUnknownKeys = false }
    private val hex = Regex("[a-f0-9]{64}")
    private const val mailKey = "mailserver--workflow--headless--native"
    private const val sogoKey = "sogo--workflow--headless--native"

    internal data class OriginalCase(val dir: Path, val oracle: ActivationInput, val observation: ActivationInput,
        val intent: JsonObject, val result: JsonObject)

    private fun read(path: Path, max: Int = 1048576): ByteArray = ReleasePrivateFiles.read(path, max)
    private fun pin(path: Path, max: Int = 1048576): ActivationInput =
        ActivationInput(path.toString(), ReleaseLocks.sha256(read(path, max)))
    private fun text(value: JsonObject, key: String) = value.getValue(key).jsonPrimitive.content
    private fun proofs(dir: Path): Path = dir.resolve("owner-proofs").also { ReleasePrivateFiles.directory(it) }
    private fun put(dir: Path, name: String, data: ByteArray): ActivationInput =
        proofs(dir).resolve(name).let { path -> ReleasePrivateFiles.save(path, data); pin(path) }
    private fun path(pin: ActivationInput, mode: QualificationExecutionMode): JsonPrimitive =
        JsonPrimitive(if (mode == QualificationExecutionMode.QCLIENT_RUNNER)
            "/case/owner-proofs/${Path.of(pin.path).fileName}" else pin.path)

    /** root comes from the verified phase-result artifactRoot, never a caller parent traversal. */
    fun completed(root: Path, key: String, binding: JsonObject): OriginalCase {
        require(key in setOf(mailKey, sogoKey) && root.isAbsolute && root.normalize() == root)
        val dir = root.resolve(key)
        ReleasePrivateFiles.directory(dir)
        val intent = json.parseToJsonElement(read(dir.resolve("intent.json"), 65536).decodeToString()).jsonObject
        val result = json.parseToJsonElement(read(dir.resolve("result.json")).decodeToString()).jsonObject
        val observation = pin(dir.resolve("native-result.json"))
        val observed = json.parseToJsonElement(read(Path.of(observation.path)).decodeToString()).jsonObject
        val oracle = pin(dir.resolve("oracle.json"))
        require(observed.getValue("schemaVersion").jsonPrimitive.int == 2 &&
            text(observed, "serviceId") == key.substringBefore("--") &&
            text(observed, "surface") == "HEADLESS" && text(observed, "variant") == "NATIVE" &&
            text(observed, "phase") == text(binding, "phase") &&
            text(observed, "generationId") == text(binding, "generationId") &&
            text(intent, "serviceId") == key.substringBefore("--") &&
            text(intent, "journey") == "workflow" && text(intent, "surface") == "HEADLESS" &&
            text(intent, "variant") == "NATIVE" && intent.getValue("binding") == binding &&
            result.getValue("invocation") == intent && result.getValue("passed").jsonPrimitive.boolean &&
            result.getValue("finished").jsonPrimitive.boolean && result.getValue("exitCode").jsonPrimitive.int == 0 &&
            text(result, "observationSha256") == observation.sha256 &&
            text(result.getValue("artifactHashes").jsonObject, "oracle.json") == oracle.sha256 &&
            text(observed, "invocationId") == text(intent, "invocationId") &&
            text(observed.getValue("artifacts").jsonObject, "oracle.json") == oracle.sha256) {
            "No completed bound native producer"
        }
        return OriginalCase(dir, oracle, observation, intent, result)
    }

    /** The native writers save compact original bytes without LF. The qualified runner
     * saves that same oracle with exactly one LF; its result/observation hashes pin
     * those public bytes. Recheck the pin at use time and never normalize either file. */
    private fun originalWire(source: OriginalCase, privateBytes: ByteArray): ByteArray {
        val publicBytes = read(Path.of(source.oracle.path))
        require(privateBytes.isNotEmpty() && publicBytes.size == privateBytes.size + 1 &&
            publicBytes.last() == '\n'.code.toByte() &&
            publicBytes.copyOfRange(0, privateBytes.size).contentEquals(privateBytes) &&
            ReleaseLocks.sha256(publicBytes) == source.oracle.sha256) {
            "Original native oracle does not match the pinned qualified-runner wire bytes"
        }
        return publicBytes
    }

    /** An empty owner-only output for the single real SMTP write, never source-supplied bytes. */
    fun mailInstall(dir: Path): Map<String, JsonElement> {
        val file = proofs(dir).resolve("mail-original-oracle.json")
        require(!Files.exists(file))
        return mapOf("originalMailOracleFile" to JsonPrimitive(file.toString()))
    }

    fun mailRestore(dir: Path, source: OriginalCase): Map<String, JsonElement> {
        require(source.dir.fileName.toString() == mailKey)
        val original = read(source.dir.resolve("owner-proofs/mail-original-oracle.json"))
        originalWire(source, original)
        return mapOf("originalMailOracleFile" to JsonPrimitive(
            put(dir, "mail-original-oracle.json", original).path))
    }

    fun sogoInstall(dir: Path, attachment: ByteArray = ByteArray(4096).also(SecureRandom()::nextBytes)):
        Map<String, JsonElement> {
        require(attachment.size == 4096)
        val owner = proofs(dir)
        val oracle = owner.resolve("sogo-original-oracle.json")
        val browser = owner.resolve("sogo-original-browser-proof.json")
        require(!Files.exists(oracle) && !Files.exists(browser))
        val file = put(dir, "sogo-original-attachment.bin", attachment)
        return mapOf("originalSogoOracleFile" to JsonPrimitive("/case/owner-proofs/${oracle.fileName}"),
            "originalSogoBrowserProofFile" to JsonPrimitive("/case/owner-proofs/${browser.fileName}"),
            "originalMailAttachmentFile" to path(file, QualificationExecutionMode.QCLIENT_RUNNER),
            "originalMailAttachmentSha256" to JsonPrimitive(file.sha256))
    }

    /** A completed native INSTALL case is the only source for the WEB and restored sessions. */
    fun sogoFromNative(dir: Path, original: OriginalCase): Map<String, JsonElement> {
        require(original.dir.fileName.toString() == sogoKey &&
            text(original.intent.getValue("binding").jsonObject, "phase") == "INSTALL")
        val owner = original.dir.resolve("owner-proofs")
        val oracleBytes = read(owner.resolve("sogo-original-oracle.json"))
        originalWire(original, oracleBytes)
        val oracle = json.parseToJsonElement(oracleBytes.decodeToString()).jsonObject
        val browserBytes = read(owner.resolve("sogo-original-browser-proof.json"))
        val browser = json.parseToJsonElement(browserBytes.decodeToString()).jsonObject
        val attachment = read(owner.resolve("sogo-original-attachment.bin"))
        val attachmentSha = ReleaseLocks.sha256(attachment)
        require(text(browser, "phase") == "INSTALL" &&
            text(browser, "nonce") == text(oracle, "nonce") &&
            text(browser, "draftIdSha256") == text(oracle, "browserDraftIdSha256") &&
            ReleaseLocks.sha256(text(browser, "draftId").encodeToByteArray()) ==
                text(browser, "draftIdSha256") &&
            text(browser, "originalAttachmentSha256") == attachmentSha &&
            text(oracle, "originalAttachmentSha256") == attachmentSha &&
            text(original.result.getValue("artifactHashes").jsonObject,
                "sogo-original-attachment.bin") == attachmentSha) { "Original SOGo UI proof/attachment changed" }
        val copy = put(dir, "sogo-original-oracle.json", oracleBytes)
        val proof = put(dir, "sogo-original-browser-proof.json", browserBytes)
        val media = put(dir, "sogo-original-attachment.bin", attachment)
        return mapOf("originalSogoOracleFile" to path(copy, QualificationExecutionMode.QCLIENT_RUNNER),
            "originalSogoBrowserProofFile" to path(proof, QualificationExecutionMode.QCLIENT_RUNNER),
            "originalMailAttachmentFile" to path(media, QualificationExecutionMode.QCLIENT_RUNNER),
            "originalMailAttachmentSha256" to JsonPrimitive(media.sha256))
    }

    /** Same selected native CID must be stopped after the owner's durable quiescence ACK. */
    fun stopped(dir: Path, original: OriginalCase, held: RestoredOwnerScope,
        inspected: JsonObject): Map<String, JsonElement> {
        val oracle = json.parseToJsonElement(read(Path.of(original.oracle.path)).decodeToString()).jsonObject
        val mail = original.dir.fileName.toString() == mailKey
        require(mail || original.dir.fileName.toString() == sogoKey)
        val source = held.source; val target = held.target
        val process = if (mail) "mail" else "groupware"
        val cid = text(oracle, if (mail) "mailContainerId" else "groupwareContainerId")
        val spec = held.sourcePin.spec
        val quiescence = read(Path.of(held.quiescence.path))
        require(ReleaseLocks.sha256(quiescence) == held.quiescence.sha256 &&
            json.decodeFromString<ListenerBridgeQuiesceResult>(quiescence.decodeToString()) == held.listener &&
            held.listener.sourceGeneration == source.id && held.listener.targetGeneration == target.id &&
            held.listener.sourceStoppedProofSha256.matches(hex) &&
            source.id != target.id && spec.name == "${source.id}-v2" &&
            text(oracle, "sourceGenerationId") == source.id &&
            text(oracle, "sourceDeployment") == spec.name &&
            text(oracle, "sourceRecipeSha256") == held.sourcePin.manifestSha256 &&
            cid.matches(hex) && spec.processes.any { it.id == process && !it.oneShot }) {
            "Owner quiescence does not cover original native source"
        }
        requireStoppedCid(inspected, cid, spec.name, process, held.sourcePin.runtimeFingerprint)
        val receipt = buildJsonObject {
            put("sourceGenerationId", source.id); put("targetGenerationId", target.id)
            put("sourceDeployment", spec.name); put("sourceRecipeSha256", held.sourcePin.manifestSha256)
            put(if (mail) "mailContainerId" else "groupwareContainerId", cid)
            put("sourceStoppedProofSha256", held.listener.sourceStoppedProofSha256)
        }
        val isolation = put(dir, if (mail) "mail-source-isolation.json" else "sogo-source-isolation.json",
            json.encodeToString(JsonObject.serializer(), receipt).encodeToByteArray())
        if (mail) return mapOf("sourceIsolationReceiptFile" to JsonPrimitive(isolation.path))
        val stopped = buildJsonObject {
            for ((key, value) in receipt) if (key != "targetGenerationId") put(key, value)
            put("state", "STOPPED"); put("pid", 0)
        }
        val native = put(dir, "sogo-source-stopped.json",
            json.encodeToString(JsonObject.serializer(), stopped).encodeToByteArray())
        return mapOf("sourceIsolationReceiptFile" to path(isolation, QualificationExecutionMode.QCLIENT_RUNNER),
            "sourceStoppedNativeReceiptFile" to path(native, QualificationExecutionMode.QCLIENT_RUNNER),
            "sourceStoppedNativeReceiptSha256" to JsonPrimitive(native.sha256))
    }

    /** Pure guard also exercised by source fixtures; this never fabricates an inspect result. */
    fun requireStoppedCid(inspected: JsonObject, cid: String, deployment: String,
        process: String, fingerprint: String) {
        require(cid.matches(hex) && fingerprint.matches(hex) && process in setOf("mail", "groupware"))
        val labels = inspected.getValue("Config").jsonObject.getValue("Labels").jsonObject
        val state = inspected.getValue("State").jsonObject
        require(text(inspected, "Id") == cid &&
            text(inspected, "Name").removePrefix("/") == "p0v3-live-$deployment-$process" &&
            text(labels, "io.p0v3.private-deployment") == deployment &&
            text(labels, "io.p0v3.runtime-fingerprint") == fingerprint &&
            !state.getValue("Running").jsonPrimitive.boolean && state.getValue("Pid").jsonPrimitive.int == 0) {
            "Original source CID was replaced or is still running"
        }
    }

    fun inspectOriginal(source: OriginalCase, held: RestoredOwnerScope): JsonObject {
        val original = json.parseToJsonElement(read(Path.of(source.oracle.path)).decodeToString()).jsonObject
        val process = if (source.dir.fileName.toString() == mailKey) "mail" else "groupware"
        val cid = text(original, if (process == "mail") "mailContainerId" else "groupwareContainerId")
        require(cid.matches(hex) && held.sourcePin.spec.processes.any { it.id == process && !it.oneShot })
        val command = PrivateRootfulCommands(30, held.sourcePin.spec.store).run(
            listOf("inspect", "--type", "container", "p0v3-live-${held.sourcePin.spec.name}-$process"))
        require(command.exitCode == 0 && command.output.length in 1..1048576)
        return json.parseToJsonElement(command.output).jsonArray.single().jsonObject
    }

    /** Independently rehandshake with selected CID/CA and derive SPKI from its peer public key. */
    fun servedSpki(issuer: CanonicalCaddyServedLeafReadback, leafPin: ActivationInput,
        ca: ActivationInput, host: String = "groupware.datamancy.net"): String {
        require(host == "groupware.datamancy.net" && issuer.verify(host) == leafPin)
        val record = json.decodeFromString<CaddyServedLeafReadback>(read(Path.of(leafPin.path),8192).decodeToString())
        val caBytes = read(Path.of(ca.path),65536)
        require(ReleaseLocks.sha256(caBytes) == ca.sha256 && record.caSha256 == ca.sha256 &&
            record.hostname == host && record.product == "sogo" && record.privateNetwork == "ingress-control")
        val caCert = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(caBytes)) as X509Certificate
        caCert.checkValidity()
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null, null); setCertificateEntry("original-sogo-ca", caCert)
        }
        val manager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val tls = SSLContext.getInstance("TLS").apply { init(null, manager.trustManagers, null) }
        val uri = java.net.URI(issuer.verifiedPrivateEndpoint(host))
        val peer = Socket().use { raw ->
            raw.connect(InetSocketAddress(uri.host, uri.port), 8000)
            (tls.socketFactory.createSocket(raw, host, 443, true) as SSLSocket).use {
                it.soTimeout = 8000
                it.sslParameters = SSLParameters().apply {
                    serverNames = listOf(SNIHostName(host)); endpointIdentificationAlgorithm = "HTTPS"
                }
                it.startHandshake()
                it.session.peerCertificates.first() as X509Certificate
            }
        }
        require(ReleaseLocks.sha256(peer.encoded) == record.servedLeafDerSha256 &&
            peer.subjectAlternativeNames.orEmpty().any { it[0] == 2 && it[1] == host })
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(peer.publicKey.encoded))
    }
}
