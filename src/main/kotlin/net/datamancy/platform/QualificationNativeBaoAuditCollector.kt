package net.datamancy.platform

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Retained owner only. Never gives a runner volume access or emits native audit payloads. */
internal object QualificationNativeBaoAuditCollector {
    private val json = GenerationBaoInfrastructure.json
    private val hash = Regex("[a-f0-9]{64}")
    private const val outputLimit = 8192

    fun collect(owner: QualificationNativeBaoCaseInputs.OwnerInput, sealed: GenerationPin, startFile: Path,
        startSha256: String, requests: Map<String, Triple<String, String, String?>>): ByteArray {
        GenerationBaoInfrastructure.requireMember(sealed, owner.phase, NativeBaoPrincipalCandidate.RECIPE)
        require(owner.runtimeFingerprint == sealed.runtimeFingerprint && sealed.spec.name == "${owner.generation}-v2" &&
            startFile == GenerationRuntime.BASE.resolve(owner.generation)
                .resolve("quadlet-member-${sealed.spec.name}-bao.result.json"))
        fun currentStart() = ReleasePrivateFiles.read(startFile, 8192).let { bytes ->
            require(ReleaseLocks.sha256(bytes) == startSha256)
            json.decodeFromString<QuadletMemberStart>(bytes.decodeToString(throwOnInvalidSequence = true))
        }
        val start = currentStart()
        val currentStartMillis = Files.getLastModifiedTime(startFile, NOFOLLOW_LINKS).toMillis()
        require(start.schemaVersion == 1 && start.bundleSha256 == owner.bundleSha256 && start.member == sealed.spec.name &&
            start.process == "bao" && start.status.id == "bao" && start.status.state == "running" &&
            start.status.exitCode == null && hash.matches(start.installedAuditSha256) && hash.matches(start.containerId))
        val bao = sealed.spec.processes.single { it.id == "bao" }
        val volume = sealed.spec.volumes.single { it.id == bao.volumes.single { mount -> mount.target == "/bao/data" }.volume }
        require(bao.userId == volume.userId)
        val config = ReleasePrivateFiles.read(PrivateDeployment.BASE.resolve(sealed.spec.name).resolve("bao.hcl"), 65536)
        require(ReleaseLocks.sha256(config) == sealed.inputHashes.getValue("bao.hcl") &&
            config.decodeToString(throwOnInvalidSequence = true).let {
                it.count { char -> char == '\u0000' } == 0 && it.contains(PRIVATE_DEVICE) &&
                    it.lineSequence().count { line -> line.trimStart().startsWith("audit ") } == 1
            }) { "Exact sealed non-raw Bao file device required" }
        val volumeName = "p0v3-live-${sealed.spec.name}-volume-${volume.id}"
        val directory = Path.of(sealed.spec.store.graph, "volumes", volumeName, "_data")
        fun selectedAddress(): String {
            // Inspect only nonsecret fields. Do not write the complete container inspect (env) to command scratch.
            val observed = PrivateRootfulCommands(15, sealed.spec.store).run(listOf("container", "inspect", "--format",
                "[{{json .Id}},{{json .Name}},{{json .Image}},{{json .State.Running}},{{json .Mounts}},{{json .NetworkSettings.Networks}}]",
                start.containerId))
            require(observed.exitCode == 0 && observed.output.length in 2..65536)
            val fields = json.parseToJsonElement(observed.output).jsonArray
            val member = "p0v3-live-${sealed.spec.name}"
            require(fields.size == 6 && fields[0] == JsonPrimitive(start.containerId) && fields[1] == JsonPrimitive("$member-bao") &&
                fields[2].jsonPrimitive.content.removePrefix("sha256:") == bao.imageId && fields[3] == JsonPrimitive(true))
            val mount = fields[4].jsonArray.map { it.jsonObject }.single { it["Destination"] == JsonPrimitive("/bao/data") }
            require(mount["Type"] == JsonPrimitive("volume") && mount["Name"] == JsonPrimitive(volumeName) &&
                mount["Source"] == JsonPrimitive(directory.toString()) && mount["RW"] == JsonPrimitive(true)) {
                "Selected Bao CID is not mounted on its exact original/target audit volume"
            }
            val networks = fields[5].jsonObject
            require(networks.keys == bao.networks.map { "$member-$it" }.toSet())
            return networks.getValue("$member-bao-web").jsonObject.getValue("IPAddress").jsonPrimitive.content.also {
                require(it.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
                    InetAddress.getByName(it).let { ip -> ip.hostAddress == it && ip.isSiteLocalAddress })
            }
        }
        val address = selectedAddress()
        verifyTls(owner, address)
        val rows = invokeSource(directory, volume.userId, requests, currentStartMillis, privileged = true)
        require(currentStart() == start && Files.getLastModifiedTime(startFile, NOFOLLOW_LINKS).toMillis() == currentStartMillis &&
            selectedAddress() == address)
        return rows
    }

    private val PRIVATE_DEVICE = """
        audit "file" "private" {
          options {
            file_path = "/bao/data/audit.log"
            log_raw = "false"
          }
        }
    """.trimIndent()

    private fun verifyTls(owner: QualificationNativeBaoCaseInputs.OwnerInput, address: String) {
        val issuer = CertificateFactory.getInstance("X.509").generateCertificates(owner.ca.inputStream()).single()
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("bao", issuer) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val tls = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
        Socket().use { tcp ->
            tcp.connect(InetSocketAddress(address, 8200), 3000)
            tcp.soTimeout = 3000
            (tls.socketFactory.createSocket(tcp, "bao", 8200, true) as SSLSocket).use { socket ->
                socket.sslParameters = socket.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                    serverNames = listOf(SNIHostName("bao"))
                }
                socket.startHandshake()
                require(ReleaseLocks.sha256(socket.session.peerCertificates.first().encoded) == owner.leafSha256)
            }
        }
    }

    /** Both the live owner and fixture tests use the same bounded file reader. */
    internal fun invokeSource(directory: Path, uid: Int, requests: Map<String, Triple<String, String, String?>>,
        notBeforeMillis: Long, privileged: Boolean = false): ByteArray {
        val script = requireNotNull(javaClass.getResourceAsStream("/runtime/qualification-native-bao-audit-source.py"))
            .bufferedReader().use { it.readText() }
        val prefix = if (privileged) listOf("/usr/bin/sudo", "-n") else emptyList()
        val process = ProcessBuilder(prefix + listOf("/usr/bin/timeout", "--kill-after=1s", "15s", "/usr/bin/python3",
            "-ISB", "-c", script, directory.toString(), uid.toString())).redirectError(ProcessBuilder.Redirect.DISCARD)
            .apply { environment().clear(); environment()["PATH"] = "/usr/bin:/bin" }.start()
        try {
            val query = buildJsonObject {
                put("notBeforeMillis", notBeforeMillis)
                put("requests", JsonObject(requests.mapValues { (_, scope) ->
                    JsonArray(listOf(JsonPrimitive(scope.first), JsonPrimitive(scope.second), scope.third?.let(::JsonPrimitive) ?: JsonNull))
                }))
            }
            process.outputStream.use { it.write(json.encodeToString(query).encodeToByteArray()) }
            val result = process.inputStream.use { it.readNBytes(outputLimit + 1) }
            require(process.waitFor(17, TimeUnit.SECONDS) && process.exitValue() == 0 && result.size in 1..outputLimit) {
                "Exact private Bao audit source refused or missing native requests"
            }
            return result
        } finally { if (process.isAlive) process.destroyForcibly().waitFor() }
    }
}
