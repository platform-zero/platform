package net.datamancy.platform

import java.net.InetAddress
import java.net.ProxySelector
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Bounded, non-sensitive terminal HTTP probe detail for a failed original start. */
internal class QuadletReadinessTimeout(val lastProbe: String) :
    IllegalStateException("Quadlet daemon readiness timed out; keep generation fenced")

/** Controller-side native barrier; systemd dependencies alone never imply readiness. */
internal object RuntimeQuadletReadiness {
    // Sails/Planka serves HTTP/1.1 and may close an h2c upgrade request without
    // a response. Do not treat a Python/curl 200 as proof that Java's default
    // HTTP/2-upgrade transport can complete the owned controller's probe.
    private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
        .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build()
    private val direct = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
        .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
        .proxy(ProxySelector.of(null)).build()

    fun waitForPortable(host: PortableHostRuntime, spec: PrivateDeploymentSpec, process: RuntimeProcess,
        launch: QuadletLaunchResult, fingerprint: String, durationSeconds: Long = 90): RuntimeStatus {
        host.requireOwner()
        host.requireMember(spec)
        host.requireOwnerLocks()
        requireOriginalPortableLaunch(host, spec, process, launch, fingerprint)
        val read = spec.store.readbackCommands(host, 15)
        val commands = RuntimeCommands { args ->
            if (args == listOf("exec", launch.containerId) + process.readiness && process.readiness.isNotEmpty())
                spec.store.selectedCommand(host, args).run(15, 65536)
            else read.run(args)
        }
        return waitForBound(spec, process, launch.containerId, commands, { Thread.sleep(500) }, durationSeconds,
            fingerprint).also { host.requireOwnerLocks() }
    }

    fun waitFor(spec: PrivateDeploymentSpec, process: RuntimeProcess,
        expectedCid: String? = null,
        commands: RuntimeCommands = PrivateRootfulCommands(15, spec.store),
        pause: () -> Unit = { Thread.sleep(500) },
        durationSeconds: Long = 90): RuntimeStatus {
        require(spec.fragmentBinding?.portable == null)
        return waitForBound(spec, process, expectedCid, commands, pause, durationSeconds, null)
    }

    private fun waitForBound(spec: PrivateDeploymentSpec, process: RuntimeProcess, expectedCid: String?,
        commands: RuntimeCommands, pause: () -> Unit, durationSeconds: Long, fingerprint: String?): RuntimeStatus {
        require(process in spec.processes && !process.oneShot && durationSeconds in 1..300 &&
            (expectedCid == null || expectedCid.matches(Regex("[a-f0-9]{64}"))))
        val name = "p0v3-live-${spec.name}-${process.id}"
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(durationSeconds)
        var lastProbe = "not-attempted"
        fun inspect(): kotlinx.serialization.json.JsonObject {
            val inspected = commands.run(listOf("container", "inspect", name))
            require(inspected.exitCode == 0 && inspected.output.toByteArray().size in 1..65536)
            val item = Json.parseToJsonElement(inspected.output).jsonArray.single().jsonObject
            val labels = item.getValue("Config").jsonObject.getValue("Labels").jsonObject
            val state = item.getValue("State").jsonObject
            require((expectedCid == null || item.getValue("Id").jsonPrimitive.content == expectedCid) &&
                item.getValue("Name").jsonPrimitive.content == name &&
                item.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == process.imageId &&
                labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
                (fingerprint == null || labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == fingerprint &&
                    item.getValue("Config").jsonObject.getValue("Image").jsonPrimitive.content == process.image) &&
                state.getValue("Status").jsonPrimitive.content == "running" &&
                state.getValue("Running").jsonPrimitive.content == "true") {
                "Quadlet daemon exited or changed during readiness"
            }
            return item
        }
        fun address(item: kotlinx.serialization.json.JsonObject) = item.getValue("NetworkSettings").jsonObject
            .getValue("Networks").jsonObject.getValue("p0v3-live-${spec.name}-${process.networks.first()}")
            .jsonObject.getValue("IPAddress").jsonPrimitive.content
        fun pid(item: kotlinx.serialization.json.JsonObject) =
            item.getValue("State").jsonObject.getValue("Pid").jsonPrimitive.content.toLong().also { require(it > 1) }
        do {
            val item = inspect()
            val originalPid = if (fingerprint == null) null else pid(item)
            val ready = if (process.readinessHttpPort != null) {
                val ip = address(item)
                require(if (fingerprint == null) runCatching { InetAddress.getByName(ip).isSiteLocalAddress }.getOrDefault(false)
                    else privateIpv4(ip)) {
                    "No exact private Quadlet readiness address"
                }
                val url = URI("http", null, ip, process.readinessHttpPort, process.readinessHttpPath, null, null)
                runCatching { (if (fingerprint == null) client else direct).send(
                    HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(3)).GET().build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode() }.fold(
                    onSuccess = { status -> lastProbe = "http-status-$status"; status == 200 },
                    onFailure = { failure ->
                        // Never serialize exception text: it can include an address or
                        // transport configuration. The class is enough to diagnose the
                        // original failed readiness without leaking credentials.
                        var terminal: Throwable = failure
                        repeat(4) { terminal = terminal.cause ?: terminal }
                        lastProbe = "http-exception-${failure.javaClass.simpleName}-${terminal.javaClass.simpleName}"
                        false
                    })
            } else {
                require(process.readiness.isNotEmpty())
                commands.run(listOf("exec", if (fingerprint == null) name else requireNotNull(expectedCid)) + process.readiness).also {
                    lastProbe = "exec-exit-${it.exitCode}"
                }.exitCode == 0
            }
            if (ready) {
                // A response from a reused address is not a readiness ACK for the old CID.
                if (fingerprint != null) {
                    val fresh = inspect()
                    require(pid(fresh) == originalPid && (process.readinessHttpPort == null || address(fresh) == address(item))) {
                        "Original container changed during readiness"
                    }
                }
                return RuntimeStatus(process.id, "running", null)
            }
            if (System.nanoTime() < deadline) pause()
        } while (System.nanoTime() < deadline)
        throw QuadletReadinessTimeout(lastProbe)
    }

    internal fun privateIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4 || parts.any { !it.matches(Regex("0|[1-9][0-9]{0,2}")) }) return false
        val octets = parts.map(String::toInt)
        return octets.all { it in 0..255 } && (octets[0] == 10 || octets[0] == 172 && octets[1] in 16..31 ||
            octets[0] == 192 && octets[1] == 168)
    }
}
