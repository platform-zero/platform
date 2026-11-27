package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString

/** Cross-reader bytes, emitted by the owner from verified graph/run authority. No socket
 * or directory is created by this pure projection. Control BEGIN still owns connection. */
@Serializable internal data class PortableAcceptanceProjection(val schemaVersion: Int = 1,
    val siteId: String, val generation: String, val candidateSha256: String, val controllerSha256: String,
    val suiteSha256: String, val sitePolicySha256: String, val privateDomain: String, val issuer: String,
    val hosts: Map<String,String>, val controlSocket: String, val evidenceRoot: String)

@Serializable internal data class PortableOfflineReport(val scope: String = "portable-installed-offline-plan-no-native-ack",
    val binding: PortableRunBinding, val assemblySha256: String, val inventorySha256: String,
    val daemons: Int, val initializers: Int, val routes: List<SiteRouteOwner>,
    val ownership: SiteOwnership, val caddySourceSha256: String,
    val units: Map<String,String>, val acceptance: PortableAcceptanceProjection, val acceptancePin: ActivationInput)

internal object PortableInstallOfflineGate {
    fun detached(root: Path, generation: String): PortableInstallContext {
        val exact = PortableInstallContract.absolute(root.toString())
        ReleasePrivateFiles.directory(exact)
        return PortableInstallContract.detached(ReleasePrivateFiles.read(exact.resolve("policy.json"),65536),
            ReleasePrivateFiles.read(exact.resolve("bootstrap.json"),65536),generation,exact)
    }
    fun acceptance(context: PortableInstallContext, input: PortableReleaseInputs): PortableAcceptanceProjection {
        input.requireContext(context)
        val routes = PortablePrivateRoutes.from(context)
        val socket = PortableInstallContract.socket(context.runRoot.resolve(context.member).resolve("owner.sock").toString())
        return PortableAcceptanceProjection(siteId = context.policy.siteId,generation = context.generation,
            candidateSha256 = context.candidateSha256,controllerSha256 = input.controllerSha256,suiteSha256 = input.suiteSha256,
            sitePolicySha256 = context.bootstrap.sitePolicySha256,privateDomain = context.policy.privateDomain,issuer = routes.issuer,
            hosts = routes.hosts,controlSocket = socket.toString(),evidenceRoot = context.generationRoot.resolve("qualification-evidence").toString())
    }
    fun acceptancePath(context: PortableInstallContext): Path = context.sourceRoot.resolve("portable-site.json")

    fun issueAcceptanceSource(context: PortableInstallContext, input: PortableReleaseInputs): ActivationInput {
        val path = acceptancePath(context)
        val bytes = PortableInstallContract.canonical(PortableInstallContract.json.encodeToJsonElement(
            PortableAcceptanceProjection.serializer(),acceptance(context,input)))
        return ReleasePrivateFiles.locked(context.sourceRoot) {
            ReleasePrivateFiles.save(path,bytes)
            ActivationInput(path.toString(),ReleaseLocks.sha256(bytes)).also { requireAcceptancePin(context,input,it) }
        }
    }

    fun requireAcceptancePin(context: PortableInstallContext, input: PortableReleaseInputs, pin: ActivationInput) {
        val bytes = PortableInstallSource.readPin(acceptancePath(context),pin,65536)
        val actual = PortableInstallContract.json.decodeFromString<PortableAcceptanceProjection>(
            bytes.decodeToString(throwOnInvalidSequence = true))
        require(actual == acceptance(context,input)) { "Foreign portable Acceptance owner projection" }
    }

    fun inspect(context: PortableInstallContext): PortableOfflineReport {
        val input = PortableReleaseInputs.open(context)
        val source = acceptancePath(context)
        val acceptancePin = ActivationInput(source.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(source,65536)))
        requireAcceptancePin(context,input,acceptancePin)
        val plan = PortableInstallSource.assemble(context)
        val compiled = CanonicalTopology.compile(plan)
        val routes = PortablePrivateRoutes.from(context)
        val spec = plan.specs.single()
        val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
        val approved = routes.hosts.values.toSet()
        val graphRoutes = CanonicalGraphCaddyfile.siteRoutes(manifest,spec,routes)
        val ownership = CanonicalTopology.ownership(compiled,context.policy.siteId,graphRoutes,approved)
        SiteOwnerships.bind(plan,ownership,approved)
        val rendered = RuntimeQuadlets.render(spec,PortableHostRuntime.from(context))
        val caddy = CanonicalGraphCaddyfile.render(manifest,spec,routes = routes)
        require(spec.ingress == null && spec.nativeIngress == null && spec.processes.count { !it.oneShot } ==
            CanonicalSharedYamlGraph.PRINCIPAL_INSTALL_DAEMONS && spec.processes.size == CanonicalSharedYamlGraph.PRINCIPAL_INSTALL_PROCESSES)
        require(approved.all { it in caddy } && "auth.datamancy.net" !in caddy.takeIf { routes.domain != "datamancy.net" }.orEmpty()) {
            "Offline Caddy render lost a selected private host or retained a foreign issuer"
        }
        val units = rendered.files.mapValues { (_,value) -> ReleaseLocks.sha256(value.encodeToByteArray()) }.toSortedMap()
        return PortableOfflineReport(binding = context.binding,assemblySha256 = SiteOwnerships.assemblyDigest(plan),
            inventorySha256 = input.inventorySha256, daemons = spec.processes.count { !it.oneShot },
            initializers = spec.processes.count { it.oneShot },routes = graphRoutes,ownership = ownership,
            caddySourceSha256 = ReleaseLocks.sha256(caddy.encodeToByteArray()),units = units,
            acceptance = acceptance(context,input), acceptancePin = acceptancePin)
    }
}
