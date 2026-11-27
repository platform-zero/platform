package net.datamancy.platform

import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path

/** A fresh private namespace projected from the selected packaged graph, never an input URL list.
 * Route roles are the graph's canonical DNS stems; multiple labels for one host keep one role.
 * Internal container authorities (keycloak, bao, database and backend aliases) are not roles. */
internal class PortablePrivateRoutes private constructor(
    internal val context: PortableInstallContext,
    private val definition: CanonicalSharedManifest,
    val hosts: Map<String, String>
) {
    val domain: String get() = context.policy.privateDomain
    val issuer: String get() = origin("auth") + "/realms/p0v3"
    val operatorCallback: String get() = origin("onboarding") + OPERATOR_CALLBACK_PATH
    val managedControlDirectory: Path get() = context.generationRoot.resolve("managed/control/run")

    fun host(role: String): String = requireNotNull(hosts[role]) { "Unknown private graph route role" }
    fun origin(role: String): String = "https://${host(role)}"
    fun encodedUrl(url: String): String = URLEncoder.encode(url, UTF_8)
    fun requireIssuer(value: String) { require(value == issuer) { "Foreign private issuer" } }

    /** Only convert names already selected by the canonical graph. */
    fun graphHost(original: String): String = host(role(original))

    fun requireSelected(manifest: CanonicalSharedManifest) {
        require(manifest == definition) { "Portable route scope differs from the packaged principal graph" }
    }

    fun requireSelected(manifest: CanonicalSharedManifest, spec: PrivateDeploymentSpec) {
        requireSelected(manifest)
        val binding = requireNotNull(spec.fragmentBinding)
        require(spec.name == context.member && binding.recipe == NativeBaoPrincipalCandidate.RECIPE &&
            binding.portable == context.binding)
        require(CanonicalSharedYamlGraph.principalBaoManifest(binding) == definition)
    }

    companion object {
        const val OPERATOR_CALLBACK_PATH = "/identity/operator/callback"
        private const val ORIGINAL_SUFFIX = ".datamancy.net"
        private val dnsLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

        private fun role(host: String): String = when {
            host == "datamancy.net" -> "apex"
            host.endsWith(ORIGINAL_SUFFIX) -> host.removeSuffix(ORIGINAL_SUFFIX).also {
                require(it != "apex" && it.split('.').all(dnsLabel::matches))
            }
            else -> error("Route host is outside the selected canonical namespace")
        }

        internal fun requireContext(bundle: GenerationBundle, portable: PortableInstallContext?): PortableInstallContext? {
            require(bundle.request.portable == portable?.binding &&
                bundle.members.all { it.spec.fragmentBinding?.portable == portable?.binding }) {
                "Bundle, member and selected portable route authority must agree"
            }
            if (portable != null) require(portable.generation == bundle.request.id &&
                portable.candidateSha256 == bundle.request.candidateSha256)
            return portable
        }

        /** An original comes from the same sealed site/release namespace; never from a target hostname or user path. */
        internal fun originalContext(target: PortableInstallContext, originalGeneration: String): PortableInstallContext {
            require(originalGeneration != target.generation && originalGeneration.matches(Regex("q-[a-f0-9]{12}")))
            return target.copy(generation = originalGeneration)
        }

        fun from(context: PortableInstallContext): PortablePrivateRoutes {
            val domain = context.policy.privateDomain
            require(!context.policy.publicActivation && !context.policy.rssPublication &&
                context.policy.profile == NativeBaoPrincipalCandidate.RECIPE && domain.split('.').size >= 2 &&
                domain.split('.').all(dnsLabel::matches) && !domain.substringAfterLast('.').all(Char::isDigit))
            val graph = NativeBaoCandidate.manifest(PackagedGraphFragment.pendingV3R10().first)
            val selected = requireNotNull(graph.integratedReference).modules.flatMap { it.privateRoutes }
                .map(CanonicalIngressRoute::host).distinct()
            val hosts = selected.associate { original ->
                val stem = role(original)
                val actual = if (stem == "apex") domain else "$stem.$domain"
                require(actual.length <= 128 && URI("https://$actual").host == actual)
                stem to actual
            }.toSortedMap()
            require(hosts.size == selected.size && hosts.values.toSet().size == hosts.size && "auth" in hosts)
            return PortablePrivateRoutes(context, graph, hosts.toMap())
        }
    }
}
