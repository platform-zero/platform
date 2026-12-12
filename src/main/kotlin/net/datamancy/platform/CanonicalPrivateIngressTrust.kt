package net.datamancy.platform

import java.io.ByteArrayInputStream
import java.security.KeyFactory
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/** One ingress-host/trust projection of the selected r9 *module-owned* routes.
 * An application or acceptance case cannot invent books/finance/rtc aliases:
 * caller host authorization, TLS leaf, issuer CA, and Caddy socket topology are
 * derived from the same graph that renders effective Caddy routing.
 */
internal enum class PrivateIngressTrustMode { GRAPH_ISSUED_LEAF, POST_START_CADDY_CA }
internal data class PrivateIngressTrustBinding(val hostname: String, val product: String,
    val process: String?, val routePolicies: Set<String>, val routeLabels: Set<String>,
    val mode: PrivateIngressTrustMode,
    val leafInput: String?, val keyInput: String?, val caInput: String?,
    val caddyLeafTarget: String?, val caddyKeyTarget: String?)

internal object CanonicalPrivateIngressTrust {
    internal data class FrontLeaf(val hostname: String, val product: String, val ca: String,
        val leaf: RuntimeFile, val key: RuntimeFile, val guestCopies: Map<String, String> = emptyMap()) {
        val files get() = listOf(leaf, key)

        fun guestFiles(owner: GraphFragment, reader: FragmentProcess): List<RuntimeFile> {
            require(owner.product == product)
            val sourceReaders = owner.processes.filter { p -> p.files.any { it.file == key.file } }
            require(sourceReaders.isNotEmpty() && sourceReaders.any { !it.oneShot } &&
                sourceReaders.map { it.userId }.distinct().size == 1) { "No unambiguous runtime key owner for $hostname" }
            if (sourceReaders.first().userId == reader.userId) return files
            require(guestCopies.keys == files.map { it.file }.toSet()) {
                "$hostname must declare scoped Caddy copies for a cross-UID leaf/key"
            }
            return files.map { it.copy(file = guestCopies.getValue(it.file)) }
        }
    }

    private fun front(host: String, product: String, ca: String, source: String, target: String = source,
        copyForGuest: Boolean = false) = FrontLeaf("$host.datamancy.net", product, "$ca-ca.pem",
        RuntimeFile("$source-web.pem", "/run/secrets/$target-web.pem"),
        RuntimeFile("$source-web-key.pem", "/run/secrets/$target-web-key.pem"),
        if (copyForGuest) mapOf("$source-web.pem" to "$source-caddy-web.pem",
            "$source-web-key.pem" to "$source-caddy-web-key.pem") else emptyMap())

    // Order matches the existing host mount inventory; Keycloak's pair is already in Caddy's source fragment.
    internal val frontLeaves = listOf(
        front("auth", "keycloak", "identity", "identity"),
        front("office", "onlyoffice", "onlyoffice-office", "onlyoffice-office", "office", copyForGuest = true),
        front("files", "seafile", "seafile", "seafile", "files"),
        front("work", "huly", "huly", "huly", "work"),
        front("groupware", "sogo", "sogo", "sogo", "groupware", copyForGuest = true),
        front("firefly", "firefly-iii", "finance-ingress", "finance-ingress", copyForGuest = true)
    )
    private val selectedLeaves = frontLeaves.associateBy { it.hostname }
    fun project(manifest: CanonicalSharedManifest,spec: PrivateDeploymentSpec,
        portable: PortablePrivateRoutes? = null): Map<String,PrivateIngressTrustBinding> {
        require(spec.fragmentBinding?.portable == portable?.context?.binding)
        portable?.requireSelected(manifest,spec)
        require(manifest.revision in setOf(9, 10) && manifest.scope == "full-private" &&
            CanonicalSharedYamlGraph.sharedSourceBinding(spec.fragmentBinding))
        val routes=requireNotNull(manifest.integratedReference).modules.flatMap { module ->
            module.privateRoutes.map { route -> module.id to route }
        }
        val caddy=spec.processes.single { it.id == "caddy" }
        require(routes.isNotEmpty() && routes.map { it.second.host }.toSet().size in 35..70)
        val observed=routes.groupBy { it.second.host }
        val original = observed.mapValues { (hostname, owners) ->
            val distinct=owners.map { (product,route) -> product to route.process }.distinct()
            require(distinct.size == 1) { "One graph ingress hostname cannot have competing owners" }
            val (product,process)=distinct.single()
            val policies=owners.map { it.second.policy }.toSet()
            val labels=owners.map { it.second.label }.toSet()
            require(policies.isNotEmpty() && labels.size == owners.size)
            val leaf=selectedLeaves[hostname]
            if (leaf != null) {
                require(product == leaf.product && caddy.files.containsAll(leaf.files) &&
                    spec.processes.any { p -> p.files.any { it.file == leaf.ca } }) {
                    "Selected ingress leaf/issuer CA is not graph-owned"
                }
                PrivateIngressTrustBinding(hostname,product,process,policies,labels,
                    PrivateIngressTrustMode.GRAPH_ISSUED_LEAF,
                    leaf.leaf.file,leaf.key.file,leaf.ca,leaf.leaf.target,leaf.key.target)
            } else PrivateIngressTrustBinding(hostname,product,process,policies,labels,
                PrivateIngressTrustMode.POST_START_CADDY_CA,null,null,null,null,null)
        }.also { bindings ->
            require(bindings.keys == routes.map { it.second.host }.toSet() &&
                setOf("bookstack.datamancy.net","api.bookstack.datamancy.net","firefly.datamancy.net",
                    "firefly-importer.datamancy.net","office.datamancy.net","files.datamancy.net",
                    "matrix-auth.datamancy.net","matrix-rtc.datamancy.net",
                    "work.datamancy.net","groupware.datamancy.net").all { it in bindings })
        }
        return if (portable == null) original else original.values.associate { binding ->
            val host = portable.graphHost(binding.hostname)
            host to binding.copy(hostname = host)
        }
    }
    /** Verify the *actual* generated generation inputs, not merely the names
     * of app fragment files or a source assertion about future certificate SANs.
     */
    fun requireSelectedCertificates(manifest: CanonicalSharedManifest,spec: PrivateDeploymentSpec,
        inputs: Map<String,String>, portable: PortablePrivateRoutes? = null) {
        project(manifest,spec,portable).values.filter { it.mode == PrivateIngressTrustMode.GRAPH_ISSUED_LEAF }
            .forEach { binding ->
                requireTlsMaterial(inputs.getValue(requireNotNull(binding.caInput)),
                    inputs.getValue(requireNotNull(binding.leafInput)), inputs.getValue(requireNotNull(binding.keyInput)),
                    setOf(binding.hostname))
            }
    }

    /** Verify supplied producer bytes without issuing keys, starting processes, or opening a site. */
    fun requireTlsMaterial(caPem: String, leafPem: String, keyPem: String, requiredDns: Set<String>) {
        require(requiredDns.isNotEmpty())
        val factory = CertificateFactory.getInstance("X.509")
        val leaf = factory.generateCertificate(ByteArrayInputStream(leafPem.toByteArray())) as X509Certificate
        val ca = factory.generateCertificate(ByteArrayInputStream(caPem.toByteArray())) as X509Certificate
        leaf.checkValidity(); ca.checkValidity()
        require(leaf.subjectAlternativeNames.orEmpty().filter { it[0] == 2 }.map { it[1] }.containsAll(requiredDns) &&
            leaf.basicConstraints < 0 && ca.basicConstraints >= 0 && ca.keyUsage?.getOrNull(5) == true &&
            leaf.issuerX500Principal == ca.subjectX500Principal && ca.subjectX500Principal == ca.issuerX500Principal) {
            "Selected ingress leaf/CA cannot authenticate its graph hostname"
        }
        ca.verify(ca.publicKey); leaf.verify(ca.publicKey)
        val encoded = keyPem.replace(Regex("-----BEGIN [A-Z ]+-----|-----END [A-Z ]+-----|\\s"), "")
        val key = KeyFactory.getInstance("RSA").generatePrivate(
            PKCS8EncodedKeySpec(Base64.getDecoder().decode(encoded))) as RSAPrivateCrtKey
        val publicKey = leaf.publicKey as RSAPublicKey
        require(publicKey.modulus == key.modulus && publicKey.publicExponent == key.publicExponent) {
            "Selected ingress key does not match its graph hostname leaf"
        }
    }
    fun requireHost(manifest: CanonicalSharedManifest,spec: PrivateDeploymentSpec,
        product: String, hostname: String, portable: PortablePrivateRoutes? = null): PrivateIngressTrustBinding =
        requireNotNull(project(manifest,spec,portable)[hostname]?.takeIf { it.product == product }) {
            "Requested hostname is not authorized by this generation's module-owned ingress graph"
        }
    fun requireRoute(manifest: CanonicalSharedManifest,spec: PrivateDeploymentSpec,
        product: String, policy: String, hostname: String, portable: PortablePrivateRoutes? = null): PrivateIngressTrustBinding =
        requireHost(manifest,spec,product,hostname,portable).also {
            require(policy in it.routePolicies) {
                "Requested host is not selected for this acceptance route policy"
            }
        }
    /** A direct container caller may use a graph-owned Caddy alias only on an
     * actual shared WEB network. Never attach the ingress proxy to a SQL/data
     * network merely to make a vanity hostname resolve inside another service.
     */
    fun requirePrivateCaller(manifest: CanonicalSharedManifest,spec: PrivateDeploymentSpec,
        product: String, hostname: String, caller: RuntimeProcess,
        portable: PortablePrivateRoutes? = null): PrivateIngressTrustBinding {
        require(caller in spec.processes && !caller.oneShot)
        val binding=requireHost(manifest,spec,product,hostname,portable)
        val caddy=spec.processes.single { it.id == "caddy" }
        require(caddy.networkAliases.any { alias -> alias.host == hostname &&
            alias.network in caller.networks && alias.network in caddy.networks &&
            (alias.network.endsWith("-web") || alias.network == "identity-web") }) {
            "No graph-owned private ingress alias reachable by this caller"
        }
        return binding
    }
}
