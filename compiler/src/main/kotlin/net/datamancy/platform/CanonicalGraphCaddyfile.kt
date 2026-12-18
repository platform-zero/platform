package net.datamancy.platform

import kotlinx.serialization.json.*

internal object CanonicalGraphCaddyfile {

    /** Dashboard metadata only. This neither adapts Caddy nor authorizes any route. */
    fun guestBrowserRoutes(fragments: List<GraphFragment>): List<SiteRouteOwner> {
        val attachments = CanonicalGuestCompiler.validateClosure(fragments)
        // Use the actual integrated route declarations, not the host's pending-candidate admission path.
        val manifest = requireNotNull(javaClass.getResourceAsStream("/fragments/v3/canonical/r10/manifest.yaml")).use {
            FragmentYaml.decode(it.readAllBytes(), CanonicalSharedManifest.serializer()) }
        val owners = fragments.flatMap { fragment -> fragment.processes.filterNot { it.oneShot }
            .map { process -> process.id to (fragment.product to process) } }.toMap()
        val ingress = owners["caddy"]?.second ?: return emptyList()
        val ingressNetworks = ingress.networks + attachments[ingress.id].orEmpty()
        return routeOwners(manifest, "vm", ::guestHost) { module, route ->
            val processId = route.process ?: return@routeOwners false
            val network = route.network ?: return@routeOwners false
            val (owner, process) = owners[processId] ?: return@routeOwners false
            owner == module.id && route.policy in setOf("APP", "OPEN", "AUTH", "GROUP") &&
                network in ingressNetworks && network in (process.networks + attachments[process.id].orEmpty())
        }
    }

    internal fun guestHost(host: String): String = when {
        host == "datamancy.net" -> GuestIdentitySiteInputs.ZONE
        host.endsWith(".datamancy.net") -> host.removeSuffix(".datamancy.net") + ".${GuestIdentitySiteInputs.ZONE}"
        else -> error("Not a canonical route authority: $host")
    }

    private fun routeOwners(manifest: CanonicalSharedManifest, member: String, host: (String) -> String,
        selected: (IntegratedOldModule, CanonicalIngressRoute) -> Boolean): List<SiteRouteOwner> {
        val candidates = requireNotNull(manifest.integratedReference).modules.flatMap { module ->
            module.privateRoutes.mapNotNull { route -> route.process?.takeIf { selected(module, route) }?.let { process ->
                SiteRouteOwner(host(route.host), module.id, "$member/$process", requireNotNull(route.port))
            } }
        }
        require(candidates.groupBy { it.host }.values.all { it.distinct().size == 1 })
        return candidates.distinct().sortedBy { it.host }
    }

    /** Only this reviewed source/adapter pair may supply guest policy. Never accept
     * arbitrary adapted JSON, even if its top-level host set happens to match. */
    internal fun guestPolicyTemplate(): Pair<CanonicalSharedManifest, JsonObject> {
        val (manifest, pins) = PackagedGraphFragment.pendingV3R10()
        val base = "canonical/r10"
        require(pins.getValue("$base/index.yaml") ==
            "219b83a99f5c9c0da853c17f5b6f7559772efd19f9822db3a264dc60ca1d192f") {
            "Guest ingress requires the reviewed r10 policy index"
        }
        val path = "$base/generated-caddy.json"
        val bytes = requireNotNull(javaClass.getResourceAsStream("/fragments/v3/$path")).use { it.readAllBytes() }
        require(ReleaseLocks.sha256(bytes) == pins.getValue(path)) { "Guest ingress policy bytes differ from the pinned adapter output" }
        return manifest to Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    }

    private val groups = Regex("[a-z]+(?:\\|[a-z]+)*")
    private const val deny = "respond 503"
    internal val strippedIdentityHeaders = listOf("Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email",
        "Remote_User", "Remote_Groups", "Remote_Name", "Remote_Email",
        "X-Remote-User", "X-Remote-Groups", "X-Remote-Name", "X-Remote-Email",
        "X_Remote_User", "X_Remote_Groups", "X_Remote_Name", "X_Remote_Email",
        "X-Webservices-SSO-Subject", "X-Webservices-SSO-Issuer",
        "X_Webservices_SSO_Subject", "X_Webservices_SSO_Issuer",
        "X-Auth-Request-User", "X-Auth-Request-Groups", "X-Auth-Request-Email",
        "X_Auth_Request_User", "X_Auth_Request_Groups", "X_Auth_Request_Email",
        "X-Trusted-Proxy-Secret", "X_Trusted_Proxy_Secret",
        "X-Forwarded-User", "X_Forwarded_User", "X-Forwarded-Email", "X_Forwarded_Email")
    internal const val subjectPattern = "^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$"
    internal const val ntfyPollPath = "^/[-_A-Za-z0-9]{1,64}/json$"
    internal const val ntfyPollAuthorization = "^Bearer[[:space:]]tk_[A-Za-z0-9]{29}$"
    internal fun groupPattern(value: String): String {
        require(value.matches(groups))
        return "(^|.*[,\\s])($value)([,\\s].*|$)"
    }

}
