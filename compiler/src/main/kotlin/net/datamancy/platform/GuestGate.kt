package net.datamancy.platform

import kotlinx.serialization.Serializable

/** Reviewed catalog input, never part of a selection. V1 supports one private HTTP backend,
 * an isolated two-party web link, guest-issued TLS and the pinned admins/operators SSO gate. */
@Serializable internal data class GuestGateV1(val daemon: String, val port: Int) {
    fun bind(ref: String, fragment: GraphFragment): GuestGate {
        val product = ref.split('/')[1]
        val network = "$product-web"
        require(product.matches(Regex("[a-z][a-z0-9-]{0,31}")) && fragment.product == product &&
            ref.endsWith("/r${fragment.revision}") && port in 1..65535)
        val peer = requireNotNull(fragment.processes.singleOrNull { it.id == daemon })
        require(!peer.oneShot && daemon in fragment.install.processes && daemon in fragment.restore.processes &&
            peer.readinessHttpPort == port && network in fragment.webNetworks && network in peer.networks &&
            fragment.processes.count { network in it.networks } == 1)
        return GuestGate(product, CanonicalIngressRoute(label = product, host = "app-$product.datamancy.net",
            process = daemon, network = network, port = port, policy = "GROUP", groups = "admins|operators"))
    }
}

internal data class GuestGate(val owner: String, val route: CanonicalIngressRoute) {
    fun verify(fragments: List<GraphFragment>, auth: GuestAuthGraph.Plan) {
        val ref = auth.definitions.entries.single { it.value.product == owner }.key
        require(auth.mode == GuestAuthGraph.Mode.sso && auth.report.routeLabels[owner] == "keycloak_gate")
        val fragment = fragments.single { it.product == owner }
        require(this == GuestGateV1(requireNotNull(route.process), requireNotNull(route.port)).bind(ref, fragment))
        require(fragments.none { f -> f.product !in setOf(owner, "caddy") &&
            (route.network in f.networks || f.providerNetworks.values.any { route.network in it }) })
    }
}
