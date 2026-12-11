package net.datamancy.platform

/** Wiring for the r3 guest proxy. No credentials, socket grants, or generated Caddy config. */
internal object GuestIngressWiring {
    private val issuerAlias = RuntimeNetworkAlias("identity-web", "auth.${GuestIdentitySiteInputs.ZONE}")
    private val issuerCa = RuntimeFile("identity-ca.pem", "/run/secrets/identity-ca.pem")
    private val adminReady = listOf("/usr/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:2019/config/")
    private val issuerReady = listOf("/bin/sh", "-ec", """
        ${adminReady.joinToString(" ")}
        reply=${'$'}(/usr/bin/curl --disable --fail --silent --show-error --max-time 3 --noproxy '*' --proto '=https' \
            --cacert ${issuerCa.target} --write-out ' p0-status=%{http_code}' \
            '${GuestIdentitySiteInputs.ISSUER}/.well-known/openid-configuration')
        case "${'$'}reply" in
            *'"issuer":"${GuestIdentitySiteInputs.ISSUER}"'*' p0-status=200') exit 0 ;;
            *) exit 1 ;;
        esac
    """.trimIndent())

    // These r10 declarations have no guest HTTP actuator. In particular there is no host broker
    // socket to mount, and a manual/non-HTTP service must not be replaced by a success response.
    internal val unselectedControls = mapOf(
        "controller" to "No managed host controller HTTP socket in the guest graph",
        "agent-api" to "No managed device broker HTTP socket in the guest graph",
        "mail-tls" to "Native mail TLS is not a Caddy HTTP route"
    )

    fun guestHost(host: String): String = when {
        host == "datamancy.net" -> GuestIdentitySiteInputs.ZONE
        host.endsWith(".datamancy.net") -> host.removeSuffix(".datamancy.net") + ".${GuestIdentitySiteInputs.ZONE}"
        else -> error("Not a canonical ingress hostname: $host")
    }

    /** The r10 selector points at the search web wrapper's HTTP readiness listener.
     * Its only application listener is TLS. Keep the group, authority, daemon and network. */
    fun guestEndpoint(route: CanonicalIngressRoute): CanonicalIngressRoute {
        if (route.special != "websearch") return route
        require(route == CanonicalIngressRoute(label = "websearch", host = "websearch.datamancy.net",
            process = "searxng-web", network = "search-web", port = 8080, policy = "GROUP", special = "websearch",
            groups = "admins|operators|agents")) { "Unexpected canonical search route" }
        return route.copy(port = 8443, tlsName = "search", caInput = "searxng-ca.pem")
    }

    /** Schema-2 edge starts with its own config. Do not install the legacy search
     * reader credential/backend for an unselected UI, or issuer material for direct. */
    fun authEdge(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-caddy" && f.revision == 3 && f.providers.toSet() == setOf("keycloak", "opensearch"))
        val direct = mode == GuestAuthGraph.Mode.direct
        val remove = setOfNotNull("opensearch", "keycloak".takeIf { direct })
        val inputs = f.inputs.filterNot { it.owner in remove }; val names = inputs.map { it.name }.toSet()
        fun phase(p: FragmentPhaseGraph) = p.copy(dependencies = p.dependencies.mapValues { (_, deps) -> deps - remove })
        fun networks(n: List<String>) = n.filterNot { direct && it == "identity-web" }
        return f.copy(providers = f.providers - remove, providerNetworks = f.providerNetworks - remove,
            providerProcesses = f.providerProcesses - remove, networks = networks(f.networks), inputs = inputs,
            install = phase(f.install), restore = phase(f.restore), processes = f.processes.map { p ->
                require(p.id == "caddy" && p.readiness == adminReady)
                p.copy(networks = networks(p.networks), networkAliases = p.networkAliases.filter { it.network in networks(p.networks) },
                    files = p.files.filter { it.file in names }) }).validate()
    }

    private fun proxy(fragments: List<GraphFragment>) = fragments.singleOrNull { it.product == "caddy" }
        ?.takeIf { it.id == "private-caddy" && it.revision == 3 }

    // The guest metrics-only revisions retain the r10 web endpoints, TLS and group policy.
    fun ingressRef(f: GraphFragment) = CanonicalSharedFragmentRef(f.id,
        if (f.revision == 3 && f.id in setOf("private-grafana", "private-prometheus")) 2 else f.revision)

    /** Route declarations for the shared renderer, still in the original source namespace.
     * Use [guestHost] for sites and qualified upstream TLS names. A declaration is a topology
     * binding, not an authorization grant (in particular for native credentials or forward_auth).
     * This derived view is not a host/admission manifest. */
    fun selectedManifest(fragments: List<GraphFragment>, auth: GuestAuthGraph.Plan? = null): CanonicalSharedManifest? {
        val owners = fragments.associateBy { it.product }
        require(owners.size == fragments.size) { "Select only one guest fragment per product" }
        if (proxy(fragments) == null) return null
        val source = CanonicalSharedYamlGraph.guestIngressSource()
        val reference = requireNotNull(source.integratedReference)
        val refs = source.fragments.toSet()
        fun selected(product: String) = owners[product]?.takeIf { ingressRef(it) in refs }
        fun selectedEndpoint(special: String) = reference.modules.any { module ->
            selected(module.id) != null && module.privateRoutes.any { it.special == special && it.process != null }
        }
        val modules = reference.modules.map { module ->
            val owner = selected(module.id)
            module.copy(privateRoutes = module.privateRoutes.map { auth?.endpoint(it) ?: it }.filter { route ->
                if (auth != null && !auth.permits(route)) return@filter false
                val processId = route.process
                if (processId != null) {
                    if (owner == null) return@filter false
                    val endpoint = owner.processes.single { it.id == processId }
                    val network = requireNotNull(route.network)
                    require(!endpoint.oneShot && endpoint.id != "caddy" && route.port in 1..65535 &&
                        CanonicalSharedYamlGraph.caddyWebNetwork(network) && network in owner.webNetworks &&
                        network in endpoint.networks && (route.caInput == null) == (route.tlsName == null)) {
                        "${route.label} lacks a selected daemon on its declared web network"
                    }
                    true
                } else when (route.policy) {
                    "CONTROL" -> when (route.special) {
                        // Reuse the reviewed identity-status redirect; the host operator callback
                        // is not needed for it and must not be installed by the guest renderer.
                        "onboarding" -> selectedEndpoint("auth-gateway") && selectedEndpoint("identity")
                        in unselectedControls -> false
                        else -> error("Unreviewed guest control route: ${route.label}")
                    }
                    "REDIRECT" -> {
                        require(route.special in setOf("apex-redirect", "portal-redirect"))
                        owner != null && selected("portal") != null
                    }
                    "FOLDED" -> false // Includes Kopia's selected manual task, not an HTTP endpoint.
                    else -> error("No selected native HTTP route for ${route.label}")
                }
            }.map(::guestEndpoint))
        }
        return source.copy(integratedReference = reference.copy(modules = modules))
    }

    /** Apply to the selected guest GraphFragments before closure validation, runtime projection,
     * rendering, and PKI/input inventory. Keep process membership and existing dependencies in
     * both phases; Firefly SSO additionally waits for the Caddy issuer it discovers on startup. */
    fun project(fragments: List<GraphFragment>, auth: GuestAuthGraph.Plan? = null): List<GraphFragment> {
        val manifest = selectedManifest(fragments, auth) ?: return fragments
        val caddy = requireNotNull(proxy(fragments))
        val reader = caddy.processes.single { it.id == "caddy" }
        require(!reader.oneShot && reader.userId == 1000 && reader.groupId == 1000)
        val products = fragments.associateBy { it.product }
        val routes = requireNotNull(manifest.integratedReference).modules.flatMap { module ->
            module.privateRoutes.filter { it.process != null }.map { module.id to it }
        }
        val routeNetworks = routes.map { requireNotNull(it.second.network) }.toSet()
        val routeHosts = routes.map { it.second.host }.toSet()
        // Keycloak already shares this generation CA with its graph-owned identity clients.
        // Make that export explicit in the guest view, not via a generic trust exemption.
        val trustExports = mapOf("keycloak" to CanonicalSharedYamlGraph.identityIngressCa.file, "searxng" to "searxng-ca.pem")
            .filter { (product, ca) -> routes.any { (owner, route) -> owner == product && route.caInput == ca } }
            .mapValues { (product, ca) -> products.getValue(product).let { owner ->
                owner.copy(exportedInputs = (owner.exportedInputs + ca).distinct()).validate() } }
        val networks = caddy.providerNetworks.toMutableMap()
        val endpoints = caddy.providerProcesses.toMutableMap()
        val providers = caddy.providers.toMutableSet()
        val inputs = caddy.inputs.associateBy { it.name }.toMutableMap()
        val mounts = reader.files.associateBy { it.target }.toMutableMap()
        require(mounts.size == reader.files.size) { "Competing original Caddy mount targets" }
        fun addMount(product: String, mount: RuntimeFile) {
            val use = FragmentInput(mount.file, product, FragmentInputPurpose.RUNTIME, listOf(reader.id))
            require(inputs.putIfAbsent(use.name, use).let { it == null || it == use } &&
                mounts.putIfAbsent(mount.target, mount).let { it == null || it == mount }) {
                "Competing Caddy mount or input ownership at ${mount.target}"
            }
        }
        for ((product, route) in routes) {
            val owner = trustExports[product] ?: products.getValue(product)
            val endpoint = owner.processes.single { it.id == route.process }
            providers += product
            networks[product] = (networks[product].orEmpty() + requireNotNull(route.network)).distinct()
            endpoints[product] = (endpoints[product].orEmpty() + endpoint.id).distinct()
            route.caInput?.let { addMount(product, CanonicalSharedYamlGraph.caddyUpstreamCa(owner, endpoint, it)) }
        }
        products["wikijs"]?.let { wiki ->
            val network = "wikijs-web"; val ca = RuntimeFile("wikijs-ca.pem", "/run/secrets/wikijs-ca.pem")
            val daemon = wiki.processes.single { it.id == "wikijs" }
            require(GuestWiki.selected(wiki) && !daemon.oneShot && network in daemon.networks && network in wiki.webNetworks &&
                ca in daemon.files && ca.file in wiki.exportedInputs && network in wiki.providerNetworks["caddy"].orEmpty())
            providers += wiki.product
            addMount(wiki.product, ca)
        }
        val scopedExports = mutableMapOf<String, List<String>>()
        for (front in CanonicalPrivateIngressTrust.frontLeaves.filter { it.hostname in routeHosts }) {
            require(routes.any { (product, route) -> product == front.product && route.host == front.hostname })
            val owner = products.getValue(front.product)
            require((front.files.map { it.file } + front.ca).all { name ->
                owner.inputs.any { input -> input.name == name && input.owner == owner.product &&
                    input.purpose == FragmentInputPurpose.RUNTIME && owner.processes.any { process ->
                        !process.oneShot && process.id in input.consumers && process.files.any { it.file == name }
                    } }
            }) { "${front.hostname} does not own the selected front leaf, key and issuer" }
            val frontFiles = front.guestFiles(owner, reader)
            frontFiles.forEach { addMount(front.product, it) }
            if (frontFiles != front.files) scopedExports[owner.product] = frontFiles.map { it.file }
        }
        // Issuer DNS is already explicitly scoped to identity-web in Caddy r3. The other names
        // are only the existing reviewed caller edges, never all routes on all web networks.
        val callerAliases = CanonicalSharedYamlGraph.privateIngressCallerAliases.filter { alias ->
            alias.network in routeNetworks && alias.host in routeHosts
        }
        val issuerAliases = routes.filter { it.second.special == "identity" }.map { (_, route) ->
            RuntimeNetworkAlias(requireNotNull(route.network), route.host).also { alias ->
                require(alias in reader.networkAliases || alias.copy(host = guestHost(alias.host)) in reader.networkAliases) {
                    "The r3 proxy must explicitly own the generation-local issuer alias"
                }
            }
        }
        // The MatrixRTC authorizer uses the homeserver's federation OpenID API and the
        // SFU's RoomService API on their advertised HTTPS names. It already shares
        // synapse-web with this edge; do not join Caddy to rtc-data or add wildcard DNS.
        val rtcAliases = products["livekit"]?.let { f ->
            require(f.id == "private-livekit-matrix-rtc" && f.revision == 1 &&
                "synapse-web" in f.processes.single { it.id == "rtc-authorizer" }.networks &&
                "synapse-web" in routeNetworks && setOf("matrix.datamancy.net", "matrix-rtc.datamancy.net").all { it in routeHosts })
            listOf("matrix.datamancy.net", "matrix-rtc.datamancy.net").map { RuntimeNetworkAlias("synapse-web", it) }
        }.orEmpty()
        val deskEgress = if (!GuestDeskAuth.wired(products["erpnext"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() &&
                products.getValue("erpnext").processes.filter { GuestDeskAuth.net in it.networks }.map { it.id } == listOf("backend"))
            listOf(RuntimeNetworkAlias(GuestDeskAuth.net, "auth.datamancy.net"))
        }
        val forgeIssuer = if (!GuestForgejoAuth.wired(products["forgejo"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "forgejo-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("forgejo-web", "auth.datamancy.net"))
        }
        val grafanaIssuer = if (!GuestGrafanaAuth.wired(products["grafana"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "grafana-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("grafana-web", "auth.datamancy.net"))
        }
        val homeIssuer = if (!GuestHomeAuth.wired(products["homeassistant"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "home-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("home-web", "auth.datamancy.net"))
        }
        val mediaIssuer = if (!GuestMediaAuth.wired(products["jellyfin"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "media-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("media-web", "auth.datamancy.net"))
        }
        val boardIssuer = if (!GuestBoardAuth.wired(products["planka"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "planka-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("planka-web", "auth.datamancy.net"))
        }
        val filesIssuer = if (!GuestFilesAuth.wired(products["seafile"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "seafile-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("seafile-web", "auth.datamancy.net"))
        }
        val socialIssuer = if (!GuestSocialAuth.wired(products["mastodon"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() && "mastodon-web" in routeNetworks)
            listOf(RuntimeNetworkAlias("mastodon-web", "auth.datamancy.net"))
        }
        val hubEgress = if (!GuestHubRoster.oidc(products["jupyterhub"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty() &&
                products.getValue("jupyterhub").processes.filter { GuestHubRoster.issuerNetwork in it.networks }.map { it.id } == listOf("hub-controller"))
            listOf(RuntimeNetworkAlias(GuestHubRoster.issuerNetwork,"auth.datamancy.net"))
        }
        val transferEgress = if (!GuestTransferAuth.wired(products["qbittorrent"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty())
            networks["qbittorrent"] = (networks.getValue("qbittorrent") + GuestTransferAuth.frontNetwork).distinct()
            endpoints["qbittorrent"] = (endpoints.getValue("qbittorrent") + GuestTransferAuth.adapter).distinct()
            listOf(RuntimeNetworkAlias(GuestTransferAuth.frontNetwork,"auth.datamancy.net"))
        }
        val groupwareEgress = if (!GuestGroupwareAuth.wired(products["sogo"])) emptyList() else {
            require(auth?.mode == GuestAuthGraph.Mode.sso && issuerAliases.isNotEmpty())
            networks["sogo"] = (networks.getValue("sogo") + GuestGroupwareAuth.front).distinct()
            endpoints["sogo"] = (endpoints.getValue("sogo") + GuestGroupwareAuth.adapter).distinct()
            listOf(RuntimeNetworkAlias(GuestGroupwareAuth.front,"auth.datamancy.net"))
        }
        val privateEgress = (deskEgress + hubEgress + transferEgress + groupwareEgress).map { it.network }
        val aliases = (issuerAliases + callerAliases + rtcAliases + deskEgress + forgeIssuer + grafanaIssuer + homeIssuer + mediaIssuer + socialIssuer + filesIssuer + boardIssuer + hubEgress + transferEgress + groupwareEgress).map { it.copy(host = guestHost(it.host)) }.distinct()
        val readiness = if (issuerAliases.isEmpty()) reader.readiness else {
            require(issuerAliases == listOf(RuntimeNetworkAlias(issuerAlias.network, "auth.datamancy.net")) &&
                issuerCa in mounts.values && reader.readinessHttpPort == null &&
                reader.readiness in listOf(adminReady, issuerReady)) { "Unexpected r3 guest issuer readiness shape" }
            require(listOf(caddy.install, caddy.restore).all { phase ->
                "keycloak" in phase.dependencies.getValue(reader.id)
            }) { "The guest issuer must wait for Keycloak" }
            issuerReady
        }
        val projected = caddy.copy(providers = providers.toList(), providerNetworks = networks,
            providerProcesses = endpoints, networks = (caddy.networks + routeNetworks + privateEgress).distinct(),
            inputs = inputs.values.toList(), processes = caddy.processes.map { process ->
                if (process != reader) process else process.copy(networks = (reader.networks + routeNetworks + privateEgress).distinct(),
                    networkAliases = aliases, files = mounts.values.toList(), readiness = readiness)
            }).validate()
        val fireflyUsesIssuer = issuerAlias in aliases && routes.any { (product, route) ->
            product == "firefly-iii" && route.special == "finance" && route.process == "firefly-sso"
        }
        return fragments.map { fragment ->
            val wired = when {
                fragment == caddy -> projected
                fragment.product in trustExports -> trustExports.getValue(fragment.product)
                fragment.product in scopedExports -> fragment.copy(exportedInputs =
                    (fragment.exportedInputs + scopedExports.getValue(fragment.product)).distinct()).validate()
                // Seahub calls the editor on its public URL. Reuse the same host edge from the
                // shared graph; never attach the proxy to seafile-data or office-data for this.
                fragment.product == "seafile" && RuntimeNetworkAlias("seafile-web", "office.datamancy.net") in callerAliases ->
                    fragment.copy(processes = fragment.processes.map { endpoint ->
                        if (endpoint.id != "seafile-backend") endpoint else {
                            require(!endpoint.oneShot && "seafile-web" in fragment.webNetworks &&
                                endpoint.networks.containsAll(listOf("office-data", "seafile-data")))
                            endpoint.copy(networks = (endpoint.networks + "seafile-web").distinct())
                        }
                    }).validate()
                else -> fragment
            }
            if (wired.product == "firefly-iii" && fireflyUsesIssuer) requireFireflyIssuer(wired) else wired
        }
    }

    private fun requireFireflyIssuer(fragment: GraphFragment): GraphFragment {
        require(fragment.product == "firefly-iii" && fragment.id == "private-firefly-iii" && fragment.revision == 5)
        val sso = fragment.processes.single { it.id == "firefly-sso" }
        require(!sso.oneShot && sso.userId == 65532 && sso.groupId == 65532 && sso.artifact == "firefly-sso" &&
            sso.entrypoint == "/bin/oauth2-proxy" && sso.command.isEmpty() && sso.environmentFile == "firefly-sso.env" &&
            sso.readiness.isEmpty() && sso.readinessHttpPort == 4180 && sso.readinessHttpPath == "/ready" &&
            issuerCa in sso.files && issuerAlias.network in sso.networks &&
            "caddy" in fragment.providerProcesses["caddy"].orEmpty()) { "Unexpected guest Firefly issuer client" }
        fun afterIssuer(phase: FragmentPhaseGraph): FragmentPhaseGraph {
            val dependencies = phase.dependencies.getValue(sso.id)
            val original = listOf("firefly", "keycloak")
            require(dependencies == original || dependencies == original + "caddy") {
                "Unexpected guest Firefly SSO dependencies"
            }
            return phase.copy(dependencies = phase.dependencies + (sso.id to (original + "caddy")))
        }
        return fragment.copy(install = afterIssuer(fragment.install), restore = afterIssuer(fragment.restore)).validate()
    }
}
