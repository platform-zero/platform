package net.datamancy.platform

/** Graph-only wiring for the r3 guest proxy. No credentials, socket grants, or generated Caddy config. */
internal object GuestIngressWiring {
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

    private fun proxy(fragments: List<GraphFragment>) = fragments.singleOrNull { it.product == "caddy" }
        ?.takeIf { it.id == "private-caddy" && it.revision == 3 }

    /** Route declarations for the shared renderer, still in the original source namespace.
     * Use [guestHost] for sites and qualified upstream TLS names. A declaration is a topology
     * binding, not an authorization grant (in particular for native credentials or forward_auth).
     * This derived view is not a host/admission manifest. */
    fun selectedManifest(fragments: List<GraphFragment>): CanonicalSharedManifest? {
        val owners = fragments.associateBy { it.product }
        require(owners.size == fragments.size) { "Select only one guest fragment per product" }
        if (proxy(fragments) == null) return null
        val source = CanonicalSharedYamlGraph.guestIngressSource()
        val reference = requireNotNull(source.integratedReference)
        val refs = source.fragments.toSet()
        fun selected(product: String) = owners[product]?.takeIf { CanonicalSharedFragmentRef(it.id, it.revision) in refs }
        fun selectedEndpoint(special: String) = reference.modules.any { module ->
            selected(module.id) != null && module.privateRoutes.any { it.special == special && it.process != null }
        }
        val modules = reference.modules.map { module ->
            val owner = selected(module.id)
            module.copy(privateRoutes = module.privateRoutes.filter { route ->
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
            })
        }
        return source.copy(integratedReference = reference.copy(modules = modules))
    }

    /** Apply to the selected guest GraphFragments before closure validation, runtime projection,
     * rendering, and PKI/input inventory. Both INSTALL and RESTORE keep their original processes
     * and dependency ordering. New peer declarations do not imply new startup dependencies. */
    fun project(fragments: List<GraphFragment>): List<GraphFragment> {
        val manifest = selectedManifest(fragments) ?: return fragments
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
        val identityExport = products["keycloak"]?.takeIf { routes.any { (owner, route) ->
            owner == it.product && route.caInput == CanonicalSharedYamlGraph.identityIngressCa.file
        } }?.let { owner -> owner.copy(exportedInputs =
            (owner.exportedInputs + CanonicalSharedYamlGraph.identityIngressCa.file).distinct()).validate() }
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
            val owner = identityExport?.takeIf { it.product == product } ?: products.getValue(product)
            val endpoint = owner.processes.single { it.id == route.process }
            providers += product
            networks[product] = (networks[product].orEmpty() + requireNotNull(route.network)).distinct()
            endpoints[product] = (endpoints[product].orEmpty() + endpoint.id).distinct()
            route.caInput?.let { addMount(product, CanonicalSharedYamlGraph.caddyUpstreamCa(owner, endpoint, it)) }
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
        val aliases = (issuerAliases + callerAliases).map { it.copy(host = guestHost(it.host)) }.distinct()
        val projected = caddy.copy(providers = providers.toList(), providerNetworks = networks,
            providerProcesses = endpoints, networks = (caddy.networks + routeNetworks).distinct(),
            inputs = inputs.values.toList(), processes = caddy.processes.map { process ->
                if (process != reader) process else process.copy(networks = (reader.networks + routeNetworks).distinct(),
                    networkAliases = aliases, files = mounts.values.toList())
            }).validate()
        return fragments.map { fragment ->
            when {
                fragment == caddy -> projected
                identityExport != null && fragment.product == identityExport.product -> identityExport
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
        }
    }
}
