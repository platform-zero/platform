package net.datamancy.platform

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Schema 2 selects journeys, not an operator-authored runtime closure. The catalog and
 * projections are compiler resources: a selection cannot supply a route, adapter or grant. */
internal object GuestAuthGraph {
    enum class Mode { sso, direct }
    @Serializable private enum class Kind { infrastructure, application, operator, gate, parent, issuer }
    @Serializable private enum class Projection { unchanged, edge, decisions, chores, mas, desk, finance, forgejo, grafana, home, media, hub, social, files, board, transfer, groupware, wiki, rtc }
    @Serializable private data class Entry(val requires: List<String> = emptyList(), val routes: List<String> = emptyList(), val gatedRoutes: List<String> = emptyList())
    @Serializable private data class Module(val kind: Kind = Kind.infrastructure, val sso: Entry? = null,
        val direct: Entry? = null, val parent: String? = null, val projection: Projection = Projection.unchanged,
        val capabilities: Map<String,List<String>> = emptyMap(), val providedByParent: Boolean = false)

    private val refPattern = Regex("v[23]/([a-z][a-z0-9-]*)/r[1-9][0-9]*")
    private val catalog: Map<String, Module> by lazy {
        requireNotNull(javaClass.getResourceAsStream("/fragments/guest-auth-catalog.json")).use {
            Json.decodeFromString<Map<String, Module>>(it.readAllBytes().decodeToString())
        }.also { entries ->
            require(entries.keys.all(refPattern::matches) && entries.keys.distinctBy { it.split('/')[1] }.size == entries.size)
            val products = entries.keys.map { it.split('/')[1] }.toSet()
            for ((ref, module) in entries) with(module) {
                require((kind == Kind.parent) == (parent != null) && (parent == null || parent in products)) { "Invalid parent for $ref" }
                require(!providedByParent || (kind == Kind.parent && capabilities.isEmpty() && projection == Projection.unchanged))
                require(kind !in setOf(Kind.gate, Kind.issuer) || direct == null) { "Invalid direct capability for $ref" }
                require(kind != Kind.infrastructure || sso == null && direct == null) { "Infrastructure is not a journey: $ref" }
                require(direct?.gatedRoutes.isNullOrEmpty() && (sso?.gatedRoutes.isNullOrEmpty() || kind == Kind.application))
                require(listOfNotNull(sso, direct).all { e -> products.containsAll(e.requires) && e.routes.distinct() == e.routes })
            }
        }
    }
    @Serializable data class Report(val mode: String, val roots: List<String>, val journeys: Map<String,String>,
        val fragments: List<String>, val routeLabels: Map<String,String>, val capabilities: Map<String,List<String>>)
    val workplaceRoots = listOf("v3/planka/r2", "v3/element/r2", "v2/forgejo/r5", "v3/wikijs/r1", "v3/seafile/r2", "v3/onlyoffice/r1",
        "v3/mailserver/r1", "v3/sogo/r2", "v3/donetick/r3", "v3/searxng/r1", "v3/grafana/r3",
        "v3/jupyterhub/r1", "v3/firefly-iii/r5", "v3/homeassistant/r1", "v3/jellyfin/r1", "v3/mastodon/r5")
    private val workplaceDirect = setOf("v3/mailserver/r1", "v3/sogo/r2", "v3/donetick/r3", "v3/grafana/r3", "v3/firefly-iii/r5")
    data class Plan(val mode: Mode, val definitions: Map<String,GraphFragment>, val report: Report, val workplace: Boolean = false) {
        /** Desk serves native credentials at the same authority on a separately generated stack.
         * Change only this pinned browser route, never turn an arbitrary group route into APP. */
        fun endpoint(route: CanonicalIngressRoute): CanonicalIngressRoute {
            if (route.label == "sogo" && report.routeLabels[route.label] == "application_sso") {
                require(mode == Mode.sso && route.policy == "APP" && route.process == "groupware" && route.port == 8443 && route.tlsName == "groupware")
                return route.copy(special = "sogo-oidc")
            }
            if (route.label == "qbittorrent" && report.routeLabels[route.label] == "application_sso") {
                require(mode == Mode.sso && route.policy == "AUTH" && route.process == "qbittorrent" && route.port == 8080 && route.special == "qbittorrent")
                return route.copy(policy = "APP", special = "qbittorrent-oidc")
            }
            if (route.label in setOf("mastodon", "social") && report.routeLabels[route.label] == "application_sso") {
                require(mode == Mode.sso && route.policy == "APP" && route.process == "social" && route.port == 8443 && route.tlsName == "social")
                return route.copy(special = "social-oidc")
            }
            if (route.label in setOf("seafile", "files") && report.routeLabels[route.label] in setOf("native","application_sso")) {
                require(route.policy == "GROUP" && route.special == "seafile" && route.process == "seafile-files" && route.port == 8443)
                return route.copy(policy="APP",special=if (mode==Mode.direct) "seafile-direct" else "seafile-oidc",groups=null)
            }
            if (route.label == "jupyterhub" && report.routeLabels[route.label] in setOf("application_sso","native")) {
                require(route == CanonicalIngressRoute(label="jupyterhub", host="notebooks.datamancy.net", policy="GROUP",
                    process="hub", network="hub-web", port=8443, special="jupyterhub", tlsName="hub", caInput="hub-ca.pem", groups="admins|operators|developers"))
                return route.copy(policy="APP", special=if (mode == Mode.sso) "hub-oidc" else "hub-direct", groups=null)
            }
            if (route.label == "jellyfin" && mode == Mode.sso && report.routeLabels[route.label] == "application_sso") {
                require(route == CanonicalIngressRoute(label="jellyfin", host="jellyfin.datamancy.net", policy="APP",
                    process="jellyfin", network="media-web", port=8096, special="jellyfin"))
                return route.copy(special="media-oidc")
            }
            if (route.label == "homeassistant" && mode == Mode.sso && report.routeLabels[route.label] == "application_sso") {
                require(route == CanonicalIngressRoute(label="homeassistant", host="home.datamancy.net", policy="GROUP",
                    process="homeassistant", network="home-web", port=8123, special="homeassistant", groups="admins|operators|users"))
                return route.copy(policy="APP", special="home-oidc", groups=null)
            }
            if (route.label == "grafana" && mode == Mode.sso && report.routeLabels[route.label] == "application_sso") {
                require(route == CanonicalIngressRoute(label="grafana", host="grafana.datamancy.net", policy="GROUP",
                    process="grafana", network="grafana-web", port=3000, special="grafana", groups="admins|operators"))
                return route.copy(policy="APP", special="grafana-oidc", groups=null)
            }
            if ((mode != Mode.direct && !workplace) || report.routeLabels[route.label] != "native") return route
            if (route.label in setOf("firefly", "firefly-importer")) {
                val ledger = route.label == "firefly"; val app = route.label
                require(route == CanonicalIngressRoute(label=app, host="$app.datamancy.net", policy="APP", process="$app-sso",
                    network="$app-web", port=4180, special=if (ledger) "finance" else "finance-importer"))
                return route.copy(process=app, port=8080, special=if (ledger) "finance-direct" else "finance-importer-direct")
            }
            if (route.label == "grafana") {
                require(route == CanonicalIngressRoute(label="grafana", host="grafana.datamancy.net", policy="GROUP",
                    process="grafana", network="grafana-web", port=3000, special="grafana", groups="admins|operators"))
                return route.copy(policy="APP", special="grafana-direct", groups=null)
            }
            if (route.label != "erpnext") return route
            require(route == CanonicalIngressRoute(label="erpnext", host="erp.datamancy.net", policy="GROUP",
                process="erp", network="erp-web", port=8443, special="erpnext", tlsName="erp", caInput="erp-ca.pem", groups="admins|operators"))
            return route.copy(policy="APP", special="erpnext-direct", groups=null)
        }
        fun permits(route: CanonicalIngressRoute): Boolean {
            val tier = report.routeLabels[route.label] ?: return false
            require(when (tier) {
                "gateway" -> route.special == "auth-gateway"
                "issuer" -> route.special == "identity"
                "keycloak_gate", "gated_application_sso" -> route.policy in setOf("GROUP", "AUTH")
                else -> route.policy in setOf("APP", "NATIVE")
            }) { "${route.label}: policy ${route.policy} is not $tier" }
            return true
        }
        fun verifyLabels(routes: List<Pair<String,CanonicalIngressRoute>>) {
            val available = routes.filter { (owner, route) -> definitions.values.any { it.product == owner } && permits(route) }
            require(available.map { it.second.label }.toSet() == report.routeLabels.keys) {
                "Missing bound routes: ${report.routeLabels.keys - available.map { it.second.label }.toSet()}" }
        }
        fun json() = Json.encodeToString(Report.serializer(), report) + "\n"
    }

    fun resolve(version: Int, choice: String?, roots: List<String>, load: (String) -> GraphFragment): Plan? =
        resolve(version, choice, roots, false, load)

    fun resolve(version: Int, choice: String?, roots: List<String>, fullStack: Boolean, load: (String) -> GraphFragment): Plan? =
        resolve(version, choice, roots, fullStack, null, load)

    fun resolve(version: Int, choice: String?, roots: List<String>, fullStack: Boolean, bao: String?, load: (String) -> GraphFragment): Plan? =
        resolve(version, choice, roots, fullStack, bao, false, load)

    fun resolve(version: Int, choice: String?, roots: List<String>, fullStack: Boolean, bao: String?, workplace: Boolean, load: (String) -> GraphFragment): Plan? {
        require(!workplace || (version == 2 && choice == "sso" && !fullStack && bao == null && roots == workplaceRoots)) {
            "Workplace requires the fixed disposable native client selection"
        }
        if (bao != null) require(version == 2 && choice == "sso" && bao in setOf("human", "parity") &&
            (fullStack || roots == listOf(GuestOpenBaoAuth.ref))) { "Invalid disposable Bao selection" }
        if (fullStack) require(version == 2 && choice == "sso" && roots.toSet() == catalog.keys) {
            "Full-stack SSO requires the complete pinned catalog; no partial selection or mode fallback"
        }
        require(roots.isNotEmpty() && roots.distinct() == roots) { "Select distinct journey roots" }
        if (version == 1) { require(choice == null) { "authMode requires selection schema 2" }; return null }
        require(version == 2) { "Unknown guest selection schema $version" }
        val mode = Mode.entries.singleOrNull { it.name == choice } ?: errorMode()
        val pins = catalog.keys.associateBy { it.split('/')[1] }
        val journeys = sortedMapOf<String,String>(); val labels = sortedMapOf<String,String>(); val needed = sortedSetOf<String>()
        fun grant(label: String, tier: String) {
            require(labels.putIfAbsent(label,tier).let { it == null || it == tier }) { "Conflicting route policy at $label" }
        }
        fun journey(ref: String, visiting: Set<String>) {
            val module = requireNotNull(catalog[ref]) { "No $mode capability declaration for $ref" }
            require(ref !in visiting) { "Journey parent cycle at $ref" }
            if (bao != null && ref == GuestOpenBaoAuth.ref) {
                require(module.kind == Kind.operator && module.sso == null)
                journeys[ref] = "private_bao_$bao"
                needed += ref
                return
            }
            val direct = mode == Mode.direct || (workplace && ref in workplaceDirect)
            val entry = requireNotNull(if (!direct) module.sso else module.direct) { "$ref has no $mode user entry (${module.kind})" }
            if (ref in journeys) return
            module.parent?.let { journey(pins.getValue(it), visiting + ref) }
            val tier = when {
                module.kind == Kind.parent -> "via:${module.parent}"
                direct -> "native"
                module.kind == Kind.gate -> "keycloak_gate"
                module.kind == Kind.issuer -> "issuer"
                module.kind == Kind.operator -> "scoped_operator_sso"
                else -> "application_sso"
            }
            journeys[ref] = tier
            if (!module.providedByParent) needed += ref
            else require(entry.routes.isEmpty() && entry.gatedRoutes.isEmpty() && entry.requires.isEmpty())
            needed += entry.requires.map(pins::getValue)
            entry.routes.forEach { grant(it,tier) }
            entry.gatedRoutes.forEach { grant(it,"gated_application_sso") }
        }
        val journeyRoots = if (fullStack) roots.filter { catalog.getValue(it).sso != null || (bao != null && it == GuestOpenBaoAuth.ref) } else roots
        journeyRoots.sorted().forEach { journey(it, emptySet()) }
        // Include infrastructure and sealed operators without manufacturing an SSO journey or grant.
        if (fullStack) needed += roots.filter { catalog.getValue(it).sso == null }
        if (mode == Mode.sso) {
            // Pinned shared issuer, verification mail and maintained OIDC gateway, once per stack.
            needed += listOf("keycloak", "keycloak-auth-gateway", "mailserver").map(pins::getValue)
            grant("keycloak", "issuer"); grant("keycloak-auth", "gateway")
        }
        val definitions = sortedMapOf<String,GraphFragment>(); val caps = sortedMapOf<String,List<String>>()
        fun include(ref: String) {
            if (ref in definitions) return
            val module = catalog.getValue(ref); val raw = load(ref)
            require(pins[raw.product] == ref && ref.endsWith("/r${raw.revision}")) { "Unexpected fragment at $ref" }
            require(mode != Mode.direct || raw.product !in setOf("keycloak", "keycloak-auth-gateway")) { "$ref requires identity infrastructure in direct mode" }
            val appMode = if (workplace && ref in workplaceDirect) Mode.direct else mode
            val f = when (module.projection) {
                Projection.unchanged -> if (bao != null && ref == GuestOpenBaoAuth.ref) GuestOpenBaoAuth.project(raw) else raw
                Projection.edge -> GuestIngressWiring.authEdge(raw, mode)
                Projection.mas -> GuestElementAuth.project(raw, mode)
                Projection.chores -> GuestChoreAuth.project(raw, appMode, fullStack)
                Projection.desk -> GuestDeskAuth.project(raw, mode)
                Projection.forgejo -> GuestForgejoAuth.project(raw, mode)
                Projection.grafana -> GuestGrafanaAuth.project(raw, appMode)
                Projection.home -> GuestHomeAuth.project(raw, mode)
                Projection.media -> GuestMediaAuth.project(raw, mode, fullStack)
                Projection.hub -> GuestHubRoster.project(raw, mode, fullStack)
                Projection.social -> GuestSocialAuth.project(raw, mode)
                Projection.files -> GuestFilesAuth.project(raw, mode)
                Projection.board -> GuestBoardAuth.project(raw, mode)
                Projection.transfer -> GuestTransferAuth.project(raw, mode)
                Projection.groupware -> GuestGroupwareAuth.project(raw, appMode)
                Projection.wiki -> GuestWiki.project(raw, mode)
                Projection.rtc -> if (mode == Mode.sso) raw else {
                    require(raw.id == "private-livekit-matrix-rtc" && raw.revision == 1)
                    fun phase(p: FragmentPhaseGraph) = p.copy(dependencies=p.dependencies.mapValues { (_,d) -> d-"keycloak" })
                    raw.copy(providers=raw.providers-"keycloak", providerProcesses=raw.providerProcesses-"keycloak",
                        inputs=raw.inputs.filterNot { it.name=="identity-ca.pem" }, processes=raw.processes.map { p ->
                            p.copy(files=p.files.filterNot { it.file=="identity-ca.pem" }) },
                        install=phase(raw.install), restore=phase(raw.restore)).validate()
                }
                Projection.finance -> GuestFireflyImporterWiring.auth(raw, appMode)
                Projection.decisions -> GuestCrowdsecAuth.project(raw, mode)
            }
            definitions[ref] = f // Product network edges can be mutual; process dependencies are validated after wiring.
            // Database projection runs after native/SSO wiring. Resolve its provider even for a direct-only site.
            if (GuestPostgres.required(f.product)) include(pins.getValue("postgres"))
            for ((id, grants) in module.capabilities) require(f.processes.any { it.id == id } && caps.put(id, grants) == null)
            for (provider in f.providers.sorted()) include(requireNotNull(pins[provider]) { "Unpinned provider $provider required by $ref" })
        }
        needed.forEach(::include)
        for (ref in journeys.keys.filter { catalog.getValue(it).providedByParent }) {
            val parent = definitions.getValue(pins.getValue(requireNotNull(catalog.getValue(ref).parent)))
            require(parent.processes.any { it.artifact == ref.split('/')[1] && !it.oneShot }) { "Parent does not ship the worker for $ref" }
        }
        return Plan(mode, definitions, Report(mode.name, journeyRoots.sorted(), journeys, definitions.keys.toList(), labels, caps), workplace)
    }
    private fun errorMode(): Nothing = throw IllegalArgumentException("schema 2 requires stack authMode sso or direct")
}
