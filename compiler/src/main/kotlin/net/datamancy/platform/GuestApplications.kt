package net.datamancy.platform

/** Reviewed Kotlin only. An adapter receives its own fragment, never another product's graph. */
internal data class GuestApplication(
    val ref: String,
    val projection: String,
    val client: GuestRealmClient? = null,
    val inputs: GuestApplicationInputs? = null,
    val units: (RuntimeProcess) -> GuestUnitRequest? = { null },
    val project: (GraphFragment, GuestAuthGraph.Mode, Boolean) -> GraphFragment,
)

internal class GuestApplications(bindings: List<GuestApplication>) {
    val realm = GuestRealm(bindings)
    val rosters = bindings.mapNotNull { it.inputs?.roster }.sortedBy { it.key }
    private val byProduct = bindings.associateBy {
        require(it.ref.matches(Regex("v[23]/[a-z][a-z0-9-]{0,39}/r[1-9][0-9]*"))) { "Invalid application reference" }
        it.ref.split('/')[1]
    }
    private val byRef = bindings.associateBy { it.ref }

    init {
        require(rosters.distinctBy { it.key }.size == rosters.size)
        require(byProduct.size == bindings.size && byRef.size == bindings.size) { "Duplicate guest application binding" }
        require(bindings.all { it.projection.matches(Regex("[a-z][a-z0-9-]*")) && it.projection != "unchanged" })
    }

    fun inputs(f: GraphFragment): GuestApplicationInputs? {
        val app = byProduct[f.product] ?: return null
        val inputs = app.inputs ?: return null
        require(app.ref.endsWith("/r${f.revision}") && f.id == inputs.fragmentId) { "Unexpected fragment for ${app.ref}" }
        return inputs
    }

    fun initialize(f: GraphFragment, spec: GuestDeployment): GuestDeployment {
        val init = inputs(f)?.initializer ?: return spec
        val original = spec.processes.single { it.id == init.id }
        require(original.oneShot)
        val updated = init.prepare(f, original)
        require(updated.oneShot && updated.id == original.id && updated.networks == original.networks)
        return spec.copy(processes = spec.processes.map { if (it.id == init.id) updated else it })
    }

    fun unitPlan(definitions: List<GuestDefinition>, spec: GuestDeployment): GuestUnitPlan {
        val owners = mutableMapOf<String, GuestApplication>()
        for (definition in definitions) {
            val app = byRef[definition.ref] ?: continue
            for (p in definition.fragment.processes) require(owners.put(p.id, app) == null)
        }
        val requests = spec.processes.mapNotNull { p -> owners[p.id]?.units?.invoke(p)?.let { p.id to it } }
        return GuestUnitPlan(spec, requests.toMap())
    }

    fun validate(projections: Map<String, String>) {
        require(projections.filterValues { it != "unchanged" } == byRef.mapValues { it.value.projection }) {
            "Missing, unreviewed or stale guest application binding"
        }
    }

    fun project(ref: String, raw: GraphFragment, mode: GuestAuthGraph.Mode, fullStack: Boolean): GraphFragment {
        val app = byRef[ref] ?: return raw
        require(ref.split('/')[1] == raw.product && ref.endsWith("/r${raw.revision}")) { "Wrong fragment for $ref" }
        return app.project(raw, mode, fullStack).also {
            require(it.id == raw.id && it.revision == raw.revision && it.product == raw.product) {
                "Projection changed fragment identity: $ref"
            }
        }
    }
}

/** Only specializations are registered here. Data-only applications stay in the reviewed graph. */
internal val guestApplications = GuestApplications(listOf(
    GuestApplication("v3/caddy/r3", "edge") { f, mode, _ -> GuestIngressWiring.authEdge(f, mode) },
    GuestApplication("v3/crowdsec/r1", "decisions") { f, mode, _ -> GuestCrowdsecAuth.project(f, mode) },
    GuestApplication("v3/donetick/r3", "chores",
        GuestRealmClient("donetick", 120, GuestChoreAuth::wired, GuestChoreAuth::client), project = GuestChoreAuth::project),
    GuestApplication("v3/erpnext/r1", "desk",
        GuestRealmClient(GuestDeskAuth.clientId, 110, GuestDeskAuth::wired, GuestDeskAuth::client)) { f, mode, _ -> GuestDeskAuth.project(f, mode) },
    GuestApplication("v3/firefly-iii/r5", "finance") { f, mode, _ -> GuestFireflyImporterWiring.auth(f, mode) },
    GuestApplication("v2/forgejo/r5", "forgejo",
        GuestRealmClient(GuestForgejoAuth.clientId, 10, GuestForgejoAuth::wired, GuestForgejoAuth::client, "forgejo-web")) { f, mode, _ -> GuestForgejoAuth.project(f, mode) },
    GuestApplication("v3/grafana/r3", "grafana",
        GuestRealmClient(GuestGrafanaAuth.clientId, 100, GuestGrafanaAuth::wired, GuestGrafanaAuth::client, "grafana-web", aliasOrder = 15)) { f, mode, _ -> GuestGrafanaAuth.project(f, mode) },
    GuestApplication("v3/homeassistant/r1", "home",
        GuestRealmClient(GuestHomeAuth.clientId, 20, GuestHomeAuth::wired, GuestHomeAuth::client, "home-web"),
        inputs = GuestHomeAuth.contribution, units = HomeAssistantRuntime::unitRequest) { f, mode, _ -> GuestHomeAuth.project(f, mode) },
    GuestApplication("v3/jellyfin/r1", "media",
        GuestRealmClient(GuestMediaAuth.clientId, 30, GuestMediaAuth::wired, GuestMediaAuth::client, "media-web"), project = GuestMediaAuth::project),
    GuestApplication("v3/jupyterhub/r1", "hub",
        GuestRealmClient(GuestHubRoster.clientId, 90, GuestHubRoster::oidc, GuestHubRoster::client), project = GuestHubRoster::project),
    GuestApplication("v3/livekit/r1", "rtc", units = GuestRtcAuth::unitRequest) { f, mode, _ -> GuestRtcAuth.project(f, mode) },
    GuestApplication("v3/mastodon/r5", "social",
        GuestRealmClient(GuestSocialAuth.clientId, 40, GuestSocialAuth::wired, GuestSocialAuth::client, "mastodon-web")) { f, mode, _ -> GuestSocialAuth.project(f, mode) },
    GuestApplication("v3/matrix-authentication-service/r3", "mas") { f, mode, _ -> GuestElementAuth.project(f, mode) },
    GuestApplication("v3/planka/r2", "board",
        GuestRealmClient(GuestBoardAuth.clientId, 60, GuestBoardAuth::wired, GuestBoardAuth::client, "planka-web"),
        inputs = GuestBoardAuth.contribution) { f, mode, _ -> GuestBoardAuth.project(f, mode) },
    GuestApplication("v3/qbittorrent/r1", "transfer",
        GuestRealmClient(GuestTransferAuth.clientId, 70, GuestTransferAuth::wired, GuestTransferAuth::client)) { f, mode, _ -> GuestTransferAuth.project(f, mode) },
    GuestApplication("v3/seafile/r2", "files",
        GuestRealmClient(GuestFilesAuth.clientId, 50, GuestFilesAuth::wired, GuestFilesAuth::client, "seafile-web")) { f, mode, _ -> GuestFilesAuth.project(f, mode) },
    GuestApplication("v3/sogo/r2", "groupware",
        GuestRealmClient(GuestGroupwareAuth.clientId, 80, GuestGroupwareAuth::wired, GuestGroupwareAuth::client)) { f, mode, _ -> GuestGroupwareAuth.project(f, mode) },
    GuestApplication("v3/wikijs/r1", "wiki") { f, mode, _ -> GuestWiki.project(f, mode) },
))

/** In deployed HBA order. Database-only consumers need no authentication projection. */
internal val guestDatabases by lazy {
    linkedMapOf(
        "v3/donetick/r3" to GuestChoreAuth.database,
        "v3/grafana/r3" to GuestGrafanaAuth.database,
        "v3/jupyterhub/r1" to GuestHubRoster.database,
        "v3/homeassistant/r1" to GuestHomeAuth.database,
        "v3/crowdsec/r1" to GuestCrowdsecAuth.database,
        "v3/mastodon-rss-publisher/r1" to GuestRssPublisherSource.database,
        "v3/searxng/r1" to GuestWebSearch.database,
    ).also { requests ->
        require(requests.keys.distinctBy { it.split('/')[1] }.size == requests.size)
        require(requests.values.distinctBy { it.db }.size == requests.size)
    }
}
