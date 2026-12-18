package net.datamancy.platform

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Compatibility wire format. Only the profile decoder expands disposable fixture presets. */
@Serializable internal data class GuestSelection(val schemaVersion: Int, val fragments: List<String>,
    val imageFileCapabilities: Map<String, List<String>> = emptyMap(),
    val referenceModules: List<String> = emptyList(), val disposableMasChat: Boolean = false,
    val disposableElementChat: Boolean = false, val disposableGrafanaRoster: Boolean = false,
    val disposableQbittorrentPeer: Boolean = false, val disposableErpRoster: Boolean = false,
    val disposableSearchRoster: Boolean = false, val disposableWebSearch: Boolean = false,
    val disposableSearchClient: Boolean = false,
    val disposableSearchLanes: Boolean = false,
    val disposableFinanceRoster: Boolean = false,
    val disposableFinanceTokens: Boolean = false,
    val disposableChoreRoster: Boolean = false, val disposableLocalMail: Boolean = false,
    val disposableForgejoRoster: Boolean = false, val disposableHomeRoster: Boolean = false,
    val disposableMediaRoster: Boolean = false,
    val disposableSocialRoster: Boolean = false,
    val disposableWikiTokens: Boolean = false,
    val disposableGrafanaTokens: Boolean = false,
    val disposableBoardRoster: Boolean = false,
    val disposableOpenBao: String? = null,
    val fullStack: Boolean = false, val authMode: String? = null,
    val disposableLaneReview: Boolean = false, val disposableWorkplace: Boolean = false)

internal data class GuestRosters(val nativeGrafana: Boolean, val nativeChores: Boolean,
    val nativeFinance: Boolean, val nativeErp: Boolean)

internal object GuestProfiles {
    fun decode(text: String): GuestSelection {
        val request = Json.decodeFromString<GuestSelection>(text)
        if (request.disposableWebSearch || request.disposableSearchClient || request.disposableSearchLanes) require(
            request == GuestSelection(2, listOf("v3/searxng/r1"), disposableSearchRoster = true,
                disposableWebSearch = true, authMode = "sso", disposableSearchLanes = request.disposableSearchLanes,
                disposableSearchClient = request.disposableSearchClient || request.disposableSearchLanes)) {
            "Web search diagnostic requires the isolated generated SSO search roster"
        }
        if (request.disposableFinanceTokens) require(request == GuestSelection(2, listOf("v3/firefly-iii/r5"),
            disposableFinanceTokens = true, disposableFinanceRoster = true, authMode = "direct")) {
            "Personal tokens require the isolated disposable Firefly direct profile"
        }
        if (request.disposableGrafanaTokens) require(request == GuestSelection(2, listOf("v3/grafana/r3"),
            disposableGrafanaTokens = true, disposableGrafanaRoster = true, authMode = "direct")) {
            "Service tokens require the isolated disposable Grafana direct profile"
        }
        if (request.disposableWikiTokens) require(request == GuestSelection(2, listOf("v3/wikijs/r1"),
            disposableWikiTokens = true, authMode = "sso")) { "Wiki token diagnostics require isolated Wiki SSO" }
        val bao = request.disposableOpenBao
        if (bao != null) require(request == GuestSelection(2, request.fragments, disposableOpenBao = bao,
            fullStack = request.fullStack, authMode = "sso")) { "No mixed disposable Bao overrides" }
        // The qualification profile is fixed, not a mix-and-match production roster.
        // In particular, it never opts in to torrent peers or to SMTP submission for draft actors.
        val workplace = request.disposableWorkplace
        val selected = if (workplace) {
            require(request == GuestSelection(2, GuestAuthGraph.workplaceRoots, authMode = "sso", disposableWorkplace = true)) {
                "Workplace requires the fixed disposable native client selection"
            }
            request.copy(disposableElementChat = true, disposableBoardRoster = true, disposableForgejoRoster = true,
                disposableWikiTokens = true, disposableLocalMail = true, disposableChoreRoster = true,
                disposableSearchRoster = true, disposableWebSearch = true, disposableSearchClient = true,
                disposableSearchLanes = true, disposableGrafanaRoster = true, disposableGrafanaTokens = true,
                disposableFinanceRoster = true, disposableFinanceTokens = true, disposableHomeRoster = true,
                disposableMediaRoster = true, disposableSocialRoster = true)
        } else if (request.disposableLaneReview) {
            require(request == GuestSelection(2, listOf("v3/element/r2", "v2/forgejo/r5"), authMode = "sso",
                disposableLaneReview = true)) { "Lane review requires only the pinned Element and Forgejo SSO roots" }
            request.copy(disposableElementChat = true, disposableForgejoRoster = true)
        } else if (!request.fullStack) request else {
            require(request == GuestSelection(request.schemaVersion, request.fragments, disposableOpenBao = bao, fullStack = true, authMode = request.authMode)) {
                "Full-stack qualification cannot be combined with individual commissioning overrides"
            }
            request.copy(disposableElementChat = true, disposableGrafanaRoster = true, disposableErpRoster = true,
                disposableSearchRoster = true, disposableFinanceRoster = true, disposableChoreRoster = true,
                disposableForgejoRoster = true, disposableHomeRoster = true, disposableMediaRoster = true,
                disposableSocialRoster = true, disposableBoardRoster = true)
        }
        require(selected.fragments.isNotEmpty() &&
            selected.fragments.distinct().size == selected.fragments.size) { "Select distinct canonical fragment paths" }
        return selected
    }

    fun validate(selected: GuestSelection, auth: GuestAuthGraph.Plan?, boot: List<GraphFragment>): GuestRosters {
        val chatProfile = selected.disposableMasChat || selected.disposableElementChat
        val workplace = selected.disposableWorkplace
        val nativeGrafana = selected.disposableGrafanaRoster && auth?.report?.routeLabels["grafana"] == "native"
        require(!selected.disposableGrafanaRoster || nativeGrafana || ((!chatProfile || selected.fullStack) && GuestGrafanaRoster.available(boot))) {
            "Disposable Grafana roster requires its canonical private mail, issuer, ingress and metrics closure without a mandatory chat roster"
        }
        val disposableProfiles = listOf(chatProfile, selected.disposableGrafanaRoster, selected.disposableQbittorrentPeer, selected.disposableErpRoster, selected.disposableSearchRoster, selected.disposableFinanceRoster, selected.disposableChoreRoster, selected.disposableLocalMail, selected.disposableForgejoRoster, selected.disposableHomeRoster, selected.disposableMediaRoster, selected.disposableSocialRoster, selected.disposableBoardRoster)
        require(!selected.disposableBoardRoster || (auth?.mode == GuestAuthGraph.Mode.sso &&
            boot.any(GuestBoardAuth::wired) && GuestOwnerMail.available(boot))) { "Board SSO roster requires private issuer verification mail" }
        require(!selected.disposableSocialRoster || (auth?.mode == GuestAuthGraph.Mode.sso &&
            boot.any(GuestSocialAuth::wired) && GuestOwnerMail.available(boot))) { "Social SSO roster requires private issuer verification mail" }
        require(!selected.disposableMediaRoster || (auth?.mode == GuestAuthGraph.Mode.sso &&
            boot.any(GuestMediaAuth::wired) && GuestOwnerMail.available(boot))) { "Media SSO roster requires private issuer verification mail" }
        require(!selected.disposableHomeRoster || (auth?.mode == GuestAuthGraph.Mode.sso &&
            boot.any(GuestHomeAuth::wired) && GuestOwnerMail.available(boot))) { "Home Assistant resident roster requires the generated OIDC stack and private verification mail" }
        require(!selected.disposableLocalMail || (GuestFederationSiteInputs.sogoDraftsCapable(boot) && boot.any { it.id == "private-caddy" && it.revision == 3 })) { "Local mail journey requires private SOGo, Stalwart and ingress" }
        val nativeChores = (workplace || auth?.mode == GuestAuthGraph.Mode.direct) && selected.disposableChoreRoster
        require(!selected.disposableChoreRoster || (boot.any { it.id == "private-donetick" && it.revision == 3 } &&
            boot.any { it.id == "private-caddy" && it.revision == 3 } && (if (nativeChores) "donetick-native" in auth!!.report.routeLabels
            else GuestOwnerMail.available(boot) && boot.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }))) {
            "Chore roster requires a selected DoneTick entrance and its authentication providers"
        }
        val nativeFinance = selected.disposableFinanceRoster && (workplace || auth?.mode == GuestAuthGraph.Mode.direct) && boot.any(GuestFireflyImporterWiring::native)
        require(!selected.disposableFinanceRoster || nativeFinance || (GuestOwnerMail.available(boot) &&
            boot.any { it.id == "private-firefly-iii" && it.revision == 5 } && boot.any { it.id == "private-caddy" && it.revision == 3 })) {
            "Finance roster requires the private finance, ingress, issuer and verification mail selection"
        }
        require(!selected.disposableSearchRoster || (GuestOwnerMail.available(boot) &&
            boot.any { it.id == "private-searxng" && it.revision == 1 } && boot.any { it.id == "private-caddy" && it.revision == 3 } &&
            boot.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 })) { "Search roster requires the private search, ingress, issuer and mail closure" }
        require(selected.fullStack || workplace || selected.disposableLaneReview || disposableProfiles.count { it } <= 1) { "Select at most one disposable commissioning profile" }
        require(!selected.disposableQbittorrentPeer || (GuestOwnerMail.available(boot) &&
            boot.any { it.id == "private-qbittorrent" && it.revision == 1 })) {
            "Disposable qBittorrent peer requires qBittorrent r1 and canonical private owner mail"
        }
        val nativeErp = selected.disposableErpRoster && auth?.mode == GuestAuthGraph.Mode.direct && auth.report.routeLabels["erpnext"] == "native"
        require(!selected.disposableErpRoster || nativeErp || GuestBusinessSiteInputs.erpRosterAvailable(boot)) {
            "Disposable ERP roster requires the selected ERP r1 and canonical private owner mail"
        }
        return GuestRosters(nativeGrafana, nativeChores, nativeFinance, nativeErp)
    }
}
