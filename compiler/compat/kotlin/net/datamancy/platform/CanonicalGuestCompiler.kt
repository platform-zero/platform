package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Offline compiler for canonical Debian guests, not a host admission path. */
internal object CanonicalGuestCompiler {
    private fun AcquiredImage.matchesGuestPin(config: String, manifest: String): Boolean =
        os == "linux" && architecture == "amd64" && imageId == config && selectedManifestDigest == "sha256:$manifest"
    @Serializable private data class Selection(val schemaVersion: Int, val fragments: List<String>,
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
    @Serializable private data class ManualTask(val schemaVersion: Int, val id: String, val lifecycle: String,
        val entrypoint: String, val artifact: String, val imageConfigId: String, val repositoryVolume: String,
        val network: String, val operations: List<String>)
    private data class Definition(val ref: String, val fragment: GraphFragment, val taskBytes: ByteArray? = null)
    private val fragmentPath = Regex("v[23]/([a-z][a-z0-9-]{0,39})/r([1-9][0-9]*)")

    private fun load(ref: String): Definition {
        val path = fragmentPath.matchEntire(ref) ?: error("Expected normalized v2/v3 fragment path: $ref")
        val resource = CanonicalGuestCompiler::class.java.getResourceAsStream("/fragments/$ref/fragment.yaml")
            ?: error("No canonical fragment at $ref")
        val fragment = resource.use { GraphFragment.lint(it.readAllBytes()) }.also {
            require(it.product == path.groupValues[1] && it.revision.toString() == path.groupValues[2]) {
                "Canonical fragment product/revision differs from its path: $ref"
            }
        }
        val task = CanonicalGuestCompiler::class.java.getResourceAsStream("/fragments/$ref/task.json")
            ?.use { it.readAllBytes() }
        require((fragment.product == "kopia") == (task != null)) { "Missing or unsupported manual task: $ref" }
        return Definition(ref, fragment, task)
    }

    fun compile(selectionFile: Path, ociDir: Path, output: Path, skopeo: String) {
        val request = Json.decodeFromString<Selection>(Files.readString(selectionFile))
        if (request.disposableWebSearch || request.disposableSearchClient || request.disposableSearchLanes) require(
            request == Selection(2, listOf("v3/searxng/r1"), disposableSearchRoster = true,
                disposableWebSearch = true, authMode = "sso", disposableSearchLanes = request.disposableSearchLanes,
                disposableSearchClient = request.disposableSearchClient || request.disposableSearchLanes)) {
            "Web search diagnostic requires the isolated generated SSO search roster"
        }
        if (request.disposableFinanceTokens) require(request == Selection(2, listOf("v3/firefly-iii/r5"),
            disposableFinanceTokens = true, disposableFinanceRoster = true, authMode = "direct")) {
            "Personal tokens require the isolated disposable Firefly direct profile"
        }
        if (request.disposableGrafanaTokens) require(request == Selection(2, listOf("v3/grafana/r3"),
            disposableGrafanaTokens = true, disposableGrafanaRoster = true, authMode = "direct")) {
            "Service tokens require the isolated disposable Grafana direct profile"
        }
        if (request.disposableWikiTokens) require(request == Selection(2, listOf("v3/wikijs/r1"),
            disposableWikiTokens = true, authMode = "sso")) { "Wiki token diagnostics require isolated Wiki SSO" }
        val bao = request.disposableOpenBao
        if (bao != null) require(request == Selection(2, request.fragments, disposableOpenBao = bao,
            fullStack = request.fullStack, authMode = "sso")) { "No mixed disposable Bao overrides" }
        // The qualification profile is fixed, not a mix-and-match production roster.
        // In particular, it never opts in to torrent peers or to SMTP submission for draft actors.
        val workplace = request.disposableWorkplace
        val selected = if (workplace) {
            require(request == Selection(2, GuestAuthGraph.workplaceRoots, authMode = "sso", disposableWorkplace = true)) {
                "Workplace requires the fixed disposable native client selection"
            }
            request.copy(disposableElementChat = true, disposableBoardRoster = true, disposableForgejoRoster = true,
                disposableWikiTokens = true, disposableLocalMail = true, disposableChoreRoster = true,
                disposableSearchRoster = true, disposableWebSearch = true, disposableSearchClient = true,
                disposableSearchLanes = true, disposableGrafanaRoster = true, disposableGrafanaTokens = true,
                disposableFinanceRoster = true, disposableFinanceTokens = true, disposableHomeRoster = true,
                disposableMediaRoster = true, disposableSocialRoster = true)
        } else if (request.disposableLaneReview) {
            require(request == Selection(2, listOf("v3/element/r2", "v2/forgejo/r5"), authMode = "sso",
                disposableLaneReview = true)) { "Lane review requires only the pinned Element and Forgejo SSO roots" }
            request.copy(disposableElementChat = true, disposableForgejoRoster = true)
        } else if (!request.fullStack) request else {
            require(request == Selection(request.schemaVersion, request.fragments, disposableOpenBao = bao, fullStack = true, authMode = request.authMode)) {
                "Full-stack qualification cannot be combined with individual commissioning overrides"
            }
            request.copy(disposableElementChat = true, disposableGrafanaRoster = true, disposableErpRoster = true,
                disposableSearchRoster = true, disposableFinanceRoster = true, disposableChoreRoster = true,
                disposableForgejoRoster = true, disposableHomeRoster = true, disposableMediaRoster = true,
                disposableSocialRoster = true, disposableBoardRoster = true)
        }
        require(selected.fragments.isNotEmpty() &&
            selected.fragments.distinct().size == selected.fragments.size) { "Select distinct canonical fragment paths" }
        val cache = mutableMapOf<String, Definition>()
        fun definition(ref: String) = cache.getOrPut(ref) { load(ref) }
        val auth = GuestAuthGraph.resolve(selected.schemaVersion, selected.authMode, selected.fragments, selected.fullStack, bao, workplace) { definition(it).fragment }
        if (auth != null) require(selected.imageFileCapabilities.isEmpty()) { "Capabilities belong to the resolved module" }
        val capabilities = auth?.report?.capabilities ?: selected.imageFileCapabilities
        val source = auth?.definitions?.map { (ref, fragment) -> definition(ref).copy(fragment = fragment) }
            ?: selected.fragments.sorted().map(::definition)
        val fragments = source.filter { it.taskBytes == null }.map {
            GuestPostgres.project(GuestPortalWiring.project(GuestFireflyImporterWiring.project(GuestErpWiring.project(it.fragment))), selected.disposableWebSearch)
        }
        require(!(selected.disposableMasChat && selected.disposableElementChat)) { "Select exactly one disposable Matrix roster" }
        val chatProfile = selected.disposableMasChat || selected.disposableElementChat
        val nativeMatrix = fragments.any(GuestElementAuth::native)
        require(!nativeMatrix || !chatProfile) { "Issuer roster cannot commission native MAS members" }
        val peers = if (chatProfile || nativeMatrix) GuestMasPeer.wire(fragments) else fragments
        val wired = GuestIngressWiring.project(GuestOwnerMail.wire(GuestSocialSiteInputs.wire(peers)), auth).associateBy { it.product }
        val loaded = source.map { if (it.taskBytes == null) it.copy(fragment = wired.getValue(it.fragment.product)) else it }
        val definitions = loaded.map { it.fragment }
        val boot = loaded.filter { it.taskBytes == null }.map { it.fragment }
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
        val attachments = validateClosure(boot)
        val missing = definitions.flatMap { it.artifacts }.distinct().sorted().filterNot {
            Files.isRegularFile(ociDir.resolve("$it.oci"), NOFOLLOW_LINKS)
        }
        val gaps = buildList {
            if (selected.referenceModules.isNotEmpty()) add("Reference modules without executable fragments: ${selected.referenceModules.joinToString()}")
            if (missing.isNotEmpty()) add("Missing OCI archives under $ociDir: " + missing.joinToString { "$it.oci" })
        }
        require(gaps.isEmpty()) { gaps.joinToString("\n") }
        require(Files.notExists(output, NOFOLLOW_LINKS)) { "Bundle output must be a new directory: $output" }
        val artifacts = definitions.flatMap { it.artifacts }.distinct().sorted()
        val stage = Files.createTempDirectory(output.toAbsolutePath().parent, ".p0-canonical-")
        try {
            val images = Files.createDirectory(stage.resolve("images"))
            val verified = artifacts.map { artifact ->
                val source = ociDir.resolve("$artifact.oci")
                require(Files.isRegularFile(source, NOFOLLOW_LINKS)) { "Missing OCI archive: $source" }
                val archive = Files.copy(source, images.resolve("$artifact.oci"), NOFOLLOW_LINKS)
                acquired(artifact, archive, skopeo)
            }
            if (bao != null) require(GuestOwnerMail.available(boot) && verified.single { it.product == "openbao" }.matchesGuestPin(
                "2c755623159d92d5249a3553583ac48c3ebf53e2f4bf0c887384ae8c940df83e",
                "b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b")) { "Expected private Bao 2.7.3 and verification mail" }
            val wiki3 = auth != null && verified.any(GuestWikiV3::matches)
            require(!selected.disposableWikiTokens || (wiki3 && boot.any(GuestWiki::bound))) {
                "Wiki token diagnostics require the pinned subject-bound candidate"
            }
            if (boot.any(GuestWiki::selected)) require(wiki3 || verified.single { it.product == "wikijs" }.imageId == GuestWiki.imageId) {
                "Wiki.js archive differs from the reviewed linux/amd64 candidates for this profile"
            }
            if (boot.any(GuestGroupwareAuth::wired)) {
                val adapter = verified.single { it.product == GuestGroupwareAuth.adapter }
                val (config, manifest) = if (selected.fullStack)
                    "f0d998dc303071efbe47e9ad1e30b1590abf5a3947eb5ac30ee6dd5a5d61da6b" to "b008f79bfcdb1fac89d31cc3c618a2a9b25d90ddbe9ca0745405bd74fc7f27f0"
                else if (selected.disposableLocalMail)
                    "6ab22ed38b6bd15a0dc80962ac41a14d71a15c55e00c86fff09aa0cc63fae31d" to "d07d19452ca19f7a5d2517dff634d363ce1968e0a973309d03f2aadc18fdc20a"
                else "8f70aed5e5b262765194674dbb6621a4937e3fb13486ab272e8bf0d0dfb87005" to "cdbec02b4f7cbe55a1ccfd237f91ac043377dc9f4896d47eaf3f35faf37c1383"
                require(adapter.imageId == config && adapter.selectedManifestDigest == "sha256:$manifest" &&
                    adapter.os == "linux" && adapter.architecture == "amd64") { "Wrong SOGo session bridge image" }
            }
            if (boot.any(GuestTransferAuth::wired)) {
                val adapter = verified.single { it.product == GuestTransferAuth.adapter }
                require(adapter.imageId == "1a37e911a45e4487d9a6b632d50fc2d8b3f7a876c5449e5087435e9c00d738d8" &&
                    adapter.selectedManifestDigest == "sha256:0335adb403932610d86eeed4e30d252b0078ee594f93b0d23196d0a6f03f74a7" &&
                    adapter.os == "linux" && adapter.architecture == "amd64") { "Wrong qBittorrent session bridge image" }
            }
            fun client(product: String, config: String, manifest: String) {
                if (boot.any { it.product == product && GuestPostgres.enabled(it) }) {
                    require(verified.single { it.product == product }.matchesGuestPin(config, manifest)) {
                        "Expected the pinned PostgreSQL client for $product"
                    }
                }
            }
            client("jupyterhub", "99442803567d293e43a5373dc2152992dc06bb1f2e057a7b4436cc13b8f2192f", "9ae4f536337d39b5f0c031a7367ddc512285d1b081f5cf2169a90efd9218d328")
            client("searxng", "4e7853f985a28852041c77d74cc0985058fd7fec7111ad88b9707d02121296d9", "d52ec61730449c7cfbd2ae9a07505bd948e881dc1d3ff5e9bc12fdcbcebf8a41")
            client("mastodon-rss-publisher", "69a7f51c72fb625ecc22ab235e41839d7d6ccb3a95201ee1ee5641c908b5fd24", "cbec23127a8a293d5aa615c35ba772de5d307c9c9433927587135ea4b6893579")
            if (boot.any { it.product == "jellyfin" }) {
                val media = verified.single { it.product == "jellyfin" }
                if (boot.any(GuestMediaAuth::wired)) {
                    val (config, manifest) = if (selected.fullStack)
                        "d7770624addca31d82d7509f28ca12c494fde0511fed6ece8ebc952398b99ce0" to "cf102548a5c48f0e2e84bec8facc9f5cb707fab41a8df4157503a9eaa1c266a2"
                    else "53ce948c63c3fffab681fac9ff6bf24fb553264df1b0fc8c3a0418de747446f8" to "46729bbf48280456df04164ac3e64654aef1cedee8bb59572603662601a7bef9"
                    require(media.matchesGuestPin(config, manifest)) { "Wrong Jellyfin SSO image" }
                } else GuestJellyfinPlayback.requireCandidate(media)
            }
            if (boot.any(GuestChoreAuth::wired)) {
                client("donetick", "26d144d78b833bd45f396510eeab43788b6917d40013efbeefb60374b5f97d05", "e812a869ccf35411ab97be7ce4e1880fa5a6638257e660384f3bede67fc836c4")
            } else {
                client("donetick", "6555694885b06a6b77a1cd138adaab16f222eef4f39cc0e6202df2f1f0df16a0", "43e82fbfb75db5d430715a87e533d2822024c8a6efd13e837815c05a4ba6101b")
            }
            val inventory = AcquiredInventory(1, "acquired", verified)
            val seafileReleaseRoot = if (auth != null && verified.any { it.product == "seafile" &&
                it.matchesGuestPin("15c3d28251d6b8a27759d564d7fb238d1d707df0fa9e3944f5b5ef86eead1f58", "b413221eb08a978f955fd96ab904c0c0d2976c6556ade8763b63846bd7b89788") })
                "/opt/seafile/seafile-server-14.0.12" else SeafileRuntime.ROOT
            // DocumentServer 10 installs its defaults as 0600, owner ds (100).
            // Keep the service nonroot and align its fresh state with that exact image.
            val officeVendorUser = auth != null && verified.any { it.product == "onlyoffice" &&
                it.matchesGuestPin("82ba611d7112e642a06c900d6a6ba652f852a21db90ba6524516ed85ebdf655d", "bff1a9fd46f2b79ada776fd0447c3fccf66cbf44c1996ec9316efa8ac4ee3fd5") }
            fun vendorLayout(fragment: GraphFragment): GraphFragment {
                if (fragment.product != "onlyoffice" || fragment.revision != 1 || !officeVendorUser) return fragment
                require(fragment.volumes.single().id == "onlyoffice-office" && fragment.volumes.single().userId == 1000 &&
                    fragment.processes.all { it.userId == 1000 && it.groupId == 1000 })
                return fragment.copy(volumes = fragment.volumes.map { it.copy(userId = 100) },
                    inputs = fragment.inputs + FragmentInput(OfficeRuntime.GUEST_API, "onlyoffice", FragmentInputPurpose.RUNTIME, listOf("onlyoffice-front")),
                    processes = fragment.processes.map { p -> p.copy(userId = 100, groupId = 101,
                        command = if (p.id == "onlyoffice-state-init") OfficeRuntime.withGuestFonts(p.command) else p.command,
                        files = p.files + if (p.id == "onlyoffice-front") listOf(RuntimeFile(OfficeRuntime.GUEST_API, OfficeRuntime.GUEST_API_MOUNT)) else emptyList()) }).validate()
            }
            fun seafilePath(value: String) = value.replace(SeafileRuntime.ROOT, seafileReleaseRoot)
            val seafilePathInputs = setOf("seafile-app.env", "seafile-migration.env", "seafile-schema.py",
                "seafile-seafile-web.py", "seafile-nginx.conf")
            fun inputText(name: String, content: String) = when {
                selected.disposableWebSearch && name == "searxng-settings.yml" -> GuestWebSearch.settings(content)
                selected.disposableWebSearch && name == "searxng-seed.py" -> GuestWebSearch.noCorpus
                name in seafilePathInputs -> seafilePath(content)
                officeVendorUser && name == "onlyoffice-office-nginx.conf" -> OfficeRuntime.withGuestAssets(content)
                officeVendorUser && name == "seafile-seahub-settings.py" -> OfficeRuntime.withGuestCallbackDiagnostics(content)
                else -> content
            }
            val forgejoRoster = setOf("v2/forgejo/r5", "v3/caddy/r3").all { source.any { d -> d.ref == it } } &&
                verified.single { it.product == "forgejo" }.let { forge ->
                    forge.imageId == "b5ae2a0d5d9abdf9a4ac005f65d8971068789d4f5e19a3b8b541e26e8d8a3c0f" ||
                        (auth != null && forge.matchesGuestPin("7a92ec7e8cb87d0320374f03f3f451660882be70568d2996e80f7e79607e3958", "806c95baf6082cf828c64ac62798da5711b2d386eae7f363d5f8702efb246e97"))
                }
            if (auth != null && boot.any { it.product == "homeassistant" }) {
                val ha = verified.single { it.product == "homeassistant" }; val oidc = boot.any(GuestHomeAuth::wired)
                val admitted = if (oidc) {
                    ha.matchesGuestPin("180d77ee010a796a29e9b412b2e23b31efe5bc421f08b207dbc439856f4f15e5", "6e899d14e9f47e02c143d3fbc40c2bd3e5e0d56a377eb0d4bb28087f2530291e") ||
                        ha.matchesGuestPin("ed7927c1a2eb387662c33f99233c8361d95c6d277526da5c1cbf1cf3ba0d9b69", "c8f357176deda4d1f933285a08faffe3c1cce394cad6fe91d52800e4622049e8")
                } else {
                    ha.matchesGuestPin("8e7d93e48bed8980ec6924f8620928efa3bf981e3d33aa3be047944f37c6cd3a", "21935614df6d9f24f680a1ef749f0570d2d6b7936c606c0a44253ae875865c04") ||
                        ha.matchesGuestPin("ea981d825de73513d5494fdd4e898ccfdea90532c4d0dff6963b3d095c9d76d4", "43ce996bc9aa97a742da4b48b864875d2c8254cf2ff5836abbcb091ed9e629ac")
                }
                require(admitted) { "Wrong Home Assistant image for the selected authentication mode" }
            }
            val grafanaSso = boot.any(GuestGrafanaAuth::wired)
            require(!grafanaSso || verified.single { it.product == "grafana" }.let { grafana ->
                grafana.imageId == "6afa1ab7f6e662c739a45a1d458598d7eb6ab70fc7c0ab45af64864e1503d4b6" ||
                    grafana.matchesGuestPin("3b3c2137b369800528bd8085ff938dc16c7f7e1966c005bdc67e6cfa09a1ba2f", "998914f84aecfa0be91e870b3b8ff8179309f093393df1418471e1a7b16c7b52")
            }) { "Unexpected Grafana relying party image" }
            val forgeSso = boot.any(GuestForgejoAuth::wired)
            require(!forgeSso || forgejoRoster) { "Forgejo relying party requires its pinned r5 image" }
            require(!selected.disposableForgejoRoster || (forgejoRoster && auth != null && (if (forgeSso)
                auth.report.routeLabels["forgejo"] == "application_sso" && GuestOwnerMail.available(boot) else auth.mode == GuestAuthGraph.Mode.direct && auth.report.routeLabels["forgejo"] == "native"))) {
                "Disposable Forgejo roster requires the selected pinned Forgejo entrance and its commissioning providers"
            }
            val layout = if (officeVendorUser) GuestIngressWiring.project(
                GuestOwnerMail.wire(GuestSocialSiteInputs.wire(peers.map(::vendorLayout))), auth) else boot
            val deployedBoot = if (wiki3) layout.map { if (GuestWiki.selected(it)) GuestWikiV3.project(it) else it } else layout
            val deployedAttachments = if (officeVendorUser || wiki3) validateClosure(deployedBoot) else attachments
            val specs = deployedBoot.map { fragment ->
                val spec = fragment.project(inventory, "vm", FragmentPhase.INSTALL).spec
                if (forgejoRoster && !forgeSso && fragment.product == "forgejo") spec.copy(processes = spec.processes.map { p ->
                    if (p.id != "forgejo-owner-init") p else {
                        require(p.oneShot && p.entrypoint == "/bin/sh" && p.environmentFile == "forgejo-migration.env" &&
                            p.command.size == 2 && p.command.first() == "-ec" && "set -C" in p.command.last())
                        p.copy(command = listOf("-ec", p.command.last() + "\n" + """
                            if [ "${'$'}{P0_FORGEJO_ROSTER:-off}" = fresh-disposable-v1 ]; then
                                mkdir -m 700 /bootstrap/forgejo-people
                                for name in fjowner fjcollab fjvisitor; do
                                    d=/bootstrap/forgejo-people
                                    printf '%s\n' "${'$'}name" > "${'$'}d/${'$'}name.intent"
                                    sync
                                    /usr/local/bin/forgejo --work-path /data --config /etc/forgejo/app.ini admin user create --username "${'$'}name" --email "${'$'}name@localhost.invalid" --random-password --random-password-length 64 --admin=false --must-change-password=true > "${'$'}d/${'$'}name.result" 2>/dev/null
                                    chmod 0400 "${'$'}d/${'$'}name.result"
                                done
                                sync
                            else
                                test "${'$'}{P0_FORGEJO_ROSTER:-off}" = off
                            fi
                        """.trimIndent()))
                    }
                }) else if (fragment.id == "private-homeassistant" && fragment.revision == 1) spec.copy(processes = spec.processes.map { p ->
                    if (p.id == "homeassistant-config-init" && !GuestHomeAuth.wired(fragment)) HomeAssistantRuntime.guestInitializer(p) else p
                }) else if (fragment.id == "private-portal" && fragment.revision == 1) spec.copy(processes = listOf(GuestPortalWiring.probe(spec.processes.single())))
                else if (fragment.id == "private-huly" && fragment.revision == 1) spec.copy(processes = spec.processes.map {
                    if (it.id in setOf("huly-redpanda", "huly-redpanda-acl")) HulyGuestRedpanda.project(it)
                    else it.copy(readiness = HulyRuntime.guestProbe(it.id, it.readiness))
                }) else if (fragment.id == "private-seafile" && fragment.revision == 2) spec.copy(processes = spec.processes.map {
                    it.copy(command = it.command.map(::seafilePath),
                        readiness = SeafileRuntime.guestProbe(it.id, it.readiness).map(::seafilePath))
                }) else if (fragment.id == "private-mastodon-shared-redis-bridge" && fragment.revision == 5) {
                    // r5's two Rails runners retained Bundler's arguments after switching the entrypoint to tini.
                    // Reuse the daemon's actual launcher for those runners; never invoke a shell builtin as argv[0].
                    val daemon = spec.processes.single { it.id == "mastodon" }; val launcher = daemon.command.take(2)
                    require(daemon.entrypoint == "/usr/bin/tini" && launcher == listOf("--", "/usr/local/bundle/bin/bundle"))
                    spec.copy(processes = spec.processes.map { p ->
                        if (p.id == "mastodon-redis-bridge") GuestMastodonRedisBridgeReadiness.project(p)
                        else if (p.id == "sidekiq") GuestMastodonSidekiqReadiness.project(p,
                            MastodonRedisBridgeSource.isRefreshed(verified.single { it.product == "mastodon" }))
                        else if (p.id !in setOf("mastodon-fresh-users", "mastodon-rss-feature")) p else {
                            require(p.oneShot && p.entrypoint == daemon.entrypoint && p.command.take(3) == listOf("exec", "rails", "runner"))
                            p.copy(command = launcher + p.command)
                        }
                    })
                } else if (fragment.product != "mastodon-rss-publisher") spec else {
                    // Canonical guests never publish. A byte-exact P0SITE restore is
                    // indistinguishable from a reboot, so use the declared disabled
                    // command on both first start and subsequent starts.
                    val id = "mastodon-rss-publisher"
                    val cold = fragment.restore.processOverrides.getValue(id)
                    require(cold.command.lastOrNull() == "serve-disabled" && !cold.clearEnvironmentFile)
                    spec.copy(processes = spec.processes.map { p -> if (p.id != id) p else
                        p.copy(command = cold.command, entrypoint = cold.entrypoint ?: p.entrypoint) })
                }
            }
            val processes = specs.flatMap { it.processes }.map { p ->
                p.copy(networks = (p.networks + deployedAttachments[p.id].orEmpty()).distinct(), networkAliases = p.networkAliases.map { alias ->
                    if (alias.host.endsWith(".datamancy.net")) alias.copy(host = GuestIngressWiring.guestHost(alias.host)) else alias
                }, capabilities =
                    (p.capabilities + capabilities[p.id].orEmpty()).distinct())
            }
            require(processes.map { it.id }.containsAll(capabilities.keys)) { "Capability binding for unselected process" }
            val spec = PrivateDeploymentSpec(name = "vm", store = RuntimeStore.CANONICAL_V2, processes = processes,
                volumes = specs.flatMap { it.volumes }, networks = specs.flatMap { it.networks }.distinct(),
                databaseAccess = specs.flatMap { it.databaseAccess })
            val releaseInputs = sortedSetOf<String>()
            val assets = Files.createDirectory(stage.resolve("release-inputs"))
            val templates = Files.createDirectory(stage.resolve("site-templates"))
            val freshEnvs = sortedSetOf<String>()
            for (definition in loaded.filter { it.taskBytes == null }) {
                val releaseFragment = if (wiki3 && GuestWiki.selected(definition.fragment))
                    deployedBoot.single(GuestWikiV3::projected) else definition.fragment
                for ((name, content) in GuestReleaseInputs.forFragment(definition.ref, releaseFragment)) {
                    require(releaseInputs.add(name)) { "Duplicate release input: $name" }
                    Files.writeString(assets.resolve(name), inputText(name, content))
                }
                for ((name, text) in if (GuestPostgres.enabled(definition.fragment)) emptyMap() else GuestReleaseInputs.privateEnvironmentTemplates(definition.ref)) {
                    val f = definition.fragment
                    require(f.inputs.any { it.name == name && it.owner == f.product } && f.processes.any { it.environmentFile == name })
                    require(name !in releaseInputs && freshEnvs.add(name)) { "Duplicate site template for $name" }
                    Files.writeString(templates.resolve(name), inputText(name, text))
                }
            }
            for ((name, text) in GuestOciSiteInputs.forSelection(deployedBoot, inventory, images)) {
                require(releaseInputs.add(name) && name !in freshEnvs) { "Duplicate artifact-derived release input: $name" }
                Files.writeString(assets.resolve(name), text)
            }
            val rendered = GuestSiteRender.plan(deployedBoot, grafanaTokens = selected.disposableGrafanaTokens,
                financeTokens = selected.disposableFinanceTokens, laneReview = selected.disposableLaneReview,
                grafanaRoster = selected.disposableGrafanaRoster, erpRoster = selected.disposableErpRoster,
                searchRoster = selected.disposableSearchRoster, financeRoster = selected.disposableFinanceRoster, choreRoster = selected.disposableChoreRoster, localMail = selected.disposableLocalMail, fullStack = selected.fullStack, auth = auth, homeRoster = selected.disposableHomeRoster, mediaRoster = selected.disposableMediaRoster, socialRoster = selected.disposableSocialRoster, boardRoster = selected.disposableBoardRoster)
            val siteRendered = mutableListOf<GuestSiteRender.File>()
            for (original in rendered) {
                val text = if (wiki3 && auth?.mode == GuestAuthGraph.Mode.sso && original.name == "identity-realm.json")
                    GuestWikiV3.issuerRealm(original.text) else inputText(original.name, original.text)
                val file = if (selected.disposableSearchClient && original.name == "caddy.json") {
                    original.copy(text = GuestSearchClient.ingress(text))
                } else if (selected.disposableSearchClient && original.name == "auth-gateway.env") {
                    original.copy(text = GuestSearchClient.gateway(text))
                } else if (selected.disposableWikiTokens && original.name == "wikijs-init.env") {
                    require("P0_WIKI_PERSONAL_API" !in text && "P0_WIKI_PHASE=init\n" in text)
                    original.copy(text = text.trimEnd('\n') + "\nP0_WIKI_PERSONAL_API=disposable-v1\n")
                } else original.copy(text = text)
                require(file.name !in releaseInputs && file.name !in freshEnvs) { "Conflicting payload sources for ${file.name}" }
                if ("{{p0:" !in file.text && file.name.substringAfterLast('.') in setOf("js","cjs","php","sh","py","rb")) {
                    releaseInputs += file.name; Files.writeString(assets.resolve(file.name),file.text)
                } else {
                    siteRendered += file; Files.writeString(templates.resolve(file.name),file.text)
                }
            }
            if (selected.disposableWikiTokens) require(siteRendered.single { it.name == "wikijs-init.env" }.text
                .endsWith("P0_WIKI_PERSONAL_API=disposable-v1\n"))
            if (forgejoRoster && !forgeSso) {
                val dir = Files.createDirectory(stage.resolve("site-forgejo-templates"))
                val env = siteRendered.single { it.name == "forgejo-migration.env" }.text
                require("P0_FORGEJO_ROSTER" !in env)
                Files.writeString(dir.resolve("forgejo-migration.env"), env.trimEnd('\n') + "\nP0_FORGEJO_ROSTER=fresh-disposable-v1\n")
            }
            require(!chatProfile || GuestMasRoster.capable(boot)) { "Disposable Matrix chat requires the canonical Element, issuer and private mail closure" }
            val contents = siteRendered.associate { it.name to it.text }
            if (auth?.mode == GuestAuthGraph.Mode.direct && auth.report.routeLabels["seafile"] == "native") {
                val files = Files.createDirectory(stage.resolve("site-seafile-native-templates"))
                for ((name,text) in GuestSeafileRoster.native(contents)) Files.writeString(files.resolve(name),text)
            }
            val choreRoles = listOf("assignee" to "donetick-outsider-signup.json", "visitor" to "donetick-app-nonmember-signup.json")
            fun choreSignups(separateLead: Boolean = false): Map<String,String> {
                val owner = contents.getValue("donetick-owner-signup.json")
                val env = "donetick-actor-enroll.env"
                return choreRoles.associate { (role, file) ->
                    require(contents.getValue(file).trim() == "[]")
                    file to owner.replace("{{p0:policy:owner-login}}", "{{p0:policy:chore-$role}}")
                        .replace("{{p0:policy:owner-email}}", "{{p0:policy:chore-$role}}@p0.home.arpa")
                        .replace("{{p0:hex:donetick-owner}}", "{{p0:hex:chore-$role-native}}")
                        .replace(GuestIdentitySiteInputs.OWNER_SUBJECT, "{{p0:uuid:chore-$role-sub}}")
                } + (env to (contents.getValue(env) + "P0_CHORE_ROSTER=" +
                    (if (separateLead) "four-private-circles-v1" else "three-private-circles-v1") + "\n"))
            }
            if (nativeFinance) {
                val dir = Files.createDirectory(stage.resolve("site-finance-native-templates"))
                val env = "firefly-onboarding.env"
                val original = contents.getValue(env)
                require("P0_FINANCE_OWNER_PASSWORD=" in original && "P0_FINANCE_MEMBER=" !in original)
                Files.writeString(dir.resolve(env), original + listOf("member", "peer").joinToString("") { role ->
                    "P0_FINANCE_${role.uppercase()}={{p0:policy:finance-$role}}\nP0_FINANCE_${role.uppercase()}_PASSWORD={{p0:hex:finance-$role-native}}\n" })
            }
            if (nativeErp) {
                val dir = Files.createDirectory(stage.resolve("site-erp-native-templates"))
                GuestBusinessSiteInputs.erpWorkshop(contents).forEach { (name,text) -> Files.writeString(dir.resolve(name),text) }
            }
            if (nativeChores) {
                val dir = Files.createDirectory(stage.resolve("site-chore-native-templates"))
                choreSignups().forEach { (name,text) -> Files.writeString(dir.resolve(name),text) }
            }
            if (GuestOwnerMail.available(boot)) {
                val alternates = Files.createDirectory(stage.resolve("site-mail-templates"))
                val ownerDelivery = GuestOwnerMail.templates(contents)
                val delivery = if (bao == null) ownerDelivery else GuestOpenBaoAuth.clients(ownerDelivery, bao)
                if (bao != null) {
                    val team = Files.createDirectory(stage.resolve("site-openbao-templates"))
                    for ((name, text) in GuestOpenBaoAuth.roster(delivery)) Files.writeString(team.resolve(name), text)
                }
                if (boot.any(GuestGroupwareAuth::wired)) {
                    val roster = Files.createDirectory(stage.resolve("site-sogo-sso-templates"))
                    for ((name, text) in GuestGroupwareAuth.roster(delivery, contents, selected.disposableLocalMail, selected.fullStack)) Files.writeString(roster.resolve(name), text)
                }
                if (selected.disposableBoardRoster) {
                    val team = Files.createDirectory(stage.resolve("site-board-sso-templates"))
                    for ((name, text) in GuestBoardAuth.roster(delivery, selected.fullStack)) Files.writeString(team.resolve(name), text)
                }
                if (selected.disposableSocialRoster) {
                    val team = Files.createDirectory(stage.resolve("site-social-sso-templates"))
                    for ((name, text) in GuestSocialAuth.roster(delivery, selected.fullStack)) {
                        require(name in contents); Files.writeString(team.resolve(name), text)
                    }
                }
                if (selected.disposableMediaRoster) {
                    val team = Files.createDirectory(stage.resolve("site-media-sso-templates"))
                    for ((name, text) in GuestMediaAuth.roster(delivery, selected.fullStack)) {
                        require(name in contents); Files.writeString(team.resolve(name), text)
                    }
                }
                if (selected.disposableHomeRoster) {
                    val team = Files.createDirectory(stage.resolve("site-home-sso-templates"))
                    for ((name, text) in GuestHomeAuth.roster(delivery, selected.fullStack)) {
                        require(name in contents); Files.writeString(team.resolve(name), text)
                    }
                }
                if (forgeSso && selected.disposableForgejoRoster) {
                    val team = Files.createDirectory(stage.resolve("site-forgejo-sso-templates"))
                    for ((name,text) in GuestForgejoRoster.templates(delivery)) {
                        require(name in contents); Files.writeString(team.resolve(name),text)
                    }
                }
                if (boot.any(GuestWiki::selected)) {
                    val team = Files.createDirectory(stage.resolve("site-wiki-templates"))
                    for ((name, text) in GuestWikiMembers.templates(delivery)) {
                        require(name in contents)
                        Files.writeString(team.resolve(name), text)
                    }
                }
                if (GuestNtfyRoster.available(boot)) {
                    val team = Files.createDirectory(stage.resolve("site-ntfy-templates"))
                    for ((name, text) in GuestNtfyRoster.templates(delivery, contents)) {
                        require(name in contents); Files.writeString(team.resolve(name), text)
                    }
                }
                if (selected.fullStack) {
                    require(boot.any(GuestTransferAuth::wired))
                    val dir = Files.createDirectory(stage.resolve("site-transfer-sso-templates"))
                    for ((name, text) in GuestTransferAuth.caseActors(delivery)) {
                        require(name in contents); Files.writeString(dir.resolve(name), text)
                    }
                }
                if (selected.disposableChoreRoster && !nativeChores) {
                    val dir = Files.createDirectory(stage.resolve("site-chore-templates"))
                    val roles = choreRoles.map { it.first } + listOfNotNull("lead".takeIf { selected.fullStack })
                    val people = roles.map { role -> val field = "chore-$role"
                        GuestRosterPrincipal(field, "chore$role", "$field-issuer", "$field-mailbox", "/users") }
                    val shared = guestRosterTemplates(delivery, "p0v3-edge", people)
                    val roster = if (selected.fullStack) GuestChoreAuth.leadConsole(shared) else shared
                    for ((name, text) in roster + choreSignups(selected.fullStack)) {
                        require(name in contents); Files.writeString(dir.resolve(name), text)
                    }
                }
                if (selected.disposableFinanceRoster && !nativeFinance) {
                    val dir = Files.createDirectory(stage.resolve("site-finance-templates"))
                    val peer = GuestRosterPrincipal("finance-peer", "financepeer", "finance-peer-issuer", "finance-peer-mailbox", "/users")
                    val finance = if (auth?.mode == GuestAuthGraph.Mode.sso) GuestFinanceRoster.templates(delivery, selected.fullStack) else guestRosterTemplates(delivery, "firefly-sso", listOf(peer))
                    for ((name, text) in finance) {
                        require(name in contents); Files.writeString(dir.resolve(name), text)
                    }
                }
                if (selected.disposableSearchRoster) {
                    val dir = Files.createDirectory(stage.resolve("site-search-templates"))
                    val access = if (selected.disposableSearchClient) "/search-readers" else "/agents"
                    val people = listOf("reader", "excluded").map { role -> val key = "search-$role"
                        GuestRosterPrincipal(key, "search$role", "$key-issuer", "$key-mailbox", access.takeIf { role == "reader" }) }
                    for ((name, text) in guestRosterTemplates(delivery, "p0v3-edge", people)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), if (selected.disposableSearchClient && name == "identity-realm.json")
                            GuestSearchClient.realm(text, selected.disposableSearchLanes) else text)
                    }
                }
                if (GuestAlertmanagerRoster.available(boot)) {
                    val dir = Files.createDirectory(stage.resolve("site-alertmanager-templates"))
                    for ((name, text) in GuestAlertmanagerRoster.templates(delivery)) {
                        require(name in contents); Files.writeString(dir.resolve(name), text)
                    }
                }
                if (GuestOwnerMail.prometheusRoster(boot) || GuestCrowdsecAuth.enabled(boot) || boot.any(GuestTransferAuth::wired) ||
                    auth?.report?.journeys?.get("v3/kopia/r1") == "scoped_operator_sso") {
                    val alternate = Files.createDirectory(stage.resolve("site-prometheus-templates"))
                    for ((name, text) in GuestOperatorRoster.templates(delivery, selected.fullStack)) {
                        require(name in contents)
                        Files.writeString(alternate.resolve(name), text)
                    }
                }
                if (chatProfile) {
                    val dir = Files.createDirectory(stage.resolve(if (selected.disposableElementChat) "site-element-templates" else "site-mas-templates"))
                    for ((name, text) in GuestMasRoster.templates(delivery, contents.getValue("mas.yaml"),
                        elementChat = selected.disposableElementChat, consoleReturn = selected.disposableElementChat && auth?.mode == GuestAuthGraph.Mode.sso,
                        disjointCases = selected.fullStack)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (selected.disposableErpRoster) {
                    val dir = Files.createDirectory(stage.resolve("site-erp-templates"))
                    for ((name, text) in GuestBusinessSiteInputs.erpRoster(delivery, contents, selected.fullStack)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (selected.disposableGrafanaRoster && !nativeGrafana) {
                    val dir = Files.createDirectory(stage.resolve(if (grafanaSso) "site-grafana-sso-templates" else "site-grafana-templates"))
                    val roster = if (grafanaSso) GuestGrafanaRoster.oidc(delivery, disjointCases = selected.fullStack) else GuestGrafanaRoster.templates(boot, delivery, contents)
                    for ((name, text) in roster) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (GuestHubRoster.available(boot)) {
                    val dir = Files.createDirectory(stage.resolve("site-hub-templates"))
                    val hub = if (boot.any(GuestHubRoster::oidc)) GuestHubRoster.oidcTemplates(delivery, contents, selected.fullStack) else GuestHubRoster.templates(delivery, contents)
                    for ((name, text) in hub) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (boot.any(GuestFilesAuth::wired)) {
                    val files = Files.createDirectory(stage.resolve("site-seafile-oidc-templates"))
                    for ((name,text) in GuestFilesAuth.roster(delivery,contents,selected.fullStack)) {
                        require(name in contents); Files.writeString(files.resolve(name),text)
                    }
                } else if (GuestSeafileRoster.available(boot)) {
                    val files = Files.createDirectory(stage.resolve("site-seafile-templates"))
                    for ((name, text) in GuestSeafileRoster.templates(delivery, contents)) {
                        require(name in contents)
                        Files.writeString(files.resolve(name), text)
                    }
                }
                for ((name, text) in delivery) {
                    require(name in contents)
                    Files.writeString(alternates.resolve(name), text)
                }
            }
            val siteNames = siteRendered.map { it.name }.toSet()
            val quadlets = if (processes.isEmpty()) GuestQuadlets(emptyMap(), emptyList()) else RuntimeQuadlets.renderGuest(spec, releaseInputs)
            val units = Files.createDirectory(stage.resolve("units"))
            for ((name, text) in quadlets.files) Files.writeString(units.resolve(name), text)
            fun lines(name: String, rows: List<String>) = Files.writeString(stage.resolve(name),
                rows.joinToString("") { "$it\n" })
            val volumes = spec.volumes + loaded.filter { it.taskBytes != null }.map { packageTask(it, inventory, stage) }
            require(volumes.map { it.id }.distinct().size == volumes.size) { "Duplicate site volume" }
            lines("volumes.tsv", volumes.sortedBy { it.id }.map { "${it.id}\t${it.userId}\t${it.userId}" })
            lines("services.list", quadlets.services)
            lines("images.tsv", verified.map { "${it.reference}\t${it.imageId}" })
            lines("initializers.tsv", quadlets.initializers.map { (unit, identity) -> "$unit\t$identity" })
            val pki = CanonicalGuestPki.plan(loaded.filter { it.taskBytes == null }.associate { d ->
                d.ref to deployedBoot.single { it.product == d.fragment.product }
            })
            val pkiNames = pki.outputs.map { it.name }.toSet()
            require(pkiNames.none { it in releaseInputs || it in freshEnvs || it in siteNames })
            lines("site-pki.tsv", pki.rows())
            lines("site-render.tsv", siteRendered.map { it.row() })
            if (GuestFederationSiteInputs.sogoDraftsCapable(boot)) {
                val roster = Files.createDirectory(stage.resolve("site-sogo-templates"))
                for ((name, text) in GuestSogoRoster.templates(contents)) {
                    require(name in contents)
                    Files.writeString(roster.resolve(name), text)
                }
            }
            if (selected.disposableLocalMail && (workplace || auth?.mode != GuestAuthGraph.Mode.sso)) {
                val roster = Files.createDirectory(stage.resolve("site-localmail-templates"))
                for ((name, text) in GuestSogoRoster.templates(contents, localDelivery = true, workplace = workplace)) {
                    require(name in contents)
                    Files.writeString(roster.resolve(name), text)
                }
            }
            val policyFields = GuestSiteRender.policyFields(siteRendered)
            require(!selected.disposableQbittorrentPeer || "qbt-legal" in policyFields && "planka-terms" !in policyFields) {
                "Disposable qBittorrent peer requires the native legal notice without a Planka commissioning workflow"
            }
            lines("site-policy.list", policyFields + listOfNotNull(
                "workplace-roster".takeIf { workplace },
                bao?.let { "openbao-$it-roster" },
                "full-stack-sso-roster".takeIf { selected.fullStack }, "disjoint-case-actors".takeIf { selected.fullStack }, "disjoint-files-actors".takeIf { selected.fullStack }, "disjoint-social-actors".takeIf { selected.fullStack }, "disjoint-importer-actors".takeIf { selected.fullStack }, "disjoint-operator-actors".takeIf { selected.fullStack }, "board-project-lead".takeIf { selected.fullStack }, "desk-customer-writer".takeIf { selected.fullStack }, "chore-circle-lead".takeIf { selected.fullStack },
                "grafana-native-roster".takeIf { nativeGrafana }, "grafana-sso-roster".takeIf { grafanaSso && selected.disposableGrafanaRoster },
                "home-sso-roster".takeIf { selected.disposableHomeRoster }, "home-case-actors".takeIf { selected.fullStack }, "hub-notebook-allocation".takeIf { selected.fullStack }, "qbt-terminal-case".takeIf { selected.fullStack }, "media-case-actors".takeIf { selected.fullStack },
                "media-sso-roster".takeIf { selected.disposableMediaRoster },
                "social-sso-roster".takeIf { selected.disposableSocialRoster },
                "board-sso-roster".takeIf { selected.disposableBoardRoster },
                (if (selected.disposableLocalMail) "sogo-local-sso-roster" else "sogo-sso-roster").takeIf { boot.any(GuestGroupwareAuth::wired) },
                "wiki-bound-roster".takeIf { boot.any(GuestWiki::bound) },
                "wiki-native-roster".takeIf { auth?.mode == GuestAuthGraph.Mode.direct && boot.any(GuestWiki::native) },
                "sogo-native-roster".takeIf { auth?.mode == GuestAuthGraph.Mode.direct && GuestFederationSiteInputs.sogoDraftsCapable(boot) && !selected.disposableLocalMail },
                "sogo-local-roster".takeIf { (workplace || auth?.mode == GuestAuthGraph.Mode.direct) && selected.disposableLocalMail },
                "hub-native-roster".takeIf { auth?.report?.routeLabels?.get("jupyterhub") == "native" },
                "hub-sso-roster".takeIf { boot.any(GuestHubRoster::oidc) },
                (if (forgeSso) "forgejo-sso-roster" else "forgejo-native-roster").takeIf { selected.disposableForgejoRoster },
                "lane-review-roster".takeIf { selected.disposableLaneReview },
                "mas-roster".takeIf { selected.disposableMasChat }, "element-roster".takeIf { selected.disposableElementChat },
                "qbt-private-peer".takeIf { selected.disposableQbittorrentPeer }, (if (nativeErp) "erp-native-roster" else "erp-roster").takeIf { selected.disposableErpRoster },
                (if (nativeFinance) "finance-native-roster" else if (auth?.mode == GuestAuthGraph.Mode.sso) "finance-sso-roster" else "finance-roster").takeIf { selected.disposableFinanceRoster }, (if (nativeChores) "chore-native-roster" else "chore-roster").takeIf { selected.disposableChoreRoster }))
            lines("inputs.tsv", deployedBoot.flatMap { it.inputs }.groupBy { it.name }.toSortedMap().map { (name, inputs) ->
                val input = inputs.first()
                "$name\t${input.owner}\t${input.purpose}\t${inputs.flatMap { it.consumers }.sorted().joinToString(",")}\t${when (name) { in releaseInputs -> "release"; in freshEnvs -> "fresh-env"; in pkiNames -> "site-pki"; in siteNames -> "site-render"; else -> "site" }}"
            })
            if (auth != null) Files.writeString(stage.resolve("auth-plan.json"), auth.json())
            Files.move(stage, output)
        } finally {
            stage.toFile().deleteRecursively()
        }
    }

    private fun packageTask(definition: Definition, inventory: AcquiredInventory, stage: Path): RuntimeVolume {
        val bytes = requireNotNull(definition.taskBytes)
        val task = Json.decodeFromString<ManualTask>(bytes.decodeToString())
        val f = definition.fragment
        val volume = f.volumes.single()
        val image = inventory.images.single { it.product == task.artifact }
        require(task.schemaVersion == 1 && task.id == "kopia" && task.lifecycle == "manual" &&
            task.entrypoint == "/usr/libexec/p0/kopia-task" && task.artifact == f.artifacts.single() &&
            task.imageConfigId == image.imageId && task.repositoryVolume == volume.id && task.network == "none" &&
            task.operations == listOf("init", "status", "snapshot", "list", "verify", "restore") &&
            volume.mappedOwners.isEmpty() && volume.userId == f.processes.single().userId &&
            f.providers.isEmpty() && f.inputs.isEmpty()) { "Kopia manual task differs from its canonical fragment or OCI config" }
        val launcher = Path.of("graph/components/kopia/r${f.revision}/kopia-task")
        require(Files.isRegularFile(launcher, NOFOLLOW_LINKS)) { "Missing native launcher: $launcher" }
        val payload = Files.readAllBytes(launcher)
        require(Regex("(?m)^image=${image.imageId}$").containsMatchIn(payload.decodeToString())) {
            "Kopia launcher does not bind the acquired OCI config"
        }
        val tasks = Files.createDirectory(stage.resolve("tasks"))
        Files.write(tasks.resolve("kopia-task"), payload)
        Files.write(tasks.resolve("kopia.json"), bytes)
        return volume
    }

    internal fun validateClosure(definitions: List<GraphFragment>): Map<String, Set<String>> {
        val providers = definitions.associateBy { it.product }
        require(providers.size == definitions.size) { "Select only one fragment revision per product" }
        val processes = definitions.flatMap { it.processes }
        require(processes.map { it.id }.distinct().size == processes.size) { "Duplicate guest process ID" }
        val attachments = linkedMapOf<String, MutableSet<String>>()
        for (f in definitions) {
            val missing = f.providers - providers.keys
            require(missing.isEmpty()) { "Missing providers for ${f.product}: ${missing.joinToString()}" }
            for (provider in f.providers) {
                val realProcesses = providers.getValue(provider).processes
                val explicit = f.providerProcesses[provider]
                require(realProcesses.map { it.id }.containsAll(explicit.orEmpty())) {
                    "${f.product} requires process IDs not supplied by $provider"
                }
                val networks = f.providerNetworks[provider].orEmpty()
                if (networks.isNotEmpty()) {
                    val endpoints = realProcesses.filter { !it.oneShot && it.id in (explicit ?: listOf(provider)) }
                    require(endpoints.isNotEmpty()) { "Provider network for ${f.product} has no $provider daemon to attach" }
                    for (endpoint in endpoints) {
                        // Ingress declares multiple routes of the same owner. It may meet each on
                        // its existing web network; it must not mesh all that owner's backends.
                        val scoped = if (f.id == "private-caddy" && f.revision == 3) networks.intersect(endpoint.networks.toSet()) else networks
                        attachments.getOrPut(endpoint.id, ::linkedSetOf).addAll(scoped)
                    }
                }
            }
            val own = f.install.processes.toSet()
            for (dep in f.install.dependencies.values.flatten().toSet() - own) {
                require(f.providers.any { provider -> dep in (f.providerProcesses[provider].orEmpty() + provider) &&
                    dep in providers.getValue(provider).install.processes }) {
                    "${f.product} requires undeclared or missing provider process $dep"
                }
            }
            for (input in f.inputs.filter { it.owner != f.product }) {
                val owner = providers.getValue(input.owner)
                require(input.name in owner.exportedInputs || (input.purpose == FragmentInputPurpose.RUNTIME &&
                    owner.inputs.any { it.name == input.name && it.owner == owner.product && it.purpose == input.purpose })) {
                    "${input.owner} neither declared nor exported site input ${input.name} for ${f.product}"
                }
            }
        }
        for ((name, uses) in definitions.flatMap { it.inputs }.groupBy { it.name }) {
            require(uses.map { it.owner to it.purpose }.distinct().size == 1) {
                "Conflicting owners or purposes for site input $name"
            }
        }
        for ((name, uses) in definitions.flatMap { f -> f.networks.map { it to f } }.groupBy({ it.first }, { it.second })) {
            if (uses.size == 1) continue
            // Postgres's pre-existing admin plane is borrowed only by declared initializer consumers.
            if (name == "db-admin" && uses.any { it.product == "postgres" &&
                    it.processes.any { p -> p.id == "postgres" && !p.oneShot && name in p.networks } } &&
                uses.filterNot { it.product == "postgres" }.all { f -> "postgres" in f.providers &&
                    f.processes.filter { name in it.networks }.all { it.oneShot } }) continue
            // A shared bus can have several declared peers (e.g. metrics-private), but no
            // fragment may join it merely by spelling the same network name.
            val connected = mutableSetOf(uses.first().product)
            do {
                val before = connected.size
                for (from in uses) for (to in uses) {
                    if (name !in from.providerNetworks[to.product].orEmpty()) continue
                    if (from.product in connected || to.product in connected) connected.addAll(listOf(from.product, to.product))
                }
            } while (connected.size != before)
            require(connected.size == uses.size) { "Undeclared peer of shared network $name: ${uses.map { it.product } - connected}" }
        }
        DependencyOrder.resolve(definitions.flatMap { it.install.dependencies.entries }.associate { it.toPair() })
        return attachments
    }

    private fun acquired(artifact: String, archive: Path, skopeo: String): AcquiredImage {
        fun inspect(vararg options: String): ByteArray {
            val process = ProcessBuilder(listOf(skopeo, "inspect", "--raw") + options + "oci-archive:$archive")
                .redirectError(ProcessBuilder.Redirect.INHERIT).start()
            try {
                val bytes = process.inputStream.use { it.readAllBytes() }
                require(process.waitFor() == 0) { "Cannot inspect $artifact OCI archive" }
                return bytes
            } finally {
                process.destroyForcibly()
            }
        }
        fun parse(raw: ByteArray): JsonObject = Json.parseToJsonElement(raw.decodeToString()).jsonObject
        fun String.digest() = "sha256:$this"
        val manifest = inspect()
        val metadata = parse(manifest)
        val descriptor = metadata.getValue("config").jsonObject
        // An OCI archive can transport an unmodified Docker schema-2 manifest.
        // Preserve its original config bytes/ID rather than rewriting it to OCI.
        val expectedConfig = when (metadata["mediaType"]?.jsonPrimitive?.content) {
            null, "application/vnd.oci.image.manifest.v1+json" -> "application/vnd.oci.image.config.v1+json"
            "application/vnd.docker.distribution.manifest.v2+json" -> "application/vnd.docker.container.image.v1+json"
            else -> error("Unsupported $artifact manifest type")
        }
        require(metadata.getValue("schemaVersion").jsonPrimitive.int == 2 &&
            descriptor.getValue("mediaType").jsonPrimitive.content == expectedConfig) {
            "$artifact archive must contain a single supported manifest/config pair"
        }
        val config = inspect("--config")
        val imageId = ReleaseLocks.sha256(config)
        val platform = parse(config)
        require(descriptor.getValue("digest").jsonPrimitive.content == imageId.digest() &&
            platform.getValue("os").jsonPrimitive.content == "linux" &&
            platform.getValue("architecture").jsonPrimitive.content == "amd64") {
            "$artifact archive must provide its exact linux/amd64 OCI image config"
        }
        val manifestDigest = ReleaseLocks.sha256(manifest).digest()
        // Projection requires a digest-qualified logical reference. The guest unit uses
        // the actual config ID instead so importing an untagged archive needs no synthetic tag.
        val pinned = "localhost/$artifact@$manifestDigest"
        return AcquiredImage(artifact, "oci-archive", "$artifact.oci", pinned, imageId,
            emptyList(), manifestDigest, "amd64", "linux")
    }
}
