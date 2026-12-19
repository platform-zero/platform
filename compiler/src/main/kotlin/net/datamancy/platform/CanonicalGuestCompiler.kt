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
    @Serializable private data class ManualTask(val schemaVersion: Int, val id: String, val lifecycle: String,
        val entrypoint: String, val artifact: String, val imageConfigId: String, val repositoryVolume: String,
        val network: String, val operations: List<String>)

    fun compile(selectionFile: Path, ociDir: Path, output: Path, skopeo: String) {
        val plan = GuestPlanning.resolve(Files.readString(selectionFile))
        val selected = plan.selected
        val auth = plan.auth
        val bao = selected.disposableOpenBao
        val workplace = selected.disposableWorkplace
        val chatProfile = selected.disposableMasChat || selected.disposableElementChat
        val (nativeGrafana, nativeChores, nativeFinance, nativeErp) = plan.rosters
        val boot = plan.boot
        val loaded = plan.loaded
        val capabilities = plan.capabilities
        val artifacts = plan.artifacts
        val missing = artifacts.filterNot {
            Files.isRegularFile(ociDir.resolve("$it.oci"), NOFOLLOW_LINKS)
        }
        val gaps = buildList {
            if (selected.referenceModules.isNotEmpty()) add("Reference modules without executable fragments: ${selected.referenceModules.joinToString()}")
            if (missing.isNotEmpty()) add("Missing OCI archives under $ociDir: " + missing.joinToString { "$it.oci" })
        }
        require(gaps.isEmpty()) { gaps.joinToString("\n") }
        require(Files.notExists(output, NOFOLLOW_LINKS)) { "Bundle output must be a new directory: $output" }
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
            val forgejoRoster = setOf("v2/forgejo/r5", "v3/caddy/r3").all { loaded.any { d -> d.ref == it } } &&
                verified.single { it.product == "forgejo" }.let { forge ->
                    forge.imageId == "b5ae2a0d5d9abdf9a4ac005f65d8971068789d4f5e19a3b8b541e26e8d8a3c0f" ||
                        (auth != null && forge.matchesGuestPin("7a92ec7e8cb87d0320374f03f3f451660882be70568d2996e80f7e79607e3958", "806c95baf6082cf828c64ac62798da5711b2d386eae7f363d5f8702efb246e97"))
                }
            if (auth != null) for (fragment in boot) {
                val admit = guestApplications.inputs(fragment)?.admit ?: continue
                admit(fragment, verified.single { it.product == fragment.product })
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
            val layout = if (officeVendorUser) GuestPlanning.wire(plan.peers.map(::vendorLayout), auth) else boot
            val deployedBoot = if (wiki3) layout.map { if (GuestWiki.selected(it)) GuestWikiV3.project(it) else it } else layout
            val deployedAttachments = if (officeVendorUser || wiki3) GuestNetworks.validateClosure(deployedBoot) else plan.attachments
            val specs = deployedBoot.map { fragment ->
                val spec = guestApplications.initialize(fragment, fragment.project(inventory, "vm", FragmentPhase.INSTALL).spec)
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
            val spec = GuestDeployment(name = "vm", processes = processes,
                volumes = specs.flatMap { it.volumes }, networks = specs.flatMap { it.networks }.distinct(),
                databaseAccess = specs.flatMap { it.databaseAccess })
            val unitPlan = if (processes.isEmpty()) null else guestApplications.unitPlan(loaded, spec)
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
                for (roster in guestApplications.rosters.filter { it.selected(selected) }) {
                    val team = Files.createDirectory(stage.resolve("site-${roster.key}-sso-templates"))
                    for ((name, text) in roster.templates(delivery, selected.fullStack)) {
                        require(name in contents && name.matches(Regex("[a-zA-Z0-9][a-zA-Z0-9_.-]*")))
                        Files.writeString(team.resolve(name), text)
                    }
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
            val quadlets = if (unitPlan == null) GuestQuadlets(emptyMap(), emptyList()) else RuntimeQuadlets.renderGuest(unitPlan, releaseInputs)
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
                "grafana-history-handoff".takeIf { selected.disposableGrafanaRoster && !nativeGrafana && !grafanaSso },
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

    private fun packageTask(definition: GuestDefinition, inventory: AcquiredInventory, stage: Path): RuntimeVolume {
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
