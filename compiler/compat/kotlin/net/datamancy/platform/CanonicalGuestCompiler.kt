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
    @Serializable private data class Selection(val schemaVersion: Int, val fragments: List<String>,
        val imageFileCapabilities: Map<String, List<String>> = emptyMap(),
        val referenceModules: List<String> = emptyList(), val disposableMasChat: Boolean = false,
        val disposableElementChat: Boolean = false, val disposableGrafanaRoster: Boolean = false,
        val disposableQbittorrentPeer: Boolean = false, val disposableErpRoster: Boolean = false)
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
        val selected = Json.decodeFromString<Selection>(Files.readString(selectionFile))
        require(selected.schemaVersion == 1 && selected.fragments.isNotEmpty() &&
            selected.fragments.distinct().size == selected.fragments.size) { "Select distinct canonical fragment paths" }
        val source = selected.fragments.sorted().map(::load)
        val fragments = source.filter { it.taskBytes == null }.map {
            GuestPortalWiring.project(GuestFireflyImporterWiring.project(GuestErpWiring.project(it.fragment)))
        }
        require(!(selected.disposableMasChat && selected.disposableElementChat)) { "Select exactly one disposable Matrix roster" }
        val chatProfile = selected.disposableMasChat || selected.disposableElementChat
        val peers = if (chatProfile) GuestMasPeer.wire(fragments) else fragments
        val wired = GuestIngressWiring.project(GuestOwnerMail.wire(peers)).associateBy { it.product }
        val loaded = source.map { if (it.taskBytes == null) it.copy(fragment = wired.getValue(it.fragment.product)) else it }
        val definitions = loaded.map { it.fragment }
        val boot = loaded.filter { it.taskBytes == null }.map { it.fragment }
        require(!selected.disposableGrafanaRoster || (!chatProfile && GuestGrafanaRoster.available(boot))) {
            "Disposable Grafana roster requires its canonical private mail, issuer, ingress and metrics closure without a mandatory chat roster"
        }
        val disposableProfiles = listOf(chatProfile, selected.disposableGrafanaRoster, selected.disposableQbittorrentPeer, selected.disposableErpRoster)
        require(disposableProfiles.count { it } <= 1) { "Select at most one disposable commissioning profile" }
        require(!selected.disposableQbittorrentPeer || (GuestOwnerMail.available(boot) &&
            boot.any { it.id == "private-qbittorrent" && it.revision == 1 })) {
            "Disposable qBittorrent peer requires qBittorrent r1 and canonical private owner mail"
        }
        require(!selected.disposableErpRoster || GuestBusinessSiteInputs.erpRosterAvailable(boot)) {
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
            if (boot.any(GuestWiki::selected)) require(verified.single { it.product == "wikijs" }.imageId == GuestWiki.imageId) {
                "Wiki.js archive differs from the pinned v2.5.317 linux/amd64 config"
            }
            val inventory = AcquiredInventory(1, "acquired", verified)
            val forgejoRoster = setOf("v2/forgejo/r5", "v3/caddy/r3").all { it in selected.fragments } &&
                verified.single { it.product == "forgejo" }.imageId == "b5ae2a0d5d9abdf9a4ac005f65d8971068789d4f5e19a3b8b541e26e8d8a3c0f"
            val specs = boot.map { fragment ->
                val spec = fragment.project(inventory, "vm", FragmentPhase.INSTALL).spec
                if (forgejoRoster && fragment.product == "forgejo") spec.copy(processes = spec.processes.map { p ->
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
                    it.copy(readiness = SeafileRuntime.guestProbe(it.id, it.readiness))
                }) else if (fragment.id == "private-mastodon-shared-redis-bridge" && fragment.revision == 5) {
                    // r5's two Rails runners retained Bundler's arguments after switching the entrypoint to tini.
                    // Reuse the daemon's actual launcher for those runners; never invoke a shell builtin as argv[0].
                    val daemon = spec.processes.single { it.id == "mastodon" }; val launcher = daemon.command.take(2)
                    require(daemon.entrypoint == "/usr/bin/tini" && launcher == listOf("--", "/usr/local/bundle/bin/bundle"))
                    spec.copy(processes = spec.processes.map { p ->
                        if (p.id == "mastodon-redis-bridge") GuestMastodonRedisBridgeReadiness.project(p)
                        else if (p.id == "sidekiq") GuestMastodonSidekiqReadiness.project(p)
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
                p.copy(networks = (p.networks + attachments[p.id].orEmpty()).distinct(), networkAliases = p.networkAliases.map { alias ->
                    if (alias.host.endsWith(".datamancy.net")) alias.copy(host = GuestIngressWiring.guestHost(alias.host)) else alias
                }, capabilities =
                    (p.capabilities + selected.imageFileCapabilities[p.id].orEmpty()).distinct())
            }
            require(processes.map { it.id }.containsAll(selected.imageFileCapabilities.keys)) { "Capability binding for unselected process" }
            val spec = PrivateDeploymentSpec(name = "vm", store = RuntimeStore.CANONICAL_V2, processes = processes,
                volumes = specs.flatMap { it.volumes }, networks = specs.flatMap { it.networks }.distinct(),
                databaseAccess = specs.flatMap { it.databaseAccess })
            val releaseInputs = sortedSetOf<String>()
            val assets = Files.createDirectory(stage.resolve("release-inputs"))
            val templates = Files.createDirectory(stage.resolve("site-templates"))
            val freshEnvs = sortedSetOf<String>()
            for (definition in loaded.filter { it.taskBytes == null }) {
                for ((name, content) in GuestReleaseInputs.forFragment(definition.ref, definition.fragment)) {
                    require(releaseInputs.add(name)) { "Duplicate release input: $name" }
                    Files.writeString(assets.resolve(name), content)
                }
                for ((name, text) in GuestReleaseInputs.privateEnvironmentTemplates(definition.ref)) {
                    val f = definition.fragment
                    require(f.inputs.any { it.name == name && it.owner == f.product } && f.processes.any { it.environmentFile == name })
                    require(name !in releaseInputs && freshEnvs.add(name)) { "Duplicate site template for $name" }
                    Files.writeString(templates.resolve(name), text)
                }
            }
            for ((name, text) in GuestOciSiteInputs.forSelection(boot, inventory, images)) {
                require(releaseInputs.add(name) && name !in freshEnvs) { "Duplicate artifact-derived release input: $name" }
                Files.writeString(assets.resolve(name), text)
            }
            val rendered = GuestSiteRender.plan(boot, grafanaRoster = selected.disposableGrafanaRoster, erpRoster = selected.disposableErpRoster)
            val siteRendered = mutableListOf<GuestSiteRender.File>()
            for (file in rendered) {
                require(file.name !in releaseInputs && file.name !in freshEnvs) { "Conflicting payload sources for ${file.name}" }
                if ("{{p0:" !in file.text && file.name.substringAfterLast('.') in setOf("js","cjs","php","sh","py","rb")) {
                    releaseInputs += file.name; Files.writeString(assets.resolve(file.name),file.text)
                } else {
                    siteRendered += file; Files.writeString(templates.resolve(file.name),file.text)
                }
            }
            if (forgejoRoster) {
                val dir = Files.createDirectory(stage.resolve("site-forgejo-templates"))
                val env = siteRendered.single { it.name == "forgejo-migration.env" }.text
                require("P0_FORGEJO_ROSTER" !in env)
                Files.writeString(dir.resolve("forgejo-migration.env"), env.trimEnd('\n') + "\nP0_FORGEJO_ROSTER=fresh-disposable-v1\n")
            }
            require(!chatProfile || GuestMasRoster.capable(boot)) { "Disposable Matrix chat requires the canonical Element, issuer and private mail closure" }
            if (GuestOwnerMail.available(boot)) {
                val alternates = Files.createDirectory(stage.resolve("site-mail-templates"))
                val contents = siteRendered.associate { it.name to it.text }
                val delivery = GuestOwnerMail.templates(contents)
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
                if (GuestAlertmanagerRoster.available(boot)) {
                    val dir = Files.createDirectory(stage.resolve("site-alertmanager-templates"))
                    for ((name, text) in GuestAlertmanagerRoster.templates(delivery)) {
                        require(name in contents); Files.writeString(dir.resolve(name), text)
                    }
                }
                if (GuestOwnerMail.prometheusRoster(boot)) {
                    val alternate = Files.createDirectory(stage.resolve("site-prometheus-templates"))
                    val visitor = GuestRosterPrincipal("prometheus-excluded", "metricsvisitor",
                        "prometheus-excluded-issuer", "prometheus-excluded-mailbox", null)
                    for ((name, text) in withConsoleVerification(guestRosterTemplates(delivery, "p0v3-edge", listOf(visitor)))) {
                        require(name in contents)
                        Files.writeString(alternate.resolve(name), text)
                    }
                }
                if (chatProfile) {
                    val dir = Files.createDirectory(stage.resolve(if (selected.disposableElementChat) "site-element-templates" else "site-mas-templates"))
                    for ((name, text) in GuestMasRoster.templates(delivery, contents.getValue("mas.yaml"),
                        elementChat = selected.disposableElementChat)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (GuestFederationSiteInputs.sogoDraftsCapable(boot)) {
                    val roster = Files.createDirectory(stage.resolve("site-sogo-templates"))
                    for ((name, text) in GuestSogoRoster.templates(contents)) {
                        require(name in contents)
                        Files.writeString(roster.resolve(name), text)
                    }
                }
                if (selected.disposableErpRoster) {
                    val dir = Files.createDirectory(stage.resolve("site-erp-templates"))
                    for ((name, text) in GuestBusinessSiteInputs.erpRoster(delivery, contents)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (selected.disposableGrafanaRoster) {
                    val dir = Files.createDirectory(stage.resolve("site-grafana-templates"))
                    for ((name, text) in GuestGrafanaRoster.templates(boot, delivery, contents)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (GuestHubRoster.available(boot)) {
                    val dir = Files.createDirectory(stage.resolve("site-hub-templates"))
                    for ((name, text) in GuestHubRoster.templates(delivery, contents)) {
                        require(name in contents)
                        Files.writeString(dir.resolve(name), text)
                    }
                }
                if (GuestSeafileRoster.available(boot)) {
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
            val pki = CanonicalGuestPki.plan(loaded.filter { it.taskBytes == null }.associate { it.ref to it.fragment })
            val pkiNames = pki.outputs.map { it.name }.toSet()
            require(pkiNames.none { it in releaseInputs || it in freshEnvs || it in siteNames })
            lines("site-pki.tsv", pki.rows())
            lines("site-render.tsv", siteRendered.map { it.row() })
            val policyFields = GuestSiteRender.policyFields(siteRendered)
            require(!selected.disposableQbittorrentPeer || "qbt-legal" in policyFields && "planka-terms" !in policyFields) {
                "Disposable qBittorrent peer requires the native legal notice without a Planka commissioning workflow"
            }
            lines("site-policy.list", policyFields + listOfNotNull(
                "mas-roster".takeIf { selected.disposableMasChat }, "element-roster".takeIf { selected.disposableElementChat },
                "qbt-private-peer".takeIf { selected.disposableQbittorrentPeer }, "erp-roster".takeIf { selected.disposableErpRoster }))
            lines("inputs.tsv", boot.flatMap { it.inputs }.groupBy { it.name }.toSortedMap().map { (name, inputs) ->
                val input = inputs.first()
                "$name\t${input.owner}\t${input.purpose}\t${inputs.flatMap { it.consumers }.sorted().joinToString(",")}\t${when (name) { in releaseInputs -> "release"; in freshEnvs -> "fresh-env"; in pkiNames -> "site-pki"; in siteNames -> "site-render"; else -> "site" }}"
            })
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
