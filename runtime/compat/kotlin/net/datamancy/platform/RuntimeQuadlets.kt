package net.datamancy.platform

import kotlinx.serialization.Serializable

@Serializable internal data class RuntimeQuadletBundle(val schemaVersion: Int = 1,
    val member: String, val specSha256: String, val files: Map<String, String>,
    val controllerEnforced: Set<String>, val runtimeAdmitted: Boolean = false)

/** Deterministic source units plus mandatory lifecycle drop-ins, never an independent launcher.
 * Prepared input fingerprints live in a controller-owned environment file; they are not known to
 * offline export. The installer/admission helper must verify that file against original input hashes.
 */
internal data class GuestQuadlets(val files: Map<String, String>, val services: List<String>,
    val initializers: Map<String, String> = emptyMap())

internal object RuntimeQuadlets {
    // Guest-only: HA validates the immediate forwarding peer by IP, not DNS.
    const val homeProxyIp = "172.30.250.6"
    fun unit(spec: PrivateDeploymentSpec, process: RuntimeProcess) = "p0v3-${spec.name}-${process.id}"
    fun unit(spec: PrivateDeploymentSpec, process: RuntimeProcess, host: PortableHostRuntime): String {
        require(spec.name == host.member)
        return host.unitName(process.id)
    }
    private fun name(spec: PrivateDeploymentSpec, id: String) = "p0v3-live-${spec.name}-$id"

    /** Quadlet -> generated systemd ExecStart: retain literal application dollars/specifiers. */
    private fun word(value: String): String {
        require('\u0000' !in value && '\r' !in value)
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\t", "\\t").replace("$", "$$").replace("%", "%%") + "\""
    }

    internal fun portableSocketPeer(process: RuntimeProcess): Boolean =
        process.controlSocketMount != null && process.id in setOf("caddy", "hub-controller")

    internal fun portablePeerMapping(process: RuntimeProcess, host: PortableHostRuntime): List<String> {
        require(portableSocketPeer(process) && process.userId > 0 && process.groupId > 0 && !process.oneShot)
        // Keep the image process ABI, but expose the owner UID/GID to the host-only socket.
        // Do not expose any other host user ID or loosen socket/path permissions.
        return listOf("--uidmap=0:0:1", "--uidmap=${process.userId}:${host.ownerUid}:1",
            "--gidmap=0:0:1", "--gidmap=${process.groupId}:${host.ownerGid}:1")
    }

    fun render(spec: PrivateDeploymentSpec): RuntimeQuadletBundle = renderBound(spec, null)
    fun render(spec: PrivateDeploymentSpec, host: PortableHostRuntime): RuntimeQuadletBundle = renderBound(spec, host)

    /** Guests use normal Quadlet lifecycle and a site-initialized rootful Podman store. */
    fun renderGuest(spec: PrivateDeploymentSpec, releaseInputs: Set<String> = emptySet()): GuestQuadlets {
        fun inputPath(file: String) = if (file in releaseInputs) "/usr/share/p0/release-inputs/$file" else "/var/lib/p0/inputs/$file"
        require(spec.name == "vm" && spec.store == RuntimeStore.CANONICAL_V2 && spec.fragmentBinding == null)
        require(spec.ingress == null && spec.nativeIngress == null) { "Guest does not support ingress publication" }
        require(spec.unmountedRecoveryVolumes.isEmpty() && spec.volumes.all { it.mappedOwners.isEmpty() }) {
            "Guest does not support unmounted recovery volumes or explicit owner mappings"
        }
        require(spec.processes.none { it.controlSocketMount != null || it.lateEnvironmentFile != null }) {
            "Guest does not support host control sockets or late environment inputs"
        }
        // Pure structural validation only; do not open any legacy host bindings.
        PrivateDeployment.validateGuest(spec)
        val rssEnrollment = "mastodon-rss-account-bootstrap"
        if (spec.processes.any { it.id == rssEnrollment }) {
            val enroll = spec.processes.single { it.id == rssEnrollment }
            val issuer = spec.processes.single { it.id == "mastodon-rss-feature" }
            require(enroll.oneShot && enroll.userId == 10000 && enroll.groupId == 10000 &&
                "mastodon-rss-tokens.json" in enroll.files.map { it.file } &&
                enroll.dependencies.containsAll(listOf(issuer.id, "social")) && issuer.oneShot && issuer.userId == 991 &&
                issuer.groupId == 991 && RuntimeMount("mastodon-bootstrap", "/bootstrap") in issuer.volumes) {
                "Unexpected native RSS token handoff endpoints"
            }
        }
        val dependencies = spec.processes.associate { p ->
            p.id to (p.dependencies + spec.databaseAccess.filter { it.consumer == p.id }.map { it.provider }).distinct()
        }
        val order = DependencyOrder.resolve(dependencies)
        val sharedCache = "valkey" in dependencies["auth-gateway"].orEmpty()
        val initializers = sortedMapOf<String, String>()
        val files = sortedMapOf<String, String>()
        fun network(id: String) = "p0v3-${spec.name}-net-$id"
        val homeProxy = spec.processes.any { it.id == "homeassistant" && "home-web" in it.networks }
        if (homeProxy) require(spec.processes.filter { "home-web" in it.networks }.map { it.id }.toSet() == setOf("caddy", "homeassistant"))
        for (id in spec.networks) {
            files["${network(id)}.network"] = "[Network]\nNetworkName=${network(id)}\nInternal=true\n" +
                if (id == "home-web" && homeProxy) "Subnet=172.30.250.0/29\n" else ""
        }
        for (p in spec.processes) {
            val unit = unit(spec, p)
            val inputs = (listOfNotNull(p.environmentFile) + p.files.map { it.file }).distinct().sorted()
            // HA Core exits with its documented RESTART_EXIT_CODE on an explicit
            // native restart. Do not treat an ordinary crash, OOM or restore
            // guard exit as a restart request, or rerun its initializer.
            val homeRestart = !p.oneShot && p.id == "homeassistant" && p.entrypoint == "/usr/local/bin/python3" &&
                p.command == listOf("-m", "homeassistant", "--config", "/config")
            val source = buildString {
                append("[Unit]\nDescription=Platform Zero owned process ${spec.name}/${p.id}\n")
                if (homeRestart) append("StartLimitIntervalSec=30min\nStartLimitBurst=3\n")
                // On the shared-cache guest, let the real Valkey health probe finish before
                // Quadlet starts creating unrelated networks in the same local Podman store.
                // Before is order-only: no new pulls, required services or failure propagation.
                if (p.id == "valkey" && sharedCache) {
                    require(!p.oneShot && dependencies.getValue(p.id).isEmpty()) {
                        "Shared Valkey must be a root daemon to order unrelated network jobs"
                    }
                    for (id in (spec.networks - p.networks.toSet()).sorted()) {
                        append("Before=${network(id)}-network.service\n")
                    }
                }
                for (dep in dependencies.getValue(p.id)) {
                    val service = "p0v3-${spec.name}-$dep.service"
                    append("Requires=$service\nAfter=$service\n")
                }
                for (file in inputs) if (!p.oneShot || file in releaseInputs) append("AssertPathExists=${inputPath(file)}\n")
                // The custom AppArmor profile belongs to the legacy host installation.
                // Keep the guest engine's default profile and lifecycle.
                container(spec, p, unit, p.imageId, globals = emptyList(),
                    networkName = { "${network(it)}.network" }, envPath = ::inputPath,
                    fileMount = { "Volume=${inputPath(it.file)}:${it.target}:ro,rprivate" },
                    volumeMount = { "Volume=/var/lib/p0/volumes/${it.volume}:${it.target}:rw,rprivate" },
                    args = processArgs(p), scopedAliases = guestNetworkAliases(p),
                    networkIps = if (homeProxy && p.id == "caddy") mapOf("home-web" to homeProxyIp) else emptyMap(),
                    interfaceNames = if (p.id == "livekit" && p.entrypoint == "/livekit-server") {
                        require("qualification-web" in p.networks)
                        mapOf("qualification-web" to "rtcice0")
                    } else emptyMap())
                service(if (p.id == rssEnrollment) "ExecStartPre=/usr/libexec/p0/rss-token-handoff\n"
                    else if (p.oneShot) "" else buildString {
                    if (homeRestart) append("RestartForceExitStatus=100\nRestartSec=3s\n")
                    val check = p.readinessHttpPort?.let { listOf("http", "$it", p.readinessHttpPath) }
                        ?: (listOf("exec") + p.readiness)
                    append("ExecStartPost=/usr/libexec/p0/guest-ready $unit ")
                    // This line goes straight to systemd, not through Quadlet's container command parser.
                    append(check.joinToString(" ", transform = ::word)).append('\n')
                }, oneShot = p.oneShot)
            }
            files["$unit.container"] = if (!p.oneShot) source else {
                val identity = ReleaseLocks.sha256((source + inputs.joinToString("\n")).toByteArray())
                initializers[unit] = identity
                val initializer = "/usr/libexec/p0/initializer"
                // Only site inputs can be retired after bootstrap. Release inputs are
                // immutable and asserted by the unit before recording an attempt.
                val siteArgs = inputs.filterNot { it in releaseInputs }.joinToString("") { " $it" }
                source + "ExecCondition=$initializer check $unit $identity\n" +
                    "ExecStartPre=$initializer begin $unit $identity$siteArgs\n" +
                    "ExecStartPost=$initializer complete $unit $identity\n"
            }
        }
        // The large shared-store graph can enqueue dozens of root containers and internal
        // networks together, before a single native probe finishes. Pace *start jobs*, not
        // live services. Four order-only chains cap this fan-out while the whole graph is
        // queued. There are no new pull-ins, success requirements, or locks held by daemons.
        if (sharedCache && spec.networks.size >= 32) {
            val cacheNetworks = spec.processes.single { it.id == "valkey" }.networks.toSet()
            fun netJob(id: String) = "${network(id)}.network" to "${network(id)}-network.service"
            fun processJob(id: String) = "p0v3-vm-$id.container" to "p0v3-vm-$id.service"
            val jobs = cacheNetworks.sorted().map(::netJob) + listOf(processJob("valkey")) +
                (spec.networks - cacheNetworks).sorted().map(::netJob) + order.filterNot { it == "valkey" }.map(::processJob)
            require(jobs.size == files.size && jobs.map { it.first }.toSet() == files.keys &&
                jobs.map { it.second }.distinct().size == jobs.size)
            // Every original network/Requires edge points forward, including the special
            // Valkey-before-foreign-networks edges. Keep the pure scheduling section out
            // of initializer identities: no command, input, fence or effect has changed.
            val width = 4
            for (i in width until jobs.size) {
                val file = jobs[i].first
                val after = "After=${jobs[i - width].second}"
                val original = files.getValue(file)
                // A native dependency can already be the predecessor in this lane.
                // Preserve its Requires and After; do not emit the same After twice.
                if (after !in original.lineSequence()) {
                    files[file] = original + "\n# Guest start window (order only)\n[Unit]\n$after\n"
                }
            }
        }
        return GuestQuadlets(files, order.map { "p0v3-${spec.name}-$it.service" }, initializers)
    }

    // Podman 5.4's global --network-alias overrides aliases supplied on individual networks.
    // Keep the short process name on every declared edge, without exporting scoped names to others.
    internal fun guestNetworkAliases(p: RuntimeProcess): Map<String,List<String>>? {
        if (p.networkAliases.isEmpty()) return null
        require(p.networkAliases.all { it.network in p.networks })
        return p.networks.associateWith { n -> (listOf(p.id) + p.networkAliases.filter { it.network == n }.map { it.host }).distinct() }
    }

    private fun processArgs(p: RuntimeProcess) = listOf("--memory=${p.memoryMiB}m", "--pids-limit=512",
        "--stop-timeout=30", "--image-volume=ignore")

    private fun StringBuilder.container(spec: PrivateDeploymentSpec, p: RuntimeProcess, containerName: String,
        image: String, globals: List<String>, networkName: (String) -> String, envPath: (String) -> String,
        fileMount: (RuntimeFile) -> String, volumeMount: (RuntimeMount) -> String,
        args: List<String>, labels: String = "", scopedAliases: Map<String,List<String>>? = null,
        interfaceNames: Map<String,String> = emptyMap(), networkIps: Map<String,String> = emptyMap()) {
        append("[Container]\nImage=$image\nContainerName=$containerName\n")
        if (globals.isNotEmpty()) append("GlobalArgs=${globals.joinToString(" ")}\n")
        for (network in p.networks) {
            val aliases = (scopedAliases?.getValue(network) ?: p.networkAliases.filter { it.network == network }.map { it.host }).map { "alias=$it" }
            val options = aliases + listOfNotNull(interfaceNames[network]?.let { "interface_name=$it" }, networkIps[network]?.let { "ip=$it" })
            append("Network=${networkName(network)}${if (options.isEmpty()) "" else ":" + options.joinToString(",")}\n")
        }
        if (scopedAliases == null) append("NetworkAlias=${p.id}\n")
        append("Pull=never\nReadOnly=true\nNoNewPrivileges=true\nDropCapability=all\n")
        append("User=${p.userId}:${p.groupId}\n")
        p.capabilities.forEach { append("AddCapability=$it\n") }
        append("Label=io.p0v3.private-deployment=${spec.name}\n")
        append(labels)
        p.environmentFile?.let { append("EnvironmentFile=${envPath(it)}\n") }
        p.lateEnvironmentFile?.let { append("EnvironmentFile=${envPath(it)}\n") }
        p.files.forEach { append("${fileMount(it)}\n") }
        p.volumes.forEach { append("${volumeMount(it)}\n") }
        p.controlSocketMount?.let { append("Volume=${it.source}:${it.target}:ro\n") }
        p.tmpfs.forEach { append("Tmpfs=$it:${p.tmpfsOptions(it)}\n") }
        p.entrypoint?.let { append("Entrypoint=${word(it)}\n") }
        if (p.command.isNotEmpty()) append("Exec=${p.command.joinToString(" ", transform = ::word)}\n")
        append("PodmanArgs=${args.joinToString(" ")}\n")
    }

    private fun StringBuilder.service(options: String = "", oneShot: Boolean = false) {
        append("[Service]\nRestart=no\nTimeoutStartSec=720\nTimeoutStopSec=120\nUMask=0077\n")
        append(options)
        append("UnsetEnvironment=CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST PODMAN_HOST CONTAINERS_CONF CONTAINERS_CONF_OVERRIDE CONTAINERS_STORAGE_CONF\n")
        if (oneShot) append("Type=oneshot\nRemainAfterExit=yes\n")
    }

    private fun renderBound(spec: PrivateDeploymentSpec, host: PortableHostRuntime?): RuntimeQuadletBundle {
        require(spec.fragmentBinding?.portable == host?.context?.binding) { "Quadlet render requires its exact site/run binding" }
        PrivateDeployment.validate(spec, portable = host?.context)
        require(spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 && spec.store == RuntimeStore.CANONICAL_V2)
        require(spec.ingress == null && spec.nativeIngress == null) { "Quadlet publication mapping is not admitted yet" }
        require(spec.volumes.all { it.mappedOwners.isEmpty() }) { "Quadlet mixed-owner volume mapping is not admitted yet" }
        val binding = requireNotNull(spec.fragmentBinding)
        val controller = requireNotNull(binding.controllerSha256)
        val uid = requireNotNull(binding.controllerUid); val gid = requireNotNull(binding.controllerGid)
        if (host != null) require(spec.name == host.member && uid.toLong() == host.ownerUid && gid.toLong() == host.ownerGid)
        val executable = host?.controllerPath()?.toString() ?: "/mnt/media/p0-v3/runtime-supervision/releases/$controller/bin/p0-v3-platform"
        val setpriv = host?.pinnedTool("setpriv")?.path ?: "/usr/bin/setpriv"
        val helper = "$setpriv --reuid=$uid --regid=$gid --init-groups $executable runtime"
        val root = host?.memberRoot ?: PrivateDeployment.BASE.resolve(spec.name)
        val siteArgs = host?.let { " ${it.context.policy.siteId} ${it.context.generation}" }.orEmpty()
        val suffix = if (host == null) "" else "-portable"
        val files = sortedMapOf<String, String>()
        for (p in spec.processes) {
            val unit = if (host == null) unit(spec, p) else unit(spec, p, host)
            val globals = host?.let(spec.store::globals) ?: listOf("--remote=false", "--module=${spec.store.module}", "--root=${spec.store.graph}",
                "--runroot=${spec.store.run}", "--network-config-dir=${spec.store.network}")
            val extra = (listOf("--replace=false", "--rm=false") + processArgs(p)).toMutableList()
            p.apparmorProfile?.let { extra += "--security-opt=apparmor=$it" }
            if (host != null && portableSocketPeer(p)) extra += portablePeerMapping(p, host)
            files["$unit.container"] = buildString {
                append("[Unit]\nDescription=Platform Zero owned process ${spec.name}/${p.id}\n")
                // Always false: copying a standalone .container must not bypass the mandatory
                // lifecycle drop-in. Only the complete installed bundle clears this condition.
                append("ConditionPathExists=!/\n")
                // No Requires=/After= application edges: the controller waits for actual readiness.
                container(spec, p, name(spec, p.id), p.image, globals,
                    networkName = { name(spec, it) }, envPath = { "$root/$it" },
                    fileMount = { "Secret=${name(spec, "file-${it.file}")},type=mount,target=${it.target},uid=${p.userId},gid=${p.groupId},mode=0400" },
                    volumeMount = { "Volume=${name(spec, "volume-${it.volume}")}:${it.target}:U" },
                    args = extra, labels = buildString {
                        append("Label=io.p0v3.runtime-fingerprint=${'$'}{P0_RUNTIME_FINGERPRINT}\n")
                        if (p.oneShot) append("Label=io.p0v3.initializer-intent=${'$'}{P0_INITIALIZER_INTENT}\n")
                    })
                service(buildString {
                    append("Environment=JAVA_HOME=${host?.javaHome ?: "/usr/lib/jvm/java-21-openjdk-amd64"}\n")
                    append("EnvironmentFile=${root.resolve(if (p.oneShot) "runtime.quadlet-${p.id}.env" else "runtime.quadlet.env")}\n")
                }, p.oneShot)
            }
            // The generated default Stop/Post remove containers. Installation without these exact
            // drop-ins is forbidden; they must also be audited in effective systemd configuration.
            files["$unit.service.d/50-p0-lifecycle.conf"] = "[Unit]\nConditionPathExists=\n[Service]\n" +
                "ExecStartPre=\nExecStartPre=$helper unit-admit$suffix$siteArgs ${spec.name} ${p.id}\n" +
                // The direct generated Podman ExecStart has a post-admission owner-death
                // gap. Keep the systemd unit as sole supervisor, but run its exact pinned
                // generator argv through an owner-checked unit-run helper at execution time.
                // Keep the supervising JVM out of the delegated parent cgroup before
                // Podman enables memory/pids for its child. Without this, enabling
                // domain controllers requires moving a live supervisor mid-launch.
                "Delegate=yes\nDelegateSubgroup=p0v3-supervisor\n" +
                "ExecStart=\nExecStart=$helper unit-run$suffix$siteArgs ${spec.name} ${p.id}\n" +
                "ExecStop=\nExecStop=$helper unit-stop$suffix$siteArgs ${spec.name} ${p.id}\n" +
                // Post-stop runs even after a lost native stop ACK. The first helper
                // reconciles an original stop; the second fences and contains an
                // owner-dead foreground launch if the JVM was killed by systemd.
                "ExecStopPost=\nExecStopPost=-$helper unit-stop$suffix$siteArgs ${spec.name} ${p.id}\n" +
                "ExecStopPost=$helper unit-guard$suffix$siteArgs ${spec.name} ${p.id}\n"
        }
        return RuntimeQuadletBundle(member = spec.name, specSha256 = ReleaseLocks.sha256(
            kotlinx.serialization.json.Json.encodeToString(PrivateDeploymentSpec.serializer(), spec).toByteArray()),
            files = files, controllerEnforced = setOf("dependencyReadiness", "readiness", "imageId",
                "initializationHistory", "databaseAccess", "inputOwnership", "volumeOwnership",
                "unmountedRecoveryVolumes", "resourceProvisioning", "capacity", "locksAndFences", "unitAdmission"))
    }
}
