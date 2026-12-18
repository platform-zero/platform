package net.datamancy.platform

internal data class GuestQuadlets(val files: Map<String, String>, val services: List<String>,
    val initializers: Map<String, String> = emptyMap())

internal object RuntimeQuadlets {
    // Guest-only: HA validates the immediate forwarding peer by IP, not DNS.
    fun unit(spec: GuestDeployment, process: RuntimeProcess) = "p0v3-${spec.name}-${process.id}"
    /** Quadlet -> generated systemd ExecStart: retain literal application dollars/specifiers. */
    private fun word(value: String): String {
        require('\u0000' !in value && '\r' !in value)
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\t", "\\t").replace("$", "$$").replace("%", "%%") + "\""
    }

    /** Guests use normal Quadlet lifecycle and a site-initialized rootful Podman store. */
    fun renderGuest(plan: GuestUnitPlan, releaseInputs: Set<String> = emptySet()): GuestQuadlets {
        fun inputPath(file: String) = if (file in releaseInputs) "/usr/share/p0/release-inputs/$file" else "/var/lib/p0/inputs/$file"
        val spec = plan.spec
        val policy = plan.policy
        val dependencies = plan.dependencies
        val order = plan.order
        val first = plan.firstDaemon
        val initializers = sortedMapOf<String, String>()
        val files = sortedMapOf<String, String>()
        fun network(id: String) = "p0v3-${spec.name}-net-$id"
        for (id in spec.networks) {
            files["${network(id)}.network"] = "[Network]\nNetworkName=${network(id)}\nInternal=true\n" +
                policy.subnet(id)?.let { "Subnet=$it\n" }.orEmpty()
        }
        for (p in spec.processes) {
            val unit = unit(spec, p)
            val inputs = (listOfNotNull(p.environmentFile) + p.files.map { it.file }).distinct().sorted()
            val restartStatus = policy.restartStatus(p.id)
            val source = buildString {
                append("[Unit]\nDescription=Platform Zero owned process ${spec.name}/${p.id}\n")
                if (restartStatus != null) append("StartLimitIntervalSec=30min\nStartLimitBurst=3\n")
                // Let the selected root daemon's health probe finish before
                // Quadlet starts creating unrelated networks in the same local Podman store.
                // Before is order-only: no new pulls, required services or failure propagation.
                if (p.id == first) {
                    for (id in (spec.networks - p.networks.toSet()).sorted()) {
                        append("Before=${network(id)}-network.service\n")
                    }
                }
                for (dep in dependencies.getValue(p.id)) {
                    val service = "p0v3-${spec.name}-$dep.service"
                    append("Requires=$service\nAfter=$service\n")
                }
                for (file in inputs) if (!p.oneShot || file in releaseInputs) append("AssertPathExists=${inputPath(file)}\n")
                // Keep the guest engine's default profile and lifecycle.
                container(spec, p, unit, p.imageId, globals = emptyList(),
                    networkName = { "${network(it)}.network" }, envPath = ::inputPath,
                    fileMount = { "Volume=${inputPath(it.file)}:${it.target}:ro,rprivate" },
                    volumeMount = { "Volume=/var/lib/p0/volumes/${it.volume}:${it.target}:rw,rprivate" },
                    args = processArgs(p), scopedAliases = guestNetworkAliases(p),
                    networkIps = policy.addresses(p.id), interfaceNames = policy.interfaces(p.id))
                val handoff = plan.handoffs[p.id]
                service(if (handoff != null) "ExecStartPre=${handoff.executable}\n"
                    else if (p.oneShot) "" else buildString {
                    if (restartStatus != null) append("RestartForceExitStatus=$restartStatus\nRestartSec=3s\n")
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
        if (first != null && spec.networks.size >= 32) {
            val firstNetworks = spec.processes.single { it.id == first }.networks.toSet()
            fun netJob(id: String) = "${network(id)}.network" to "${network(id)}-network.service"
            fun processJob(id: String) = "p0v3-vm-$id.container" to "p0v3-vm-$id.service"
            val jobs = firstNetworks.sorted().map(::netJob) + listOf(processJob(first)) +
                (spec.networks - firstNetworks).sorted().map(::netJob) + order.filterNot { it == first }.map(::processJob)
            require(jobs.size == files.size && jobs.map { it.first }.toSet() == files.keys &&
                jobs.map { it.second }.distinct().size == jobs.size)
            // Every original network/Requires edge points forward, including the special
            // root-before-foreign-networks edges. Keep the pure scheduling section out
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

    private fun StringBuilder.container(spec: GuestDeployment, p: RuntimeProcess, containerName: String,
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
        p.files.forEach { append("${fileMount(it)}\n") }
        p.volumes.forEach { append("${volumeMount(it)}\n") }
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

}
