package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

@Serializable internal data class QuadletResourceIntent(val schemaVersion: Int = 1,
    val member: String, val fingerprint: String, val kind: String, val resource: String,
    val sourceSha256: String? = null)
@Serializable internal data class QuadletResourceResult(val schemaVersion: Int = 1,
    val intentSha256: String, val observedId: String, val observedLabelsSha256: String)

/** Prepares graph-declared Podman *resources*, never a process. Each network, volume or
 * secret gets one fsynced original effect; missing ACK cannot be bypassed by a second
 * create. Owner holds generation + member locks for the entire resource phase.
 */
internal class RuntimeQuadletResources(private val generationRoot: Path, private val runtimeRoot: Path,
    private val commands: RuntimeCommands = PrivateRootfulCommands(60, RuntimeStore.CANONICAL_V2),
    private val host: PortableHostRuntime? = null,
    private val detachedNetworkCreate: RuntimeCommands? = null,
    private val allocationFixture: CanonicalNetworkAllocator.Fixture? = null,
    private val fixtureLedger: Boolean = false) {
    init {
        require((host?.context?.detachedFixture == true) == (detachedNetworkCreate != null)) {
            "Detached resource fixtures require an explicit network create transport"
        }
        require(allocationFixture == null || (host == null && commands !is PrivateRootfulCommands)) {
            "A fixture inventory may not enter either production transport"
        }
        require(!fixtureLedger || allocationFixture != null)
    }
    private val json = Json { encodeDefaults = true }

    companion object {
        fun portable(host: PortableHostRuntime): RuntimeQuadletResources = RuntimeQuadletResources(host.generationRoot,
            host.context.memberBase, RuntimeStore.CANONICAL_V2.readbackCommands(host, 60), host)
    }

    private fun requireScope(spec: PrivateDeploymentSpec, fingerprint: String, inputHashes: Map<String, String>, create: Boolean) {
        require(spec.fragmentBinding?.portable == host?.context?.binding)
        if (host == null) return
        host.requireOwner()
        host.requireMember(spec)
        require(generationRoot == host.generationRoot && runtimeRoot == host.context.memberBase)
        if (create) host.requireOwnerLocks()
        if (detachedNetworkCreate != null) require(spec.networks == listOf("net") && spec.volumes.isEmpty() &&
            spec.processes.all { it.networks == listOf("net") && it.files.isEmpty() && it.volumes.isEmpty() }) {
            "Detached resource fixtures may only observe and create the single default network"
        }
        val bytes = ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"))
        val bundle = json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
        val stage = json.decodeFromString<GenerationIntent>(ReleasePrivateFiles.read(generationRoot.resolve("stage.intent.json"), 8192)
            .decodeToString(throwOnInvalidSequence = true))
        require(bundle.request.portable == host.context.binding && bundle.request.id == host.context.generation &&
            bundle.request.store == spec.store && stage.bundleSha256 == ReleaseLocks.sha256(bytes) &&
            (stage.action == "stage" || !create && stage.action == "restore-import"))
        val pin = bundle.members.single()
        require(pin.spec == spec && pin.inputHashes == inputHashes && pin.runtimeFingerprint == fingerprint)
    }
    private fun items(spec: PrivateDeploymentSpec) = buildList {
        spec.networks.forEach { add(Triple("network", it, null)) }
        spec.volumes.forEach { add(Triple("volume", "volume-${it.id}", null)) }
        spec.processes.flatMap { it.files }.map { it.file }.distinct().sorted().forEach {
            add(Triple("secret", "file-$it", it))
        }
    }
    private fun snapshot() = allocationFixture?.read?.invoke() ?: CanonicalNetworkAllocator.read(host, commands)
    private fun absent(path: Path)=InstallationNetworkLedger.absent(path)

    /** Recovered and restarted targets never infer a native acknowledgement. An older
     * receipt may still be audited on its historic path, but never gains a new ledger. */
    fun auditProvisioned(spec: PrivateDeploymentSpec, fingerprint: String,
        inputHashes: Map<String, String>): List<QuadletResourceResult> {
        requireScope(spec, fingerprint, inputHashes, create = false)
        require(PrivateDeployment.expectedFingerprint(spec, inputHashes, host?.context) == fingerprint &&
            spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
        val memberRoot = runtimeRoot.resolve(spec.name)
        ReleasePrivateFiles.directory(memberRoot)
        inputHashes.forEach { (file, sha) ->
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(memberRoot.resolve(file))) == sha)
        }
        val ledger=InstallationNetworkLedger.read(generationRoot)
        if (ledger!=null) requireReuseOwner(memberRoot)
        PrivateNetworkRetirement.requireActivationAllowed(generationRoot)
        val acknowledged=if (ledger!=null) {
            val identity=InstallationNetworkLedger.select(generationRoot,spec,fingerprint,inputHashes,host)
            InstallationNetworkLedger.requireScope(ledger,identity,spec,fingerprint)
            val observed=snapshot()
            InstallationNetworkLedger.requireAcknowledged(generationRoot,ledger)
                .onEach { InstallationNetworkLedger.requireLive(it,observed) }.associateBy { it.row.role }
        } else emptyMap()
        return items(spec).map { (kind,id,source) ->
            val ack=acknowledged[id].takeIf { kind=="network" }
            auditResource(spec,fingerprint,inputHashes,kind,id,source,ack?.row).also { result ->
                if (ack!=null) require(result.observedId==ack.id && result.observedLabelsSha256==ack.labelsSha256) {
                    "Installation network ACK differs from native readback"
                }
            }
        }.also {
            if (ledger!=null) {
                val observed=snapshot()
                require(InstallationNetworkLedger.requireAcknowledged(generationRoot,ledger)==acknowledged.values.toList()) {
                    "Original installation network receipts drifted during reuse"
                }
                acknowledged.values.forEach { InstallationNetworkLedger.requireLive(it,observed) }
                requireReuseOwner(memberRoot)
                PrivateNetworkRetirement.requireActivationAllowed(generationRoot)
            }
        }
    }
    private fun requireReuseOwner(memberRoot: Path) {
        when {
            allocationFixture!=null -> allocationFixture.requireOwner()
            host!=null -> host.requireOwnerLocks()
            else -> {
                require(commands is PrivateRootfulCommands && commands.store==RuntimeStore.CANONICAL_V2 &&
                    generationRoot.parent==GenerationRuntime.BASE && runtimeRoot==PrivateDeployment.BASE)
                val pid=ProcessHandle.current().pid()
                require(QuadletNativeLockProof.classify(pid,QuadletNativeLockProof.startTicks(pid),generationRoot.parent.resolve("generation.lock"),
                    memberRoot.resolve("runtime.lock"))==QuadletOwnerProof.VERIFIED) { "Installation reuse requires both original owner locks" }
            }
        }
    }
    private fun auditResource(spec: PrivateDeploymentSpec,fingerprint: String,inputHashes: Map<String,String>,kind: String,id: String,
        source: String?,networkRow: InstallationNetworkLedger.NetworkRow?): QuadletResourceResult {
            val name = "p0v3-live-${spec.name}-$id"
            val original = ReleasePrivateFiles.read(generationRoot.resolve("quadlet-resource-$kind-$id.intent.json"), 8192)
            val intent = json.decodeFromString<QuadletResourceIntent>(original.decodeToString())
            val result = json.decodeFromString<QuadletResourceResult>(ReleasePrivateFiles.read(
                generationRoot.resolve("quadlet-resource-$kind-$id.result.json"), 8192).decodeToString())
            require(intent.schemaVersion == 1 && intent.member == spec.name && intent.fingerprint == fingerprint &&
                intent.kind == kind && intent.resource == name && intent.sourceSha256 == source?.let(inputHashes::getValue) &&
                result.schemaVersion == 1 && result.intentSha256 == ReleaseLocks.sha256(original))
            val native = commands.run(listOf(kind, "inspect", name))
            require(native.exitCode == 0 && native.output.toByteArray().size in 1..65536)
            val observed = json.parseToJsonElement(native.output).jsonArray.single().jsonObject
            val values = if (kind == "secret") observed.getValue("Spec").jsonObject else observed
            val nativeName = values.getValue(if (kind == "network") "name" else "Name").jsonPrimitive.content
            val labels = values.getValue(if (kind == "network") "labels" else "Labels").jsonObject
            val nativeId = when (kind) {
                "network" -> values.getValue("id").jsonPrimitive.content
                "secret" -> observed.getValue("ID").jsonPrimitive.content
                else -> name
            }
            require(nativeName == name && nativeId == result.observedId &&
                labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
                labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == fingerprint &&
                result.observedLabelsSha256 == ReleaseLocks.sha256(labels.toString().toByteArray())) {
                "Recovered Quadlet resource changed since its original create ACK"
            }
            if (networkRow!=null) requireNetwork(observed,networkRow.subnet)
            return result
    }
    private fun requireNetwork(row: JsonObject,subnet: String) {
        require(row.getValue("driver").jsonPrimitive.content=="bridge" && row.getValue("internal").jsonPrimitive.boolean &&
            !row.getValue("ipv6_enabled").jsonPrimitive.boolean &&
            CanonicalNetworkAllocator.subnets(row)==listOf(CanonicalNetworkAllocator.cidr(subnet))) {
            "Native network inspect differs from explicit IPv4 allocation"
        }
    }
    fun provision(spec: PrivateDeploymentSpec, fingerprint: String, inputHashes: Map<String, String>): List<QuadletResourceResult> {
        requireScope(spec, fingerprint, inputHashes, create = true)
        if (host == null) RuntimeQuadlets.render(spec) else RuntimeQuadlets.render(spec, host)
        require(PrivateDeployment.expectedFingerprint(spec, inputHashes, host?.context) == fingerprint &&
            spec.ingress == null && spec.nativeIngress == null)
        ReleasePrivateFiles.directory(generationRoot)
        val memberRoot = runtimeRoot.resolve(spec.name)
        ReleasePrivateFiles.directory(memberRoot)
        require(!Files.exists(memberRoot.resolve("runtime.owner"), NOFOLLOW_LINKS) &&
            RuntimeMaintenance.read(memberRoot, fingerprint) == null)
        // Check *every* protected source before the first native effect, not just as its
        // secret is reached. No source is generated, rewritten or renamed here.
        inputHashes.forEach { (name, expected) ->
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(memberRoot.resolve(name))) == expected) {
                "Protected Quadlet input changed"
            }
        }
        val items = items(spec)
        val allocationPath = generationRoot.resolve("quadlet-network-allocation.intent.json")
        val usesLedger=detachedNetworkCreate==null && (allocationFixture==null || fixtureLedger)
        val prior=InstallationNetworkLedger.read(generationRoot)
        PrivateNetworkRetirement.requireActivationAllowed(generationRoot)
        val expectedPaths=items.flatMap { (kind,id,_) -> listOf("intent","result").map { "quadlet-resource-$kind-$id.$it.json" } }.toSet()
        require(absent(allocationPath) && Files.newDirectoryStream(generationRoot,"quadlet-resource-*.json").use { paths ->
            paths.all { prior!=null && usesLedger && it.fileName.toString() in expectedPaths }
        } && (prior==null || usesLedger) && (prior!=null || Files.newDirectoryStream(generationRoot,
            "quadlet-installation-network-*.observed-v1.json").use { !it.iterator().hasNext() })) {
            "Prior Quadlet allocation or foreign resource receipt; do not adopt or provision a remainder"
        }
        fun unclaimed(kind: String, name: String) {
            val exists = commands.run(listOf(kind, "exists", name))
            require(exists.exitCode == 1 && exists.output.isEmpty()) { "Owned resource already exists or absence is uncertain" }
        }
        // A fixture of the portable joined-owner path has its own constrained fake transport.
        // Every real canonical path, including portable, must use an admitted allocation.
        val explicit = detachedNetworkCreate == null
        require(spec.store == RuntimeStore.CANONICAL_V2)
        val pid = ProcessHandle.current().pid()
        val ticks = if (explicit && host == null && allocationFixture == null) {
            require(commands is PrivateRootfulCommands && commands.store == RuntimeStore.CANONICAL_V2 &&
                generationRoot.parent == GenerationRuntime.BASE && runtimeRoot == PrivateDeployment.BASE)
            QuadletNativeLockProof.startTicks(pid)
        } else 0L
        val ownedBundle = if (ticks != 0L) {
            val bytes = ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"))
            val bundle = json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
            val pin = bundle.members.single { it.spec.name == spec.name }
            require(bundle.request.id == generationRoot.fileName.toString() && pin.spec == spec &&
                pin.inputHashes == inputHashes && pin.runtimeFingerprint == fingerprint)
            bytes
        } else null
        fun owner() {
            when {
                allocationFixture != null -> allocationFixture.requireOwner()
                host != null -> requireScope(spec, fingerprint, inputHashes, create = true)
                else -> {
                    require(QuadletNativeLockProof.classify(pid, ticks, generationRoot.parent.resolve("generation.lock"),
                        memberRoot.resolve("runtime.lock")) == QuadletOwnerProof.VERIFIED) { "Canonical allocation requires both original owner locks" }
                    require(ReleasePrivateFiles.read(generationRoot.resolve("bundle.json")).contentEquals(requireNotNull(ownedBundle)))
                }
            }
            require(absent(memberRoot.resolve("runtime.owner")) && RuntimeMaintenance.read(memberRoot, fingerprint) == null)
            PrivateNetworkRetirement.requireActivationAllowed(generationRoot)
        }
        owner()
        val identity=if (usesLedger) InstallationNetworkLedger.select(generationRoot,spec,fingerprint,inputHashes,host) else null
        val progress=if (prior!=null) {
            InstallationNetworkLedger.requireScope(prior,requireNotNull(identity),spec,fingerprint)
            InstallationNetworkLedger.readProgress(generationRoot,prior)
        } else emptyMap()
        val existing=mutableMapOf<Pair<String,String>,QuadletResourceResult>()
        val pending=items.filter { (kind,id,_) ->
            val intent=!absent(generationRoot.resolve("quadlet-resource-$kind-$id.intent.json"))
            val result=!absent(generationRoot.resolve("quadlet-resource-$kind-$id.result.json"))
            require(intent==result && (kind!="network" || result==(id in progress))) {
                "Original resource effect uncertain; reconcile separately, do not replay"
            }
            !result
        }
        val guard=if (explicit) {
            val initial=snapshot()
            progress.values.forEach { InstallationNetworkLedger.requireLive(it,initial) }
            val missing=pending.filter { it.first=="network" }.map { it.second }.toSet()
            val demands=InstallationNetworkLedger.demands(spec,missing)
            // When all networks are acknowledged, capacity is irrelevant: inspect only.
            val plan=if (demands.isEmpty()) CanonicalNetworkAllocator.Plan(emptyMap(),emptyList())
                else CanonicalNetworkAllocator.plan(demands,initial)
            if (prior!=null) require(prior.networks.filter { it.role in missing }.all {
                plan.assigned.getValue(it.name).cidr()==it.subnet
            }) { "Unattempted allocation changed; no automatic reassignment or replay" }
            for ((kind,id,source) in items-pending.toSet()) {
                val checked=auditResource(spec,fingerprint,inputHashes,kind,id,source,progress[id]?.row.takeIf { kind=="network" })
                if (kind=="network") require(checked.observedId==progress.getValue(id).id)
                existing[kind to id]=checked
            }
            CanonicalNetworkAllocator.Guard(initial,plan).also {
                pending.forEach { (kind,id,_) -> unclaimed(kind,"p0v3-live-${spec.name}-$id") }
                it.check(snapshot())
                owner()
            }
        } else null
        val manifest=when {
            !usesLedger -> null
            prior!=null -> prior
            else -> InstallationNetworkLedger.create(generationRoot,requireNotNull(identity),spec,fingerprint,requireNotNull(guard).plan)
        }
        val allocation = guard?.takeIf { !usesLedger }?.let { checked ->
            json.encodeToString(buildJsonObject {
                put("schemaVersion", 1)
                put("member", spec.name)
                put("fingerprint", fingerprint)
                putJsonArray("orderedNetworks") { checked.plan.assigned.forEach { (name, block) -> addJsonObject {
                    put("name", name); put("subnet", block.cidr())
                } } }
                putJsonArray("spareSubnets") { checked.plan.reserve.forEach { add(JsonPrimitive(it.cidr())) } }
            }).encodeToByteArray().also { ReleasePrivateFiles.save(allocationPath, it) }
        }
        fun requirePlan() {
            owner()
            if (manifest!=null) require(InstallationNetworkLedger.read(generationRoot)==manifest) { "Installation ledger changed" }
            if (allocation!=null) require(ReleasePrivateFiles.read(allocationPath).contentEquals(allocation)) {
                "Canonical allocation record drifted; reconcile, do not recreate"
            }
        }
        val expectedProgress=progress.toMutableMap()
        return items.map { (kind, id, source) ->
            requirePlan()
            if (manifest!=null) require(InstallationNetworkLedger.readProgress(generationRoot,manifest)==expectedProgress) {
                "Original installation network receipts drifted"
            }
            existing[kind to id]?.let { return@map it }
            val name = "p0v3-live-${spec.name}-$id"
            val intentPath = generationRoot.resolve("quadlet-resource-$kind-$id.intent.json")
            val resultPath = generationRoot.resolve("quadlet-resource-$kind-$id.result.json")
            require(absent(intentPath) && absent(resultPath)) {
                "Original Quadlet resource effect already attempted; reconcile, do not recreate"
            }
            unclaimed(kind, name)
            guard?.check(snapshot())
            requirePlan()
            val original = QuadletResourceIntent(member = spec.name, fingerprint = fingerprint, kind = kind,
                resource = name, sourceSha256 = source?.let(inputHashes::getValue))
            val bytes = json.encodeToString(original).toByteArray()
            ReleasePrivateFiles.save(intentPath, bytes)
            val labels = listOf("--label=io.p0v3.private-deployment=${spec.name}",
                "--label=io.p0v3.runtime-fingerprint=$fingerprint")
            val args = when (kind) {
                "network" -> listOf("network", "create", "--internal") +
                    (guard?.let { listOf("--subnet", it.plan.assigned.getValue(name).cidr()) }.orEmpty()) + labels + name
                "volume" -> listOf("volume", "create") + labels + name
                "secret" -> listOf("secret", "create") + labels + listOf(name,
                    if (host == null) memberRoot.resolve(requireNotNull(source)).toString() else "-")
                else -> error("Undeclared resource kind")
            }
            requirePlan()
            val created = when {
                detachedNetworkCreate != null -> {
                    require(kind == "network" && id == "net" && source == null)
                    requireNotNull(host).requireOwnerLocks()
                    detachedNetworkCreate.run(args)
                }
                host == null -> commands.run(args)
                else -> {
                    // Podman runs as root: never let it reopen an owner-controlled source path.
                    val payload = source?.let { ReleasePrivateFiles.read(memberRoot.resolve(it)) }
                    try {
                        require(payload == null || ReleaseLocks.sha256(payload) == original.sourceSha256)
                        val command = spec.store.selectedCommand(host, args)
                        host.requireOwnerLocks()
                        command.run(60, 4096, stdin = payload)
                    } finally { payload?.fill(0) }
                }
            }
            require(created.exitCode == 0 && created.output.toByteArray().size <= 4096) {
                "Original resource create ACK missing; original intent retained"
            }
            val reply = commands.run(listOf(kind, "inspect", name))
            require(reply.exitCode == 0 && reply.output.toByteArray().size in 1..65536)
            val observed = json.parseToJsonElement(reply.output).jsonArray.single().jsonObject
            val actualName = when (kind) {
                "secret" -> observed.getValue("Spec").jsonObject.getValue("Name").jsonPrimitive.content
                "network" -> observed.getValue("name").jsonPrimitive.content
                else -> observed.getValue("Name").jsonPrimitive.content
            }
            val actualLabels = when (kind) {
                "secret" -> observed.getValue("Spec").jsonObject.getValue("Labels").jsonObject
                "network" -> observed.getValue("labels").jsonObject
                else -> observed.getValue("Labels").jsonObject
            }
            require(actualName == name && actualLabels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
                actualLabels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == fingerprint) {
                "Foreign Podman resource after original create"
            }
            val observedId = when (kind) {
                "secret" -> observed.getValue("ID").jsonPrimitive.content
                "network" -> observed.getValue("id").jsonPrimitive.content
                else -> actualName // Podman volume inspect has no separate ID.
            }
            require(if (kind == "secret") observedId.matches(Regex("[a-f0-9]{25}"))
                else if (kind == "network") observedId.matches(Regex("[a-f0-9]{64}"))
                else observedId == name) { "Invalid native resource identity" }
            require(ReleasePrivateFiles.read(intentPath,8192).contentEquals(bytes) && absent(resultPath)) {
                "Original resource intent changed before acknowledgement"
            }
            val config=if (guard!=null) {
                val now=snapshot()
                if (kind=="network") {
                    requireNetwork(observed,guard.plan.assigned.getValue(name).cidr())
                    guard.accept(name,observedId,now)
                    now.configured.getValue(name)
                } else { guard.check(now); null }
            } else null
            requirePlan()
            val result = QuadletResourceResult(intentSha256 = ReleaseLocks.sha256(bytes),
                observedId = observedId, observedLabelsSha256 = ReleaseLocks.sha256(actualLabels.toString().toByteArray()))
            if (manifest!=null && kind=="network") InstallationNetworkLedger.observe(generationRoot,manifest,
                manifest.networks.single { it.role==id },result,requireNotNull(config))
            ReleasePrivateFiles.save(resultPath, json.encodeToString(result).toByteArray())
            if (manifest!=null && kind=="network") {
                val joined=InstallationNetworkLedger.readProgress(generationRoot,manifest)
                require(joined-id==expectedProgress && joined.getValue(id).id==observedId)
                expectedProgress[id]=joined.getValue(id)
            }
            result
        }
    }
}
