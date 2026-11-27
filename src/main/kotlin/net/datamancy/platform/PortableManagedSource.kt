package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.HexFormat
import java.util.UUID

/** Original portable managed INSTALL source. Neither the owner OAuth receipt nor
 * any native result is authored here. This only selects bytes/fresh local identities. */
internal object PortableManagedSource {
    private val json = PortableInstallContract.json
    private val ownerDirectory = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private const val SESSION = "p0v3-managed"
    private const val CREATED = "source-created-at"
    private val sourceNames = listOf("source-target-lane.toml", "source-storage.conf", "source-broker.json")
    private val names = (sourceNames + listOf("agent.secret", "reader.secret", CREATED, "managed-plan.json")).toSet()

    private fun source(context: PortableInstallContext) = context.sourceRoot.resolve("managed")
    private fun planPath(context: PortableInstallContext) = source(context).resolve("managed-plan.json")
    private fun targets(context: PortableInstallContext) = context.generationRoot.resolve("managed").let { root ->
        listOf(root.resolve("inputs/target-lane.toml"), root.resolve("control/storage.conf"), root.resolve("inputs/broker.json"))
    }
    private fun pin(path: Path, bytes: ByteArray) = ActivationInput(path.toString(), ReleaseLocks.sha256(bytes))
    private fun directory(path: Path) {
        ReleasePrivateFiles.directory(path.parent)
        Files.createDirectory(path, ownerDirectory)
        ReleasePrivateFiles.sync(path.parent)
    }
    private fun ownedContext(context: PortableInstallContext, inputs: PortableReleaseInputs): PortableHostRuntime {
        require(!context.detachedFixture) { "Detached projection cannot issue or adopt genuine managed source" }
        inputs.requireContext(context)
        return PortableHostRuntime.from(context).also { it.requireOwner() }
    }
    private fun lanes(laneId: String, agent: String) = ManagedLaneKind.entries.map { kind ->
        ManagedLaneSpec(kind, laneId, agent, SESSION, "home", "home/workspace",
            if (kind == ManagedLaneKind.WORKLANE) 4096 else 0, if (kind == ManagedLaneKind.WORKLANE) 16384 else 0)
    }

    internal fun sourceBytes(context: PortableInstallContext, createdAt: Instant, lane: ManagedLaneSpec,
        image: ManagedLaneImageBinding): List<ByteArray> {
        val control = context.generationRoot.resolve("managed/control")
        val socket = control.resolve("run/broker.sock").toString()
        PortableInstallContract.socket(socket)
        val graph = control.resolve("data/containers/storage")
        val manifest = """schema_version = 5
id = "${lane.laneId}"
name = "${lane.session}"
container_name = "worklane-${lane.session}-${lane.laneId}"
session_name = "${lane.session}"
container_home = "/home/dev"
profile_name = "v3"
created_at = "$createdAt"
image_digest = "${image.expectedImageId}"
[profile]
image = "${image.expectedImageId}"
agent = "pi"
terminal_backend = "tuios-v3"
embedded_containerfile = false
network = "none"
runtime = "systemd"
mount_codex_credentials = false
mount_gh_credentials = false
[[profile.mounts]]
source = "$socket"
target = "/run/worklane-pi/broker.sock"
read_only = true
""".encodeToByteArray()
        val storage = ("[storage]\ndriver = \"vfs\"\ngraphroot = \"$graph\"\n" +
            "runroot = \"${control.resolve("run/containers")}\"\nrootless_storage_path = \"$graph\"\n").encodeToByteArray()
        val broker = json.encodeToString(ManagedBrokerConfiguration.serializer(), ManagedBrokerConfiguration(
            context.generation, lane.laneId, lane.session, lane.subject, PortablePrivateRoutes.from(context).issuer))
            .encodeToByteArray()
        return listOf(manifest, storage, broker)
    }

    /** Caller selects the authenticated site/run before entering here, after subject
     * issuance. A partially issued directory is reserved and never repaired/reused. */
    fun issue(context: PortableInstallContext, inputs: PortableReleaseInputs): ActivationInput {
        val host = ownedContext(context, inputs)
        return ReleasePrivateFiles.locked(context.sourceRoot) {
            val root = source(context)
            require(listOf(root, context.generationRoot, context.memberRoot, PortableInstallSource.requestPath(context),
                context.memberBase.resolve("${context.member}.json")).all { Files.notExists(it, NOFOLLOW_LINKS) }) {
                "Managed source or target already exists or is uncertain"
            }
            val subjects = PortableInstallSource.subjects(context)
            val controller = inputs.controllerLauncher(context)
            val selected = PortableReleaseInputProducer.managed(context, inputs)
            require(host.tool("podman") == selected.podman) { "Foreign managed Podman tool" }
            val receipt = ManagedPiSubscriptionCustody.verifyPortable(context)
            val occupied = mutableSetOf(subjects.ownerUuid, subjects.outsiderUuid, subjects.appNonMemberUuid)
            fun id(): String = UUID.randomUUID().toString().also { require(occupied.add(it)) }
            val specs = lanes(id(), id())
            val reader = id()
            val issuedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS)
            val files = sourceBytes(context, issuedAt, specs.first(), selected.image)
            val (manifestPin, storagePin, brokerPin) = targets(context).zip(files).map { (path, bytes) -> pin(path, bytes) }
            val rng = SecureRandom()
            fun credential(): ByteArray {
                val secret = ByteArray(32).also(rng::nextBytes)
                try { return HexFormat.of().formatHex(secret).plus("\n").encodeToByteArray() }
                finally { secret.fill(0) }
            }
            val agent = credential()
            val readerSecret = credential()
            try {
                require(!agent.contentEquals(readerSecret))
                val binding = ManagedBrokerHostBinding(pin(root.resolve("agent.secret"), agent),
                    pin(root.resolve("reader.secret"), readerSecret), receipt, graphOwnedLatePublicTrust = true,
                    authenticationMode = OWNER_LOCAL_OAUTH_MODE, portable = context.binding)
                val plan = ManagedLanePlan(context.generation, specs, ManagedLaneHostBinding(selected.worklane,
                    selected.podman, manifestPin, storagePin, ManagedBrokerServiceBinding(inputs.controllerSha256,
                        controller.sha256, brokerPin), binding, selected.image), readerSubject = reader, ownerSubject = subjects.ownerUuid)
                plan.validate(context.generation, context)
                val bytes = encode(plan)
                directory(root)
                for ((name, data) in sourceNames.zip(files) + listOf(CREATED to issuedAt.toString().encodeToByteArray(),
                    "agent.secret" to agent, "reader.secret" to readerSecret)) {
                    val path = root.resolve(name)
                    ReleasePrivateFiles.save(path, data)
                    val saved = ReleasePrivateFiles.read(path, 1048576)
                    try { require(saved.contentEquals(data)) { "Managed source readback differs" } }
                    finally { saved.fill(0) }
                }
                ReleasePrivateFiles.save(planPath(context), bytes)
                require(ReleasePrivateFiles.read(planPath(context), 65536).contentEquals(bytes))
                pin(planPath(context), bytes)
            } finally {
                agent.fill(0)
                readerSecret.fill(0)
            }
        }
    }

    private fun encode(plan: ManagedLanePlan): ByteArray = PortableInstallContract.canonical(
        json.encodeToJsonElement(ManagedLanePlan.serializer(), plan))

    private data class Original(val plan: ManagedLanePlan, val files: List<ByteArray>)

    private fun original(context: PortableInstallContext, inputs: PortableReleaseInputs): Original {
        val host = ownedContext(context, inputs)
        val root = source(context)
        ReleasePrivateFiles.directory(root)
        require(Files.list(root).use { it.limit((names.size + 1).toLong()).map { p -> p.fileName.toString() }.toList().toSet() } == names) {
            "Incomplete or unselected portable managed source"
        }
        val bytes = ReleasePrivateFiles.read(planPath(context), 65536)
        val plan = json.decodeFromString<ManagedLanePlan>(bytes.decodeToString(throwOnInvalidSequence = true))
        require(bytes.contentEquals(encode(plan))) { "Noncanonical portable managed plan" }
        PortableReleaseInputProducer.requireManagedPlan(context, inputs, plan)
        val broker = requireNotNull(plan.native.broker)
        require(broker.executableSha256 == inputs.controllerLauncher(context).sha256 && plan.native.podman == host.tool("podman")) {
            "Foreign installed managed controller or Podman tool"
        }
        val subjects = PortableInstallSource.subjects(context)
        val agent = plan.lanes.first()
        val reader = requireNotNull(plan.readerSubject)
        require(plan.ownerSubject == subjects.ownerUuid && plan.lanes == lanes(agent.laneId, agent.subject) &&
            listOf(agent.laneId, agent.subject, reader, subjects.ownerUuid, subjects.outsiderUuid, subjects.appNonMemberUuid)
                .distinct().size == 6) { "Foreign selected managed principals or lane policy" }
        val binding = requireNotNull(plan.native.brokerHost)
        ManagedBrokerHostSource.requireSelectedOAuthAuthority(context.generation, binding, context)
        require(binding.agentSecret.sha256 != binding.readerSecret.sha256)
        for (credential in listOf(binding.agentSecret, binding.readerSecret)) {
            val bytes = binding.privateBytes(credential, context.generation, context)
            try {
                require(bytes.size == 65 && bytes.last() == 10.toByte() && bytes.asSequence().take(64).all {
                    it.toInt() in '0'.code..'9'.code || it.toInt() in 'a'.code..'f'.code
                }) { "Invalid selected managed confidential-client source" }
            } finally { bytes.fill(0) }
        }
        val stamp = ReleasePrivateFiles.read(root.resolve(CREATED), 64).decodeToString(throwOnInvalidSequence = true)
        val issued = Instant.parse(stamp)
        require(issued.toString() == stamp && issued.nano == 0)
        val exact = sourceBytes(context, issued, agent, requireNotNull(plan.native.imageArchive))
        val expectedPins = listOf(plan.native.manifest, plan.native.storageConfig, broker.configuration)
        for (i in exact.indices) require(expectedPins[i] == pin(targets(context)[i], exact[i]) &&
            ReleasePrivateFiles.read(root.resolve(sourceNames[i]), 1048576).contentEquals(exact[i])) {
            "Foreign or changed portable managed rendered source"
        }
        return Original(plan, exact)
    }

    fun read(context: PortableInstallContext, inputs: PortableReleaseInputs): ManagedLanePlan = original(context, inputs).plan

    fun requireProspectiveMaterialize(context: PortableInstallContext, inputs: PortableReleaseInputs, plan: ManagedLanePlan) {
        require(Files.notExists(context.generationRoot, NOFOLLOW_LINKS)) { "Portable generation materialization already attempted" }
        require(read(context, inputs) == plan) { "Assembly selected foreign managed source" }
    }

    fun requireMaterialized(context: PortableInstallContext, inputs: PortableReleaseInputs, plan: ManagedLanePlan) {
        val source = original(context,inputs)
        require(source.plan == plan)
        for ((path, bytes) in targets(context).zip(source.files)) {
            require(ReleasePrivateFiles.read(path,1048576).contentEquals(bytes)) { "Changed portable managed materialization" }
        }
    }

    /** An exact owner assembly intent must exist first. This stages only three
     * projected files, never OAuth/client secrets, service state, or a native ACK. */
    fun materialize(context: PortableInstallContext, inputs: PortableReleaseInputs, plan: ManagedLanePlan) {
        require(PortableReleaseInputProducer.requireFreshAssemblyIntent(context, inputs).managedLanes == plan)
        val original = original(context, inputs)
        require(original.plan == plan) { "Assembly selected foreign managed source" }
        val root = context.generationRoot.resolve("managed")
        require(Files.notExists(root, NOFOLLOW_LINKS)) { "Portable managed materialization is not replayable" }
        directory(root)
        directory(root.resolve("inputs"))
        directory(root.resolve("control"))
        for ((path, bytes) in targets(context).zip(original.files)) {
            ReleasePrivateFiles.save(path, bytes)
            require(ReleasePrivateFiles.read(path, 1048576).contentEquals(bytes)) { "Changed materialized managed input" }
        }
    }
}
