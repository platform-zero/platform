package net.datamancy.platform

import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi

@Serializable data class RuntimeVolumeOwner(val userId: Int, val groupId: Int)
@Serializable data class RuntimeVolume(val id: String, val userId: Int,
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val mappedOwners: List<RuntimeVolumeOwner> = emptyList())
@Serializable data class RuntimeMount(val volume: String, val target: String)
@Serializable data class RuntimeFile(val file: String, val target: String)
@Serializable data class RuntimeNetworkAlias(val network: String, val host: String)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class RuntimeProcess(val id: String, val image: String, val imageId: String,
    val userId: Int, val groupId: Int = userId, val dependencies: List<String> = emptyList(),
    val entrypoint: String? = null, val command: List<String> = emptyList(), val environmentFile: String? = null,
    val volumes: List<RuntimeMount> = emptyList(), val files: List<RuntimeFile> = emptyList(),
    val tmpfs: List<String> = listOf("/tmp"), val readiness: List<String> = emptyList(), val oneShot: Boolean = false,
    val memoryMiB: Int = 512, val capabilities: List<String> = emptyList(),
    val readinessHttpPort: Int? = null, val readinessHttpPath: String = "/",
    @EncodeDefault(EncodeDefault.Mode.NEVER) val networks: List<String> = listOf("net"),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val networkAliases: List<RuntimeNetworkAlias> = emptyList())

internal fun RuntimeProcess.tmpfsOptions(target: String): String =
    if (id == "firefly-importer" && target == "/run") "rw,nosuid,nodev,exec,mode=0755,size=16m,U"
    else "rw,nosuid,nodev,mode=1777,size=128m"

/** Logical network writer; provider storage ownership is not application schema ownership. */
@Serializable data class RuntimeDatabaseAccess(val consumer: String, val provider: String, val volume: String,
    val database: String, val principal: String, val credentialFile: String, val network: String)

/** Pure fragment projection. Only the composed VM may be rendered. */
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class GuestDeployment(val schemaVersion: Int = 1, val name: String,
    val volumes: List<RuntimeVolume>, val processes: List<RuntimeProcess>,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val networks: List<String> = listOf("net"),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val databaseAccess: List<RuntimeDatabaseAccess> = emptyList(),
    /** Cold V2 custody only: retain original initializer state without mounting it into any daemon. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val unmountedRecoveryVolumes: Set<String> = emptySet())

internal object GuestValidation {
    private val slug = Regex("[a-z][a-z0-9-]{0,39}")
    private val fileName = Regex("[a-z][a-z0-9.-]{0,79}")
    private val absolute = Regex("/(?:[a-zA-Z0-9_-]+(?:\\.[a-zA-Z0-9_-]+)*/)*[a-zA-Z0-9_.-]+")

    fun validateGuest(spec: GuestDeployment): List<RuntimeProcess> {
        require(spec.name == "vm")
        require(spec.schemaVersion == 1 && slug.matches(spec.name) && spec.processes.size in 1..160 && spec.volumes.size <= 128)
        require(spec.processes.map { it.id }.distinct().size == spec.processes.size &&
            spec.volumes.map { it.id }.distinct().size == spec.volumes.size) { "Duplicate runtime resource" }
        val volumes = spec.volumes.associateBy { it.id }
        require(volumes.values.all { volume ->
            slug.matches(volume.id) && volume.userId in 1..65534 && volume.mappedOwners.size <= 64 &&
                volume.mappedOwners.distinct() == volume.mappedOwners && volume.mappedOwners.all { owner ->
                    owner.userId in 0..65534 && owner.groupId in 0..65534 &&
                        owner != RuntimeVolumeOwner(volume.userId, volume.userId)
                }
        }) { "Invalid or duplicate explicit volume owner mapping" }
        val byId = spec.processes.associateBy { it.id }
        // A single 39-product generation owns more than 32 independently named
        // private networks. Keep exact ownership/slug/uniqueness checks;
        // bound the complete cohort rather than silently drop families.
        require(spec.networks.size in 1..128 && spec.networks.distinct() == spec.networks && spec.networks.all(slug::matches)) {
            "Distinct owned internal networks required"
        }
        for (p in spec.processes) {
            require(p.networks.isNotEmpty() && p.networks.distinct() == p.networks && spec.networks.containsAll(p.networks)) {
                "Process uses an undeclared or duplicate network"
            }
            require(p.networkAliases.size <= 64 && p.networkAliases.distinct() == p.networkAliases &&
                p.networkAliases.all { alias -> alias.network in p.networks &&
                    Regex("(?:[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?\\.)+p0\\.home\\.arpa").matches(alias.host) &&
                    alias.host.length <= 253 &&
                    alias.host.split('.').all { it.length <= 63 } }) {
                "Exact generation-local network alias required"
            }
            require(slug.matches(p.id) && p.userId in 1..65534 && p.groupId in 0..65534 && p.memoryMiB in 64..16384 &&
                p.image.matches(Regex("[a-z0-9.-]+/[a-zA-Z0-9/_.-]+@sha256:[a-f0-9]{64}")) &&
                p.imageId.matches(Regex("[a-f0-9]{64}"))) { "Invalid or mutable runtime image/identity" }
            require(p.dependencies.distinct().size == p.dependencies.size && p.dependencies.all { it in byId && it != p.id })
            require(p.environmentFile == null || (fileName.matches(p.environmentFile) && !p.environmentFile.startsWith("runtime.")))
            require(p.entrypoint == null || absolute.matches(p.entrypoint))
            require(p.command.size <= 128 && p.command.all { it.length <= 32768 && '\u0000' !in it })
            require(p.oneShot || (p.readiness.isNotEmpty() xor (p.readinessHttpPort != null))) { "Exactly one daemon readiness probe required" }
            require(p.readinessHttpPort == null || p.readinessHttpPort in 1..65535)
            require(p.readinessHttpPath.matches(Regex("/[a-zA-Z0-9/_.-]*")) &&
                p.readinessHttpPath.split('/').none { it == "." || it == ".." }) { "Unsafe readiness path" }
            require(p.readiness.size <= 64 && p.readiness.all { it.isNotEmpty() && it.length <= 2048 && '\u0000' !in it })
            require(p.volumes.all { volumes[it.volume]?.userId == p.userId && absolute.matches(it.target) && it.target != "/" } &&
                p.files.all { fileName.matches(it.file) && !it.file.startsWith("runtime.") && absolute.matches(it.target) } &&
                p.tmpfs.all { absolute.matches(it) } && p.capabilities.distinct().size == p.capabilities.size &&
                p.capabilities.all { it == "NET_BIND_SERVICE" && (p.id == "caddy" ||
                    // The selected image's /usr/bin/caddy carries this effective file capability.
                    // Without it the kernel refuses exec even for this namespace-only high-port frontend.
                    p.id == "firefly-native-api" && !p.oneShot && p.userId == 1000 && p.groupId == 1000 &&
                    p.imageId == byId["caddy"]?.imageId && p.entrypoint == "/usr/bin/caddy" &&
                    p.command == listOf("run", "--config", "/run/secrets/finance-native-api.caddyfile", "--adapter", "caddyfile"))
                }) { "Unsafe runtime mount or capability" }
            val targets = p.volumes.map { it.target } + p.files.map { it.target } + p.tmpfs
            require(targets.distinct().size == targets.size && targets.none { "/../" in it || it.endsWith("/..") || it.endsWith("/.") })
        }
        require(spec.networks.all { network -> spec.processes.any { network in it.networks } }) { "Orphan network" }
        val aliases = spec.processes.flatMap { it.networkAliases }
        require(aliases.distinct().size == aliases.size) { "Competing owners for one network-local host alias" }
        require(spec.databaseAccess.size <= 128 && spec.databaseAccess.map { it.consumer to it.database }.distinct().size == spec.databaseAccess.size) {
            "Duplicate or excessive database access"
        }
        for (access in spec.databaseAccess) {
            val consumer = requireNotNull(byId[access.consumer]) { "Unknown database consumer" }
            val provider = requireNotNull(byId[access.provider]) { "Unknown database provider" }
            require(consumer.id != provider.id && !provider.oneShot && provider.volumes.any { it.volume == access.volume } &&
                access.database.matches(Regex("[a-z][a-z0-9_]{0,62}")) && access.principal.matches(Regex("[a-z][a-z0-9_]{0,62}")) &&
                access.credentialFile == consumer.environmentFile && access.network in consumer.networks && access.network in provider.networks) {
                "Database access lacks owned storage, credential consumer or shared network"
            }
        }
        val mountedVolumes = spec.processes.flatMap { process -> process.volumes.map { it.volume } }.toSet()
        require(volumes.keys - mountedVolumes == spec.unmountedRecoveryVolumes &&
            (spec.unmountedRecoveryVolumes.isEmpty() || spec.processes.none { it.oneShot })) { "Orphan volume or invalid cold-only custody" }
        val result = mutableListOf<RuntimeProcess>()
        val visiting = mutableSetOf<String>()
        val visited = mutableSetOf<String>()
        fun visit(id: String) {
            if (id in visited) return
            require(visiting.add(id)) { "Runtime dependency cycle" }
            byId.getValue(id).dependencies.forEach(::visit)
            visiting.remove(id); visited.add(id); result += byId.getValue(id)
        }
        spec.processes.forEach { visit(it.id) }
        return result
    }
}
