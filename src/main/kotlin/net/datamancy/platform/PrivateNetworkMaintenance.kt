package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Joins the explicit terminal decision and the independent maintenance run to the actual
 * canonical installation ledger and fixed native transport. No inventory-only entry point. */
internal object PrivateNetworkMaintenance {
    internal enum class Phase { DECLARE_PERMANENT_RETIREMENT, RECLAIM }

    /** Internal owner capability, not an export or operator-supplied set of booleans. A production
     * issuer must hold the participation/exclusion boundary for references through each effect,
     * including queued unit activation, and validate its permanent disposition against [host].
     * There is deliberately no production issuer inferred from STOP, empty census, or a hash. */
    internal interface Authority {
        fun requireHeld(host: PortableHostRuntime, installation: InstallationNetworkLedger.Identity,
            installationSha256: String, maintenanceRoot: Path, phase: Phase): String
        fun currentReferences(network: PrivateNetworkRetirement.Network): Map<PrivateNetworkRetirement.Domain, List<String>>
    }

    internal fun declare(host: PortableHostRuntime, maintenanceRoot: Path, authority: Authority) {
        withInstallation(host, maintenanceRoot, authority, Phase.DECLARE_PERMANENT_RETIREMENT) { episode, declaration, held ->
            PrivateNetworkRetirement.declare(host.generationRoot, maintenanceRoot, episode, declaration, held)
        }
    }

    internal fun reclaim(host: PortableHostRuntime, maintenanceRoot: Path, authority: Authority): Map<String, PrivateNetworkRetirement.Outcome> =
        withInstallation(host, maintenanceRoot, authority, Phase.RECLAIM) { episode, declaration, held ->
            PrivateNetworkRetirement.reclaim(host.generationRoot, maintenanceRoot, episode, declaration, held)
        }

    /** Read-only joined episode; a digest/ACK is evidence, never effect authorization. */
    internal fun acknowledgedEpisode(generationRoot: Path, ledger: InstallationNetworkLedger.Manifest): PrivateNetworkRetirement.Episode {
        val bytes = ReleasePrivateFiles.read(generationRoot.resolve(InstallationNetworkLedger.manifestFile))
        val acknowledged = InstallationNetworkLedger.requireAcknowledged(generationRoot, ledger)
        require(ReleasePrivateFiles.read(generationRoot.resolve(InstallationNetworkLedger.manifestFile)).contentEquals(bytes))
        return PrivateNetworkRetirement.Episode(ReleaseLocks.sha256(bytes), acknowledged.map { ack ->
            PrivateNetworkRetirement.Network(ack.row.role, ack.id, ack.row.name, ack.labelsSha256, ack.configSha256,
                ack.intentSha256, ack.resultSha256)
        })
    }

    private fun <T> withInstallation(host: PortableHostRuntime, maintenanceRoot: Path, authority: Authority, phase: Phase,
        use: (PrivateNetworkRetirement.Episode, String, PrivateNetworkRetirement.HeldMaintenance) -> T): T {
        host.requireOwner()
        host.requireOwnerLocks()
        val generationRoot = host.generationRoot
        val ledger = requireNotNull(InstallationNetworkLedger.read(generationRoot)) { "No admitted installation network ledger" }
        val installation = ledger.installation
        require(installation.store == RuntimeStore.CANONICAL_V2 && installation.member == host.member &&
            installation.generation == host.context.generation && installation.generation !in setOf("q-554881a7efb0", "q-78ad263757f6")) {
            "Maintenance does not enroll historical, protected, or other-store installations"
        }
        val bundle = Json.decodeFromString<GenerationBundle>(ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"))
            .decodeToString(throwOnInvalidSequence = true))
        val pin = bundle.members.single { it.spec.name == installation.member }
        InstallationNetworkLedger.requireScope(ledger,
            InstallationNetworkLedger.select(generationRoot, pin.spec, pin.runtimeFingerprint, pin.inputHashes, host),
            pin.spec, pin.runtimeFingerprint)
        val byRole = InstallationNetworkLedger.requireAcknowledged(generationRoot, ledger).associateBy { it.row.role }
        val manifest = generationRoot.resolve(InstallationNetworkLedger.manifestFile)
        val manifestBytes = ReleasePrivateFiles.read(manifest)
        val episode = acknowledgedEpisode(generationRoot, ledger)
        val installationSha = episode.installationSha256
        require(installationSha == ReleaseLocks.sha256(manifestBytes))
        val declaration = authority.requireHeld(host, installation, installationSha, maintenanceRoot, phase)
        require(declaration.matches(Regex("[a-f0-9]{64}"))) { "No durable permanent-retirement declaration in current custody" }
        val store = installation.store
        val commands = RuntimeCommands { args ->
            store.verifyConfiguration(host)
            PortableHostCommand(store.prefix(host) + args, mapOf("LANG" to "C.UTF-8", "LC_ALL" to "C.UTF-8"))
                .run(45, 2_000_000)
        }
        val held = object : PrivateNetworkRetirement.HeldMaintenance {
            override fun recheck() {
                host.requireOwnerLocks()
                require(authority.requireHeld(host, installation, installationSha, maintenanceRoot, phase) == declaration &&
                    ReleasePrivateFiles.read(manifest).contentEquals(manifestBytes) &&
                    InstallationNetworkLedger.requireAcknowledged(generationRoot, ledger).associateBy { it.row.role } == byRole) {
                    "Maintenance authority or installation custody changed"
                }
            }
            override fun observe(network: PrivateNetworkRetirement.Network): PrivateNetworkRetirement.Observation {
                require(network in episode.networks)
                recheck()
                val snapshot = CanonicalNetworkAllocator.read(host, commands)
                val named = snapshot.configured[network.name]
                val idCount = snapshot.configured.values.count { it.id == network.id }
                val refs = authority.currentReferences(network)
                if (named == null && idCount == 0) return PrivateNetworkRetirement.Observation(null, refs, true)
                val ack = byRole.getValue(network.role)
                InstallationNetworkLedger.requireLive(ack, snapshot)
                val inspect = commands.run(listOf("network", "inspect", network.id))
                require(inspect.exitCode == 0) { "Cannot independently observe current native network" }
                val obj = Json.parseToJsonElement(inspect.output).jsonArray.single().jsonObject
                val labels = obj.getValue("labels").jsonObject
                require(obj.getValue("id").jsonPrimitive.content == network.id &&
                    obj.getValue("name").jsonPrimitive.content == network.name &&
                    labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == installation.member &&
                    labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == ledger.fingerprint &&
                    ReleaseLocks.sha256(labels.toString().encodeToByteArray()) == network.labelsSha256) {
                    "Current native network owner or labels changed"
                }
                return PrivateNetworkRetirement.Observation(network, refs, false)
            }
            override fun removeOnceByFullId(id: String): Int {
                require(phase == Phase.RECLAIM && episode.networks.count { it.id == id } == 1)
                recheck()
                return commands.run(listOf("network", "rm", id)).exitCode
            }
        }
        return use(episode, declaration, held)
    }
}
