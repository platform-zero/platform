package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Installation-owned network custody. Original resource intents/results remain append-only;
 * a config observation is not a native ACK and cannot authorize retry or adoption. */
internal object InstallationNetworkLedger {
    internal const val manifestFile = "quadlet-installation-networks-v1.json"
    private const val maximum = 262144
    private val codec = Json { encodeDefaults = true }
    private val hex = Regex("[a-f0-9]{64}")
    private val fingerprint = Regex("[a-f0-9]{64}")
    private val generationName = Regex("q-[a-f0-9]{12}")
    private val roleName = Regex("[a-z][a-z0-9-]{0,39}")
    private val memberName = Regex("q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,39}")

    @Serializable internal data class Identity(val generation: String,val bundleSha256: String,val member: String,
        val store: RuntimeStore,val storeScopeSha256: String,val originalInstallIntentSha256: String,val originalInstallResultSha256: String)
    @Serializable internal data class NetworkRow(val role: String,val name: String,val subnet: String,val resourceIntentSha256: String)
    @Serializable internal data class Manifest(val schemaVersion: Int = 1,val installation: Identity,val fingerprint: String,
        val contractSha256: String,val networks: List<NetworkRow>)
    internal data class Acknowledged(val row: NetworkRow,val id: String,val labelsSha256: String,val configSha256: String,
        val intentSha256: String,val resultSha256: String)
    @Serializable private data class Observation(val schemaVersion: Int = 1,val manifestSha256: String,val intentSha256: String,
        val id: String,val labelsSha256: String,val configSha256: String)
    @Serializable private data class ContractRole(val role: String,val name: String,val endpoints: Int,
        val processAliases: Map<String,List<String>>)
    internal fun sha(bytes: ByteArray)=ReleaseLocks.sha256(bytes)
    private inline fun <reified T> bytes(value: T)=codec.encodeToString(value).encodeToByteArray()
    private inline fun <reified T> parse(bytes: ByteArray)=codec.decodeFromString<T>(bytes.decodeToString(throwOnInvalidSequence=true))
    private fun physical(member: String,role: String)="p0v3-live-$member-$role"
    internal fun absent(path: Path): Boolean = try {
        Files.readAttributes(path,BasicFileAttributes::class.java,NOFOLLOW_LINKS)
        false
    } catch (_: NoSuchFileException) { true }
    private fun resource(root: Path,role: String,suffix: String)=root.resolve("quadlet-resource-network-$role.$suffix.json")
    private fun observation(root: Path,role: String)=root.resolve("quadlet-installation-network-$role.observed-v1.json")

    internal fun select(root: Path,spec: PrivateDeploymentSpec,fp: String,inputHashes: Map<String,String>,host: PortableHostRuntime?): Identity {
        val bundleFile=ReleasePrivateFiles.read(root.resolve("bundle.json"))
        val bundle=parse<GenerationBundle>(bundleFile)
        val pin=bundle.members.single { it.spec.name==spec.name }
        require(pin.spec==spec && pin.runtimeFingerprint==fp && pin.inputHashes==inputHashes && bundle.request.store==spec.store &&
            bundle.request.portable==host?.context?.binding && root.fileName.toString()==bundle.request.id)
        val store=spec.store
        val scope=if(host==null) listOf(store.graph,store.run,store.network,store.module.toString())
            else listOf(store.graph(host),store.run(host),store.network(host),store.module(host).toString(),
                host.context.generationBase.toString(),host.context.memberBase.toString(),host.ownerUid.toString(),host.ownerGid.toString())
        val intent=installIntent(root,spec.name)
        val result=installResult(root,spec.name)
        val identity=Identity(bundle.request.id,sha(bundleFile),spec.name,store,sha(bytes(scope)),sha(intent),sha(result))
        checkInstall(identity,intent,result)
        val rendered=if(host==null) RuntimeQuadlets.render(spec) else RuntimeQuadlets.render(spec,host)
        val files=rendered.files.mapKeys { (relative,_) -> installDestination(relative,host).toString() }
        val original=parse<QuadletInstallIntent>(intent)
        require(original.specSha256==rendered.specSha256 && original.stagedDestinations==files.keys.toList() &&
            original.filesSha256==files.mapValues { sha(it.value.encodeToByteArray()) } &&
            parse<QuadletInstallResult>(result).installedAuditSha256.keys==spec.processes.map { it.id }.toSet()) {
            "Original installed unit binding differs from this resource contract"
        }
        return identity
    }
    internal fun installDestination(relative: String,host: PortableHostRuntime? = null): Path {
        if (host!=null) return host.quadletDestination(relative)
        require(relative.substringBefore('.').matches(Regex("p0v3-[a-z0-9-]+")))
        val base=if(relative.endsWith(".container")) PortableHostRuntime.QUADLET_ROOT else PortableHostRuntime.SYSTEMD_ROOT
        return base.resolve(relative).also { require(it.normalize()==it && it.startsWith(base)) }
    }
    private fun installIntent(root: Path,member: String)=ReleasePrivateFiles.read(root.resolve("quadlet-install-$member.intent.json"),maximum)
    private fun installResult(root: Path,member: String)=ReleasePrivateFiles.read(root.resolve("quadlet-install-$member.result.json"),65536)
    private fun checkInstall(identity: Identity,intentRaw: ByteArray,resultRaw: ByteArray) {
        val intent=parse<QuadletInstallIntent>(intentRaw)
        val result=parse<QuadletInstallResult>(resultRaw)
        require(sha(intentRaw)==identity.originalInstallIntentSha256 && sha(resultRaw)==identity.originalInstallResultSha256 &&
            intent.schemaVersion==1 && intent.generation==identity.generation && intent.member==identity.member &&
            intent.bundleSha256==identity.bundleSha256 && result.schemaVersion==1 && result.intentSha256==sha(intentRaw) &&
            result.installedAuditSha256.isNotEmpty() && result.installedAuditSha256.values.all(hex::matches)) {
            "Missing or changed immutable original installation binding"
        }
    }
    internal fun resourceIntent(member: String,fp: String,name: String)=bytes(
        QuadletResourceIntent(member=member,fingerprint=fp,kind="network",resource=name))
    private fun roles(spec: PrivateDeploymentSpec)=spec.networks.map { role ->
        val processes=spec.processes.filter { role in it.networks }
        ContractRole(role,physical(spec.name,role),processes.size,processes.associate { p ->
            p.id to p.networkAliases.filter { it.network==role }.map { it.host }
        })
    }
    internal fun demands(spec: PrivateDeploymentSpec,missing: Set<String> = spec.networks.toSet())=
        roles(spec).filter { it.role in missing }.map { CanonicalNetworkAllocator.Demand(it.name,it.endpoints) }
    private fun contract(spec: PrivateDeploymentSpec,fp: String,identity: Identity)=
        sha(bytes(listOf(sha(bytes(identity)),fp,sha(bytes(roles(spec))))))
    internal fun create(root: Path,identity: Identity,spec: PrivateDeploymentSpec,fp: String,plan: CanonicalNetworkAllocator.Plan): Manifest {
        val manifest=Manifest(installation=identity,fingerprint=fp,contractSha256=contract(spec,fp,identity),
            networks=roles(spec).map { row -> NetworkRow(row.role,row.name,plan.assigned.getValue(row.name).cidr(),
                sha(resourceIntent(spec.name,fp,row.name))) })
        requireScope(manifest,identity,spec,fp)
        ReleasePrivateFiles.save(root.resolve(manifestFile),bytes(manifest))
        return manifest
    }
    internal fun read(root: Path): Manifest? {
        ReleasePrivateFiles.directory(root)
        val path=root.resolve(manifestFile)
        if(absent(path)) return null
        val raw=ReleasePrivateFiles.read(path,maximum)
        val parsed=parse<Manifest>(raw)
        val i=parsed.installation
        require(raw.contentEquals(bytes(parsed)) && parsed.schemaVersion==1 && generationName.matches(i.generation) &&
            root.fileName.toString()==i.generation && memberName.matches(i.member) && i.member.startsWith("${i.generation}-") &&
            i.store==RuntimeStore.CANONICAL_V2 && listOf(i.bundleSha256,i.storeScopeSha256,i.originalInstallIntentSha256,
                i.originalInstallResultSha256,parsed.contractSha256).all(hex::matches) && fingerprint.matches(parsed.fingerprint) &&
            parsed.networks.size in 1..128 && parsed.networks.map { it.role }.distinct().size==parsed.networks.size &&
            parsed.networks.all { roleName.matches(it.role) && it.name==physical(i.member,it.role) &&
                it.resourceIntentSha256==sha(resourceIntent(i.member,parsed.fingerprint,it.name)) &&
                CanonicalNetworkAllocator.cidr(it.subnet).bits in 24..28 }) { "Invalid installation network ledger" }
        val blocks=parsed.networks.map { CanonicalNetworkAllocator.cidr(it.subnet) }
        require(blocks.indices.none { n -> blocks.drop(n+1).any(blocks[n]::overlaps) })
        require(sha(ReleasePrivateFiles.read(root.resolve("bundle.json")))==i.bundleSha256)
        checkInstall(i,installIntent(root,i.member),installResult(root,i.member))
        return parsed
    }
    internal fun requireScope(manifest: Manifest,identity: Identity,spec: PrivateDeploymentSpec,fp: String) {
        require(manifest.installation==identity && spec.name==identity.member && spec.store==identity.store &&
            manifest.fingerprint==fp && manifest.contractSha256==contract(spec,fp,identity) &&
            manifest.networks.map { it.role }==spec.networks) { "Changed installation network contract; distinct replacement and handoff required" }
    }
    internal fun requireAcknowledged(root: Path,manifest: Manifest): List<Acknowledged> {
        val partial=readProgress(root,manifest)
        require(partial.size==manifest.networks.size) { "Installation network ACK set incomplete" }
        return manifest.networks.map { partial.getValue(it.role) }
    }
    internal fun readProgress(root: Path,manifest: Manifest): Map<String,Acknowledged> {
        require(read(root)==manifest)
        val expected=manifest.networks.map { observation(root,it.role).fileName.toString() }.toSet()
        Files.newDirectoryStream(root,"quadlet-installation-network-*.observed-v1.json").use { paths ->
            require(paths.all { it.fileName.toString() in expected }) { "Foreign installation network observation" }
        }
        return manifest.networks.mapNotNull { row ->
            val intent=resource(root,row.role,"intent"); val result=resource(root,row.role,"result"); val observed=observation(root,row.role)
            val present=listOf(intent,result,observed).map { !absent(it) }
            if(present.none { it }) return@mapNotNull null
            require(present.all { it }) { "Original network attempt uncertain; reconcile separately, do not replay" }
            val intentRaw=ReleasePrivateFiles.read(intent,8192)
            val resultRaw=ReleasePrivateFiles.read(result,8192)
            val configRaw=ReleasePrivateFiles.read(observed,8192)
            val ack=parse<QuadletResourceResult>(resultRaw)
            val config=parse<Observation>(configRaw)
            require(intentRaw.contentEquals(resourceIntent(manifest.installation.member,manifest.fingerprint,row.name)) &&
                sha(intentRaw)==row.resourceIntentSha256 && ack.schemaVersion==1 && ack.intentSha256==row.resourceIntentSha256 &&
                hex.matches(ack.observedId) && hex.matches(ack.observedLabelsSha256) &&
                configRaw.contentEquals(bytes(config)) && config.schemaVersion==1 && config.manifestSha256==sha(bytes(manifest)) &&
                config.intentSha256==ack.intentSha256 && config.id==ack.observedId && config.labelsSha256==ack.observedLabelsSha256 &&
                hex.matches(config.configSha256)) { "Changed installation network receipt or config binding" }
            row.role to Acknowledged(row,ack.observedId,ack.observedLabelsSha256,config.configSha256,ack.intentSha256,sha(resultRaw))
        }.toMap().also { require(it.values.map { ack -> ack.id }.distinct().size==it.size) }
    }
    internal fun configSha(network: CanonicalNetworkAllocator.Network): String =
        network.observation.substringAfterLast(':').also { require(hex.matches(it)) { "No exact configured network bytes digest" } }
    internal fun requireLive(ack: Acknowledged,snapshot: CanonicalNetworkAllocator.Snapshot) {
        val row=requireNotNull(snapshot.configured[ack.row.name]) { "Acknowledged installation network missing; do not recreate" }
        require(row.id==ack.id && row.subnets==listOf(CanonicalNetworkAllocator.cidr(ack.row.subnet)) && configSha(row)==ack.configSha256 &&
            snapshot.configured.values.count { it.id==ack.id }==1) { "Acknowledged installation network ID, subnet or config drifted" }
    }
    internal fun observe(root: Path,manifest: Manifest,row: NetworkRow,ack: QuadletResourceResult,native: CanonicalNetworkAllocator.Network) {
        require(read(root)==manifest && row in manifest.networks && ack.schemaVersion==1 && ack.intentSha256==row.resourceIntentSha256 &&
            native.id==ack.observedId && hex.matches(native.id) && hex.matches(ack.observedLabelsSha256) &&
            native.subnets==listOf(CanonicalNetworkAllocator.cidr(row.subnet)) && absent(resource(root,row.role,"result")) &&
            sha(ReleasePrivateFiles.read(resource(root,row.role,"intent"),8192))==row.resourceIntentSha256)
        val record=Observation(manifestSha256=sha(bytes(manifest)),intentSha256=ack.intentSha256,id=ack.observedId,
            labelsSha256=ack.observedLabelsSha256,configSha256=configSha(native))
        ReleasePrivateFiles.save(observation(root,row.role),bytes(record))
    }
}
