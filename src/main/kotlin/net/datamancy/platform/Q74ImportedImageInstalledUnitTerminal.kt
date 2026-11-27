package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long

/** q74 has an ORIGINAL successful disabled unit install and an ORIGINAL image
 * import, but no Worklane PREPARE/stage result. A probe never fills those gaps. */
@Serializable internal data class Q74ImportedInstalledDisposition(
    val schemaVersion:Int=1,val generation:String,val bundleSha256:String,
    val originalInstallIntentSha256:String,val originalInstallResultSha256:String,
    val originalStageIntentSha256:String,val originalManagedIntentSha256:String,
    val originalWorklanePrepareIntentSha256:String,val installedUnitAudits:Map<String,String>,
    val importedImageId:String,val graphRoot:String,val graphAllocatedBytes:Long,
    val graphEntries:Long,val graphCensusSha256:String,
    val originalStageResultAbsent:Boolean=true,val originalManagedResultAbsent:Boolean=true,
    val originalWorklaneResultAbsent:Boolean=true,val applicationStarted:Boolean=false,
    val qualificationCycles:Int=0)
@Serializable internal data class Q74ImportedInstalledTerminalResult(val intentSha256:String,
    val dispositionSha256:String,val passed:Boolean=true)
internal object Q74ImportedImageInstalledUnitTerminal {
    const val generation="q-74ba90c9136d"
    const val bundleSha="0010af8a26e4be7c561e6d972152b22c960667dc2bc915602bac69952881f9b0"
    private val root=GenerationRuntime.BASE.resolve(generation)
    private const val name="imported-image-installed-disabled-units-uncertain-prepare-v1"
    private val intent=root.resolve("$name.intent.json")
    private val disposition=root.resolve("$name.disposition.json")
    private val result=root.resolve("$name.result.json")
    private val json=Json { encodeDefaults=true;ignoreUnknownKeys=false }
    private fun hash(path:Path,limit:Int=4194304)=ReleaseLocks.sha256(ReleasePrivateFiles.read(path,limit))
    private fun observed(bundle:GenerationBundle):Q74ImportedInstalledDisposition {
        require(bundle.request.id==generation && bundle.ownership!=null &&
            hash(root.resolve("bundle.json"))==bundleSha && bundle.members.size==1)
        val spec=bundle.members.single().spec
        require(spec.name=="$generation-v2" && spec.processes.size==134)
        for (file in listOf("stage.result.json","managed-initial.result.json",
            "managed/worklane/prepare-managed-initial.result.json",
            "managed/tuios/prepare-managed-initial.intent.json",
            "managed/pi/prepare-managed-initial.intent.json",
            "managed-start.intent.json","managed-start.result.json","quadlet-serve.result.json"))
            require(!Files.exists(root.resolve(file),NOFOLLOW_LINKS)) { "Original q74 result/start changed: $file" }
        require(!Files.exists(root.resolve("managed/home/.worklane/lane.toml"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("managed/control/data/worklane/worklane-v5.db"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("managed/control/run/broker.sock"),NOFOLLOW_LINKS))
        val installIntentPath=root.resolve("quadlet-install-${spec.name}.intent.json")
        val installResultPath=root.resolve("quadlet-install-${spec.name}.result.json")
        val original=json.decodeFromString<QuadletInstallIntent>(ReleasePrivateFiles.read(installIntentPath,65536)
            .decodeToString(throwOnInvalidSequence=true))
        val installed=json.decodeFromString<QuadletInstallResult>(ReleasePrivateFiles.read(installResultPath,65536)
            .decodeToString(throwOnInvalidSequence=true))
        val rendered=RuntimeQuadlets.render(spec)
        require(original.generation==generation && original.member==spec.name &&
            original.bundleSha256==bundleSha && original.specSha256==rendered.specSha256 &&
            original.filesSha256.size==268 && installed.intentSha256==hash(installIntentPath,65536) &&
            installed.installedAuditSha256.size==134)
        val current=spec.processes.associate { p -> p.id to RuntimeQuadletInstalledAudit().audit(spec,p) }
        require(current==installed.installedAuditSha256) { "q74 original inactive installed units changed" }
        val census=PrivateRootfulCommands(60,spec.store).run(listOf("container","ls","--all","--format","{{.Names}}"))
        require(census.exitCode==0 && census.output.toByteArray().size<=2000000 &&
            census.output.lineSequence().none { it.trim().startsWith("p0v3-live-${spec.name}-") })
        val plan=requireNotNull(bundle.request.managedLanes)
        val selected=RootlessVfsGraphCensus.Selected.fromPlan(root,plan)
        val native=plan.native
        val control=root.resolve("managed/control")
        val backend=NativeManagedLaneBackend(Path.of(native.worklane.path),Path.of(native.podman.path),
            Path.of(native.storageConfig.path),Path.of(native.manifest.path),control.resolve("home"),
            control.resolve("config"),control.resolve("data"),control.resolve("run"),
            requireNotNull(native.imageArchive),mapOf("worklane" to native.worklane.sha256,
                "podman" to native.podman.sha256,"storageConfig" to native.storageConfig.sha256,
                "manifest" to native.manifest.sha256,"imageArchive" to requireNotNull(native.imageArchive).archive.sha256),selected)
        val image=backend.uncertainImportedImage(root.resolve("managed/worklane"))
        val graph=RootlessVfsGraphCensus.observe(selected)
        require(graph.getValue("entries").jsonPrimitive.long>1 &&
            graph.getValue("allocatedBytes").jsonPrimitive.long>=4294967296L &&
            image.getValue("Id").jsonPrimitive.content==requireNotNull(native.imageArchive)
                .expectedImageId.removePrefix("sha256:"))
        return Q74ImportedInstalledDisposition(generation=generation,bundleSha256=bundleSha,
            originalInstallIntentSha256=hash(installIntentPath,65536),
            originalInstallResultSha256=hash(installResultPath,65536),
            originalStageIntentSha256=hash(root.resolve("stage.intent.json"),65536),
            originalManagedIntentSha256=hash(root.resolve("managed-initial.intent.json"),65536),
            originalWorklanePrepareIntentSha256=hash(root.resolve("managed/worklane/prepare-managed-initial.intent.json"),65536),
            installedUnitAudits=current,importedImageId=image.getValue("Id").jsonPrimitive.content,
            graphRoot=selected.graph.toString(),graphAllocatedBytes=graph.getValue("allocatedBytes").jsonPrimitive.long,
            graphEntries=graph.getValue("entries").jsonPrimitive.long,
            graphCensusSha256=graph.getValue("sha256").jsonPrimitive.content)
    }
    fun observe(bundle:GenerationBundle,expected:String):ActivationInput {
        require(expected==bundleSha && listOf(intent,disposition,result).none { Files.exists(it,NOFOLLOW_LINKS) })
        val state=observed(bundle)
        val i=json.encodeToString(mapOf("action" to "observe-q74-uncertain-import-after-successful-disabled-install",
            "generation" to generation,"bundleSha256" to expected,
            "originalWorklanePrepareIntentSha256" to state.originalWorklanePrepareIntentSha256)).toByteArray()
        val bytes=json.encodeToString(state).toByteArray()
        ReleasePrivateFiles.save(intent,i);ReleasePrivateFiles.save(disposition,bytes)
        ReleasePrivateFiles.save(result,json.encodeToString(Q74ImportedInstalledTerminalResult(
            ReleaseLocks.sha256(i),ReleaseLocks.sha256(bytes))).toByteArray())
        return ActivationInput(disposition.toString(),ReleaseLocks.sha256(bytes))
    }
    fun verify(pin:ActivationInput):Q74ImportedInstalledDisposition {
        require(pin.path==disposition.toString() && pin.sha256==hash(disposition,262144))
        val data=json.decodeFromString<Q74ImportedInstalledDisposition>(ReleasePrivateFiles.read(disposition,262144)
            .decodeToString(throwOnInvalidSequence=true))
        val acknowledgment=json.decodeFromString<Q74ImportedInstalledTerminalResult>(ReleasePrivateFiles.read(result,8192)
            .decodeToString(throwOnInvalidSequence=true))
        require(acknowledgment.passed && acknowledgment.intentSha256==hash(intent,8192) &&
            acknowledgment.dispositionSha256==pin.sha256 && data.generation==generation &&
            data.bundleSha256==bundleSha && data.installedUnitAudits.size==134 &&
            data.graphAllocatedBytes>=4294967296L && data.graphEntries>1 &&
            data.originalStageResultAbsent && data.originalManagedResultAbsent &&
            data.originalWorklaneResultAbsent && !data.applicationStarted && data.qualificationCycles==0)
        return data
    }
    fun verifyLive(bundle:GenerationBundle,pin:ActivationInput):Q74ImportedInstalledDisposition {
        val saved=verify(pin)
        require(observed(bundle)==saved) { "q74 physical graph or disabled installed units changed" }
        return saved
    }
}
