package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

/** Separate root-read-only current state after q74's acknowledged daemon-reload.
 * Historical q07 generator hashes/results and mode0700 directories are untouched. */
@Serializable internal data class Q07AfterQ74ReloadDisposition(
    val schemaVersion:Int=1,val originalQ07TerminalSha256:String,
    val originalQ74TerminalSha256:String,val originalQ74InstallResultSha256:String,
    val q07CurrentGeneratedUnitHashes:Map<String,String>,val changedGeneratedUnits:Int,
    val q07CurrentEffectivePolicy:Map<String,String>,val pinnedGeneratorVersion:String,
    val pinnedGeneratorSha256:String,
    val originalRestrictedDirectories:Int,val q07CurrentRootfulListingSha256:String,
    val originalQ07InstallResultAbsent:Boolean=true,val applicationStarted:Boolean=false,
    val qualificationCycles:Int=0)
@Serializable internal data class Q07AfterQ74ReloadResult(val intentSha256:String,
    val dispositionSha256:String,val passed:Boolean=true)
internal object Q07AfterQ74ReloadReadback {
    private val root=GenerationRuntime.BASE.resolve(Q74ImportedImageInstalledUnitTerminal.generation)
    private val q07Root=GenerationRuntime.BASE.resolve(Q07PartialInstalledUnitTerminal.generation)
    private const val name="q07-after-q74-disabled-generator-reload-v1"
    private val intent=root.resolve("$name.intent.json")
    private val disposition=root.resolve("$name.disposition.json")
    private val result=root.resolve("$name.result.json")
    private val json=Json { encodeDefaults=true;ignoreUnknownKeys=false }
    private fun sha(path:Path,max:Int=262144)=ReleaseLocks.sha256(ReleasePrivateFiles.read(path,max))
    private fun originalQ07()=ActivationInput(
        q07Root.resolve("partial-disabled-quadlet-install-umask-v1.disposition.json").toString(),
        GenerationAfterQ07Lineage.predecessorSha)
    private fun state(q07:GenerationBundle):Q07AfterQ74ReloadDisposition {
        require(q07.request.id==Q07PartialInstalledUnitTerminal.generation)
        val original=try { Q07PartialInstalledUnitTerminal.verify(originalQ07()) }
            catch (failure:Exception) { throw IllegalStateException("Q07_CHECK_ORIGINAL",failure) }
        val q74=try { Q74ImportedImageInstalledUnitTerminal.verify(GenerationAfterQ74Lineage.predecessor) }
            catch (failure:Exception) { throw IllegalStateException("Q07_CHECK_Q74",failure) }
        val now=try { Q07PartialInstalledUnitTerminal.currentAfterQ74Reload(q07,originalQ07()) }
            catch (failure:Exception) {
                val checkpoint=failure.message?.takeIf { it.matches(Regex("Q07_CURRENT_[A-Z_]+:[A-Za-z0-9]+:[0-9]{1,5}(?::(?:EXEC_START|SOURCE_PATH|DEPENDENCY|STOP_COMMAND|GENERATOR_HEADER|FRAGMENT_END|OTHER_DIRECTIVE))?")) }
                    ?: "Q07_CHECK_CURRENT"
                throw IllegalStateException(checkpoint,failure)
            }
        val changed=original.generatedUnitHashes.count { (name,hash)->now.disposition.generatedUnitHashes[name]!=hash }
        require(changed in 0..134 && now.disposition.sudoUmaskRestrictedDirectories==134 &&
            !now.disposition.applicationStarted && now.disposition.qualificationCycles==0 &&
            now.effectivePolicy.keys==original.generatedUnitHashes.keys)
        return Q07AfterQ74ReloadDisposition(originalQ07TerminalSha256=GenerationAfterQ07Lineage.predecessorSha,
            originalQ74TerminalSha256=GenerationAfterQ74Lineage.predecessorSha,
            originalQ74InstallResultSha256=q74.originalInstallResultSha256,
            q07CurrentGeneratedUnitHashes=now.disposition.generatedUnitHashes,changedGeneratedUnits=changed,
            q07CurrentEffectivePolicy=now.effectivePolicy,pinnedGeneratorVersion=now.generatorVersion,
            pinnedGeneratorSha256=now.generatorSha256,
            originalRestrictedDirectories=now.disposition.sudoUmaskRestrictedDirectories,
            q07CurrentRootfulListingSha256=now.disposition.rootfulContainerListingSha256)
    }
    fun check(q07:GenerationBundle):Q07AfterQ74ReloadDisposition = state(q07)
    /** The raw hashes count HOW this particular reload rendered the units, not
     * permanent admission. `current` is independently reconstructed against all
     * sealed source bytes, 134 pinned translations and effective policies BEFORE
     * this comparison; a new unknown semantic change fails there or below. */
    internal fun sameCurrentSemantics(saved:Q07AfterQ74ReloadDisposition,
        current:Q07AfterQ74ReloadDisposition):Boolean =
        current.copy(q07CurrentGeneratedUnitHashes=saved.q07CurrentGeneratedUnitHashes,
            changedGeneratedUnits=saved.changedGeneratedUnits,
            q07CurrentRootfulListingSha256=saved.q07CurrentRootfulListingSha256)==saved
    fun observe(q07:GenerationBundle):ActivationInput {
        require(listOf(intent,disposition,result).none { Files.exists(it,NOFOLLOW_LINKS) })
        val observed=state(q07)
        require(observed.changedGeneratedUnits in 1..134) { "No q07 historical generator byte drift to reconcile" }
        val i=json.encodeToString(mapOf("action" to "read-only-q07-after-q74-disabled-generator-reload",
            "q07OriginalTerminalSha256" to observed.originalQ07TerminalSha256,
            "q74OriginalInstallResultSha256" to observed.originalQ74InstallResultSha256)).toByteArray()
        val bytes=json.encodeToString(observed).toByteArray()
        ReleasePrivateFiles.save(intent,i);ReleasePrivateFiles.save(disposition,bytes)
        ReleasePrivateFiles.save(result,json.encodeToString(Q07AfterQ74ReloadResult(
            ReleaseLocks.sha256(i),ReleaseLocks.sha256(bytes))).toByteArray())
        return ActivationInput(disposition.toString(),ReleaseLocks.sha256(bytes))
    }
    fun verify(pin:ActivationInput):Q07AfterQ74ReloadDisposition {
        require(pin.path==disposition.toString() && pin.sha256==sha(disposition))
        val record=json.decodeFromString<Q07AfterQ74ReloadDisposition>(ReleasePrivateFiles.read(disposition,262144)
            .decodeToString(throwOnInvalidSequence=true))
        val resultData=json.decodeFromString<Q07AfterQ74ReloadResult>(ReleasePrivateFiles.read(result,8192)
            .decodeToString(throwOnInvalidSequence=true))
        require(resultData.passed && resultData.intentSha256==sha(intent,8192) &&
            resultData.dispositionSha256==pin.sha256 && record.originalQ07TerminalSha256==
                GenerationAfterQ07Lineage.predecessorSha && record.originalQ74TerminalSha256==
                GenerationAfterQ74Lineage.predecessorSha && record.q07CurrentGeneratedUnitHashes.size==134 &&
            record.changedGeneratedUnits in 1..134 && record.originalRestrictedDirectories==134 &&
            record.q07CurrentEffectivePolicy.keys==record.q07CurrentGeneratedUnitHashes.keys &&
            record.q07CurrentEffectivePolicy.values.all { it.matches(Regex("[a-f0-9]{64}")) } &&
            record.pinnedGeneratorVersion=="5.4.2" &&
            record.pinnedGeneratorSha256.matches(Regex("[a-f0-9]{64}")) &&
            record.originalQ07InstallResultAbsent && !record.applicationStarted && record.qualificationCycles==0)
        return record
    }
    fun verifyLive(q07:GenerationBundle,pin:ActivationInput):Q07AfterQ74ReloadDisposition {
        val saved=verify(pin)
        val current=state(q07)
        // Bound the whole canonical listing only at the separate CURRENT readback.
        // After a successor starts its own owned containers this store naturally
        // changes; q07's 134 source/inactive/no-q07-CID checks still run afresh.
        require(sameCurrentSemantics(saved,current)) {
            "q07 root-owned files, inactive unit state or latest generated state changed"
        }
        return saved
    }
}
