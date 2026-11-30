"""Extract pure selected Kotlin code for the bounded source-copy control, not an image build."""
from pathlib import Path


def prepare(d,root):
    rel=Path('qualification/src/main/kotlin/net/datamancy/acceptance');src=root/rel
    def source(name):return (src/(name+'.kt')).read_text()
    def put(name,data):p=d/(name+'.kt');p.write_text(data);return p
    coverage=(d/rel/'Coverage.kt').read_text().split('    private val portableBaoInstall',1)[0]+'}\n'
    req=source('CompletionRequirements').split('    fun encoded()',1)[0]+'}\n'
    gate='package net.datamancy.acceptance\nobject ReleaseGate {'+source('ReleaseGate').split('object ReleaseGate {')[1].split('    val requiredRepositories')[0]+'}\n'
    executor=source('QualifiedCaseExecutor');method=executor[executor.index('    internal fun applianceBrowserCommand'):executor.index('    /** Raw existing definition-hash')];hashes=executor[executor.index('    private fun hash('):executor.index('    @OptIn(',executor.index('    private fun fileHash('))]
    builder='''package net.datamancy.acceptance
import java.nio.file.*
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.MessageDigest
import kotlinx.serialization.*
import kotlinx.serialization.json.*
@Serializable enum class ExecutionPhase { INSTALL, RESTORE }
object SelectedEntry {
    private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
'''+hashes+method+'''}
fun main(a: Array<String>) {
    val manifest=Path.of(a[0]);val key="matrix-authentication-service--workflow--web--browser"
    val args=a.drop(1); val cmd=SelectedEntry.applianceBrowserCommand(manifest,key,false,args)
    print(Json.encodeToString(cmd))
}
'''
    # Render the guest's Network/NetworkAlias/ports from actual runtime data types,
    # guest-specific call and container renderer. No admission/Podman side effects.
    pkg='package net.datamancy.platform\n';base=root/'src/main/kotlin/net/datamancy/platform'
    models=(base/'PrivateDeployment.kt').read_text();models=models[models.index('@Serializable data class RuntimeVolumeOwner'):models.index('/** Logical network writer;')]
    models=pkg+'import kotlinx.serialization.*\n'+models+'\ninternal data class PrivateDeploymentSpec(val name:String)\n'
    quad=(root/'runtime/compat/kotlin/net/datamancy/platform/RuntimeQuadlets.kt').read_text();call=quad[quad.index('                container(spec, p, unit,'):quad.index('                service(if (p.id == rssEnrollment')]
    functions=quad[quad.index('    internal fun guestNetworkAliases'):quad.index('    private fun StringBuilder.service')];word=quad[quad.index('    private fun word('):quad.index('    internal fun portableSocketPeer')]
    render=pkg+'internal object RenderPeer {\n'+word+functions+'''    fun text(p:RuntimeProcess):String = buildString {
        val spec=PrivateDeploymentSpec("vm"); val unit="p0v3-vm-${p.id}"
        fun network(id:String)="p0v3-vm-net-$id"
        fun inputPath(id:String)="/var/lib/p0/inputs/$id"
'''+call+'    }\n}\n'
    return [put(n,s) for n,s in [('Coverage',coverage),('Requirements',req),('Gate',gate),('Entry',builder),('NetworkTypes',models),('RenderPeer',render)]]
