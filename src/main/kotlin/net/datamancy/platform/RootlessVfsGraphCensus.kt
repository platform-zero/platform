package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*

/** Native rootless VFS contains subuid-owned directories; a host-owner walk
 * cannot establish its size. This is a bounded root-scoped metadata ONLY
 * readback, under the generation native lock and exact selected graph root. */
internal object RootlessVfsGraphCensus {
    /** Cannot be constructed from a caller-supplied path: selected owner-verified
     * plan + fixed generation root and host bindings are required. */
    class Selected private constructor(val generation:String,val graph:Path,val run:Path,val bound:Long,
        internal val portable: PortableInstallContext?) {
        fun requireStorage(bytes:ByteArray) {
            val exact="[storage]\ndriver = \"vfs\"\ngraphroot = \"$graph\"\n"+
                "runroot = \"$run\"\nrootless_storage_path = \"$graph\"\n"
            require(bytes.contentEquals(exact.toByteArray())) { "Selected rootless storage configuration differs" }
        }
        companion object {
            fun fromPlan(root:Path,plan:ManagedLanePlan,
                portable: PortableInstallContext? = plan.native.brokerHost?.portable?.let(PortableInstallContract::reopen),
                savedOnly: Boolean = false):Selected {
                require(plan.generation.matches(Regex("q-[a-f0-9]{12}")) &&
                    if (savedOnly) portable != null && plan.native.brokerHost == null else plan.native.brokerHost?.portable == portable?.binding)
                val isolated=plan.generation==WorklaneFullPrepareReturnProbe.generation
                val expected = portable?.generationRoot ?: (if (isolated) WorklaneFullPrepareReturnProbe.base else GenerationRuntime.BASE.resolve(plan.generation))
                require(root==expected && root.isAbsolute && root.normalize()==root && portable?.detachedFixture != true)
                val managed=root.resolve("managed")
                val native=plan.native
                val image=requireNotNull(native.imageArchive)
                require(Path.of(native.manifest.path)==managed.resolve("inputs/target-lane.toml") &&
                    Path.of(native.storageConfig.path)==managed.resolve("control/storage.conf") &&
                    (if (portable == null) image.maximumUnpackedBytes==34359738368L else image.maximumUnpackedBytes in 1024..RecoveryCapsule.MAX_TOTAL) &&
                    image.archive.sha256.matches(Regex("[a-f0-9]{64}")) &&
                    native.manifest.sha256.matches(Regex("[a-f0-9]{64}")) &&
                    native.storageConfig.sha256.matches(Regex("[a-f0-9]{64}")))
                plan.validate(plan.generation, portable)
                return Selected(plan.generation,managed.resolve("control/data/containers/storage"),
                    managed.resolve("control/run/containers"),image.maximumUnpackedBytes,portable)
            }
        }
    }
    internal fun requireNoSymlinkAncestors(path:Path) {
        require(path.isAbsolute && path.normalize()==path)
        var cursor:Path?=path
        while (cursor!=null && cursor!=path.root) {
            if (Files.exists(cursor,NOFOLLOW_LINKS)) require(!Files.isSymbolicLink(cursor))
            cursor=cursor.parent
        }
    }
    fun requireNativePaths(selected:Selected,nativeGraph:Path,nativeRun:Path):Boolean {
        require(nativeGraph==selected.graph && nativeRun==selected.run &&
            nativeGraph.isAbsolute && nativeRun.isAbsolute)
        for (path in listOf(nativeGraph,nativeRun)) {
            requireNoSymlinkAncestors(path)
            require(Files.isDirectory(path,NOFOLLOW_LINKS) && path.toRealPath()==path)
        }
        return true
    }
    fun observe(selected:Selected, portableRead: ((String) -> String)? = null):JsonObject {
        val graph=selected.graph
        val context = selected.portable
        val expected=(context?.generationRoot ?: (if (selected.generation==WorklaneFullPrepareReturnProbe.generation)
            WorklaneFullPrepareReturnProbe.base else GenerationRuntime.BASE.resolve(selected.generation)))
            .resolve("managed/control/data/containers/storage")
        require(graph==expected && (context != null || selected.bound==34359738368L) &&
            Files.isDirectory(graph,NOFOLLOW_LINKS) && graph.toRealPath()==graph)
        // Reject symlinked ancestors, including an attacker-replaced generation root.
        requireNoSymlinkAncestors(graph)
        val script="""import hashlib,json,os,stat
root='${expected}'
flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
parts=root.split('/')[1:]
assert parts and all(part not in ('','.','..') for part in parts)
fd=os.open('/',flags)
try:
 for part in parts:
  child=os.open(part,flags,dir_fd=fd)
  os.close(fd);fd=child
 assert os.fstat(fd).st_uid==${if (context == null) "int(os.environ['SUDO_UID'])" else "0"}
 h=hashlib.sha256();n=0;allocated=0;links=0
 def record(s,rel):
  global n,allocated,links
  n+=1;assert n<=4000000 and (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode))
  allocated+=s.st_blocks*512;assert 0<=allocated<=${selected.bound}
  if stat.S_ISLNK(s.st_mode):links+=1
  h.update((rel+'|'+str(s.st_mode)+'|'+str(s.st_uid)+'|'+str(s.st_gid)+'|'+str(s.st_size)+'|'+str(s.st_blocks)+'\n').encode())
 def walk(parent,rel,depth):
  assert depth<=256
  with os.scandir(parent) as directory: names=sorted((e.name for e in directory),reverse=True)
  for name in names:
   assert name not in ('.','..') and '/' not in name
   before=os.stat(name,dir_fd=parent,follow_symlinks=False)
   if stat.S_ISDIR(before.st_mode):
    child=os.open(name,flags,dir_fd=parent)
    try:
     s=os.fstat(child);assert (s.st_dev,s.st_ino)==(before.st_dev,before.st_ino)
     record(s,rel+'/'+name);walk(child,rel+'/'+name,depth+1)
    finally:os.close(child)
   else:record(before,rel+'/'+name)
 record(os.fstat(fd),'');walk(fd,'',0)
 assert n>1
 print(json.dumps({'sha256':h.hexdigest(),'allocatedBytes':allocated,'entries':n,'symlinks':links},sort_keys=True))
finally:os.close(fd)
""".trimIndent()
        val bytes = if (context != null) requireNotNull(portableRead)(script).encodeToByteArray() else {
            require(portableRead == null)
            val command = PortableHostCommand(listOf("/usr/bin/sudo","-n","/usr/bin/python3","-I","-c",script),
                mapOf("LANG" to "C")).run(90,8192)
            require(command.exitCode == 0)
            command.output.encodeToByteArray()
        }
        require(bytes.size in 64..8192)
        return Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject.also {
            require(it.keys==setOf("sha256","allocatedBytes","entries","symlinks") &&
                it.getValue("sha256").jsonPrimitive.content.matches(Regex("[a-f0-9]{64}")) &&
                it.getValue("allocatedBytes").jsonPrimitive.long in 1..selected.bound &&
                it.getValue("entries").jsonPrimitive.long in 2..4000000L &&
                it.getValue("symlinks").jsonPrimitive.long in 0..it.getValue("entries").jsonPrimitive.long)
        }
    }
}
