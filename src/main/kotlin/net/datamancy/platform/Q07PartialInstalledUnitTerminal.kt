package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json

/** The q07 original INSTALL copied disabled source/drop-in files and reloaded
 * systemd, but its first non-root installed audit could not traverse sudo's
 * mode-0700 new drop-in directory. Do NOT retry, chmod or invent the result. */
@Serializable internal data class Q07PartialInstalledUnitDisposition(
    val schemaVersion:Int=1,val generation:String,val member:String,val bundleSha256:String,
    val originalInstallIntentSha256:String,val originalSpecSha256:String,
    val copiedRootOwnedFiles:Map<String,String>,val generatedUnitHashes:Map<String,String>,
    val observedUnitStates:Map<String,String>,val sudoUmaskRestrictedDirectories:Int,
    val rootfulContainerListingSha256:String,val originalInstallResultAbsent:Boolean=true,
    val stageIntentAbsent:Boolean=true,val managedPrepareAbsent:Boolean=true,
    val applicationStarted:Boolean=false,val qualificationCycles:Int=0,
    val ownerPid:Long=2892365L)
@Serializable internal data class Q07PartialInstalledUnitResult(val intentSha256:String,
    val dispositionSha256:String,val passed:Boolean=true)
internal object Q07PartialInstalledUnitTerminal {
    const val generation="q-083e9b7d2a64"
    const val bundleSha="acb6a27eee51d95e46412704f894d601892e7875dbc035bdd7e843742af8c82f"
    private val root=GenerationRuntime.BASE.resolve(generation)
    private const val name="partial-disabled-quadlet-install-umask-v1"
    private val intent=root.resolve("$name.intent.json")
    private val record=root.resolve("$name.disposition.json")
    private val result=root.resolve("$name.result.json")
    private val json=Json { encodeDefaults=true;ignoreUnknownKeys=false }
    private fun hash(path:Path,max:Int=4194304)=ReleaseLocks.sha256(ReleasePrivateFiles.read(path,max))
    private fun child(command:List<String>,max:Int=8192):String {
        val child=ProcessBuilder(command).redirectErrorStream(true).apply { environment().clear() }.start()
        try {
            val bytes=child.inputStream.readNBytes(max+1)
            require(child.waitFor(30,TimeUnit.SECONDS) && child.exitValue()==0 && bytes.size in 1..max) {
                "Root read-only installed-unit inventory unavailable; retain q07 original intent"
            }
            return bytes.decodeToString(throwOnInvalidSequence=true)
        } finally { if(child.isAlive)child.destroyForcibly() }
    }
    private fun rootFile(path:Path,expected:String):String {
        require(path.isAbsolute && path.normalize()==path)
        for (ancestor in generateSequence(path.parent) { it.parent }.takeWhile { it!=Path.of("/") }) {
            val info=child(listOf("/usr/bin/sudo","-n","/usr/bin/stat","-c","%u %a %F","--",ancestor.toString())).trim()
            require(info.matches(Regex("0 (?:700|755) directory"))) { "Foreign, linked or writable installed-unit ancestor" }
        }
        require(path.toString().matches(Regex(
            "/etc/containers/systemd/p0-v3/p0v3-q-083e9b7d2a64-v2-[a-z0-9-]+\\.container|"+
            "/etc/systemd/system/p0v3-q-083e9b7d2a64-v2-[a-z0-9-]+\\.service\\.d/50-p0-lifecycle\\.conf")))
        val info=child(listOf("/usr/bin/sudo","-n","/usr/bin/stat","-c","%u %h %a %F","--",path.toString()))
            .trim()
        require(info=="0 1 644 regular file") { "Unsafe root-owned original Quadlet file" }
        val digest=child(listOf("/usr/bin/sudo","-n","/usr/bin/sha256sum","--",path.toString()))
            .substringBefore(' ')
        require(digest==expected) { "Root-owned original installed source differs" }
        return info
    }
    /** Podman 5.4.2's three unordered singleton RUN option/value pairs. Prefix,
     * ordered RUN tokens (including repeated mounts/env/security), exact image and
     * application argv are never sorted or repositioned. Unknown `=value` forms
     * of these keys and duplicate singleton pairs are refused even if both agree. */
    internal fun equivalentPinnedRunStart(actual:List<String>,sealed:List<String>,image:String):Boolean {
        val unstable=setOf("--entrypoint","--pull","--network-alias")
        // Strict finite grammar of option shapes emitted by our sealed Quadlet
        // sources. Values of ordered pairs are consumed atomically, so a movable
        // singleton can NEVER be inserted between --name/-v/--env-file and value.
        val orderedPairs=setOf("--name","--tmpfs","--network","--user","-v","--volume",
            "--label","--env-file","--env","--secret","--cap-drop","--cap-add")
        val orderedFlags=setOf("--replace","--rm","--read-only","-d")
        val orderedEquals=listOf("--cidfile=","--cgroups=","--security-opt=","--sdnotify=",
            "--replace=","--rm=","--memory=","--pids-limit=","--stop-timeout=","--image-volume=")
        fun partition(argv:List<String>):Pair<List<List<String>>,Map<String,String>>? {
            val imageAt=argv.indexOf(image)
            val sealedImageAt=sealed.indexOf(image)
            val runAt=argv.indexOf("run")
            if (sealedImageAt<=sealed.indexOf("run")+1 || sealed.lastIndexOf(image)!=sealedImageAt ||
                argv.firstOrNull()!="/usr/bin/podman" || imageAt<=runAt+1 ||
                argv.lastIndexOf(image)!=imageAt || runAt<1 || runAt>=imageAt ||
                argv.subList(0,imageAt).count { it=="run" }!=1 ||
                argv.subList(0,runAt+1)!=sealed.take(runAt+1) ||
                argv.drop(imageAt)!=sealed.drop(sealedImageAt)) return null
            val fixed=mutableListOf<List<String>>()
            val moved=sortedMapOf<String,String>()
            var index=runAt+1
            while (index<imageAt) {
                val word=argv[index]
                if (unstable.any { word.startsWith("$it=") }) return null
                when {
                    word in unstable -> {
                        if (word in moved || index+1>=imageAt || argv[index+1].isBlank() ||
                            argv[index+1].startsWith("-")) return null
                        moved[word]=argv[index+1]; index+=2
                    }
                    word in orderedPairs -> {
                        if (index+1>=imageAt || argv[index+1].isBlank() ||
                            argv[index+1].startsWith("-")) return null
                        fixed+=listOf(word,argv[index+1]); index+=2
                    }
                    word in orderedFlags -> { fixed+=listOf(word); index++ }
                    orderedEquals.any { word.startsWith(it) && word.length>it.length } -> {
                        fixed+=listOf(word); index++
                    }
                    else -> return null // Unknown option grammar or bare RUN operand.
                }
            }
            if (moved["--pull"]!="never" || moved["--network-alias"].isNullOrBlank()) return null
            return fixed to moved
        }
        val first=partition(actual) ?: return false
        val second=partition(sealed) ?: return false
        return first==second
    }
    /** The pinned --dryrun transport prints one separator LF after EVERY section.
     * For interior sections substringBefore("\n---") consumes it; for the LAST
     * section only, consume exactly that one extra LF, never trim unit content. */
    internal fun isolatedFragment(output:String,unit:String):String {
        val parts=output.split("---$unit---")
        require(parts.size==2)
        val after=parts[1]
        require(after.startsWith("\n[Unit]\n"))
        val next=after.indexOf("\n---")
        if (next>=0) return after.substring(1,next)
        val body=after.substring(1)
        require(body.endsWith("\n\n") && !body.endsWith("\n\n\n"))
        return body.dropLast(1)
    }
    /** Exact generator fragment comparison: only the sealed source pathname can differ
     * between an isolated dry-run and the root manager. No argv sorting, dropped keys,
     * reordered directives, dependency changes or unknown generator metadata is admitted. */
    internal fun requireGeneratedSemantics(unit:String,live:ByteArray,dryrun:String,isolatedSource:Path,
        image:String?=null, parseStart:((String)->List<String>)?=null) {
        val source="/etc/containers/systemd/p0-v3/${unit.removeSuffix(".service")}.container"
        require(unit.matches(Regex("p0v3-q-083e9b7d2a64-v2-[a-z0-9-]+\\.service")) &&
            isolatedSource.isAbsolute && isolatedSource.normalize()==isolatedSource &&
            isolatedSource.fileName.toString()=="${unit.removeSuffix(".service")}.container")
        val text=live.decodeToString(throwOnInvalidSequence=true)
        require(text.toByteArray().contentEquals(live) &&
            text.lineSequence().count { it.startsWith("SourcePath=") }==1 &&
            text.lineSequence().any { it=="SourcePath=$source" })
        val expected=dryrun.replace("SourcePath=$isolatedSource", "SourcePath=$source")
        require(dryrun.lineSequence().count { it.startsWith("SourcePath=") }==1 &&
            dryrun.lineSequence().any { it=="SourcePath=$isolatedSource" })
        // This pinned generator prints exactly two known comments to the installed
        // fragment but omits them in --dryrun. No other comments or directives are
        // dropped, and a different generator path/comment must fail closed.
        val standardHeader="# Automatically generated by /usr/lib/systemd/system-generators/podman-system-generator\n# \n"
        val compared=if (!expected.startsWith(standardHeader) && text.startsWith(standardHeader))
            text.removePrefix(standardHeader) else text
        // Validate singleton syntax even when raw starts happen to be identical.
        // A duplicated or alternate-form option in BOTH renders is not evidence
        // that the generator translation is safe.
        if (image!=null && parseStart!=null && compared==expected) {
            val start=compared.lineSequence().single { it.startsWith("ExecStart=") }.substringAfter('=')
            require(equivalentPinnedRunStart(parseStart(start),parseStart(start),image))
        }
        if (compared!=expected) {
            val a=compared.split('\n'); val b=expected.split('\n')
            val differences=(0 until maxOf(a.size,b.size)).filter { a.getOrNull(it)!=b.getOrNull(it) }
            // Podman 5.4.2 emits three UNIQUE pre-image option/value pairs
            // from an unordered map. ALL other lines, every repeated mount,
            // positional operand, stop/reset/dependency and unknown flag stay
            // byte-for-byte in the same order. The actual parser also enforces
            // the sealed process, store, container name, image and safety flags.
            if (differences.size==1 && image!=null && parseStart!=null &&
                a.count { it.startsWith("ExecStart=") }==1 && b.count { it.startsWith("ExecStart=") }==1) {
                val index=differences.single()
                val left=a[index]; val right=b[index]
                if (left.startsWith("ExecStart=/usr/bin/podman ") && right.startsWith("ExecStart=/usr/bin/podman ") &&
                    equivalentPinnedRunStart(
                        parseStart(left.substringAfter('=')),parseStart(right.substringAfter('=')),image)) return
            }
            val index=differences.first()
            val lines=listOfNotNull(a.getOrNull(index),b.getOrNull(index))
            val category=when {
                lines.any { it.startsWith("ExecStart=") } -> "EXEC_START"
                lines.any { it.startsWith("SourcePath=") } -> "SOURCE_PATH"
                lines.any { it.startsWith("After=") || it.startsWith("Wants=") || it.startsWith("Requires=") } -> "DEPENDENCY"
                lines.any { it.startsWith("ExecStop=") || it.startsWith("ExecStopPost=") } -> "STOP_COMMAND"
                lines.any { it.startsWith("#") } -> "GENERATOR_HEADER"
                index==minOf(a.size,b.size)-1 -> "FRAGMENT_END"
                else -> "OTHER_DIRECTIVE"
            }
            throw IllegalArgumentException("Q07_FRAGMENT_DIFF_$category")
        }
    }
    internal data class Current(val disposition:Q07PartialInstalledUnitDisposition,
        val effectivePolicy:Map<String,String>,val generatorVersion:String,val generatorSha256:String)
    private fun observed(bundle:GenerationBundle,expected:String,
        policy:MutableMap<String,String>?=null, dryrun:(() -> Pair<Path,String>)?=null):Q07PartialInstalledUnitDisposition {
        var checkpoint="PRECHECK"
        try {
        require(expected==bundleSha && bundle.request.id==generation && bundle.ownership!=null &&
            hash(root.resolve("bundle.json"))==bundleSha && bundle.members.size==1 &&
            !ProcessHandle.of(2892365L).map { it.isAlive }.orElse(false))
        val spec=bundle.members.single().spec
        require(spec.name=="$generation-v2" && spec.processes.size==134)
        for (file in listOf("quadlet-install-${spec.name}.result.json","stage.intent.json",
                "stage.result.json","managed-initial.intent.json","managed-initial.result.json",
                "managed-start.intent.json","quadlet-serve.result.json"))
            require(!Files.exists(root.resolve(file),NOFOLLOW_LINKS)) { "Original q07 result/start changed: $file" }
        require(!Files.exists(root.resolve("managed/control/data/containers/storage"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("managed/control/run/broker.sock"),NOFOLLOW_LINKS))
        val i=root.resolve("quadlet-install-${spec.name}.intent.json")
        val originalBytes=ReleasePrivateFiles.read(i,65536)
        val original=json.decodeFromString<QuadletInstallIntent>(originalBytes.decodeToString(throwOnInvalidSequence=true))
        val rendered=RuntimeQuadlets.render(spec)
        val expectedPaths=rendered.files.mapKeys { (relative,_) ->
            (if(relative.endsWith(".container")) Path.of("/etc/containers/systemd/p0-v3")
             else Path.of("/etc/systemd/system")).resolve(relative).toString()
        }.mapValues { ReleaseLocks.sha256(it.value.toByteArray()) }
        require(original.generation==generation && original.member==spec.name &&
            original.bundleSha256==bundleSha && original.specSha256==rendered.specSha256 &&
            original.stagedDestinations==expectedPaths.keys.toList() &&
            original.filesSha256==expectedPaths && expectedPaths.size==268)
        // Root-only READ of the original mode-0700 drop-in parents. No chmod,
        // replacement, daemon-reload or sudo unit start is allowed here.
        checkpoint="ROOT_FILES"
        val fileModes=expectedPaths.mapValues { (path,sha)->rootFile(Path.of(path),sha) }
        checkpoint="DROPIN_MODES"
        val restricted=expectedPaths.keys.filter { it.endsWith("/50-p0-lifecycle.conf") }.count { path ->
            val mode=child(listOf("/usr/bin/sudo","-n","/usr/bin/stat","-c","%u %a %F","--",
                Path.of(path).parent.toString())).trim()
            require(mode=="0 700 directory" || mode=="0 755 directory")
            mode=="0 700 directory"
        }
        require(restricted==134)
        val generated=mutableMapOf<String,String>()
        val states=mutableMapOf<String,String>()
        // A single isolated 5.4.2 generator run translates ALL 134 sealed sources.
        // Run only for the separate CURRENT readback; historical hashes remain exact.
        checkpoint="PINNED_DRYRUN"
        val provenance=dryrun?.invoke()
        try { for(p in spec.processes) {
            checkpoint="GENERATED_FILE"
            val unit=RuntimeQuadlets.unit(spec,p)+".service"
            val path=Path.of("/run/systemd/generator/$unit")
            require(Files.isRegularFile(path,NOFOLLOW_LINKS) &&
                (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.getPosixFilePermissions(path).none { it.name=="GROUP_WRITE" || it.name=="OTHERS_WRITE" })
            val before=Files.readAttributes(path,java.nio.file.attribute.BasicFileAttributes::class.java,NOFOLLOW_LINKS)
            val bytes=Files.readAllBytes(path)
            val after=Files.readAttributes(path,java.nio.file.attribute.BasicFileAttributes::class.java,NOFOLLOW_LINKS)
            require(before.fileKey()!=null && before.fileKey()==after.fileKey() &&
                before.size()==after.size() && before.lastModifiedTime()==after.lastModifiedTime())
            require(bytes.size in 1..65536 && bytes.decodeToString(throwOnInvalidSequence=true)
                .lineSequence().any { it=="SourcePath=/etc/containers/systemd/p0-v3/${unit.removeSuffix(".service")}.container" })
            if (provenance!=null) {
                val expectedSection=isolatedFragment(provenance.second,unit)
                checkpoint="FRAGMENT_SEMANTICS"
                requireGeneratedSemantics(unit,bytes,expectedSection,
                    provenance.first.resolve("${unit.removeSuffix(".service")}.container"),p.image,
                    { RuntimeQuadletGeneratedStart.parse(spec,p,it) })
                val generatedStart=RuntimeQuadletGeneratedStart.parse(spec,p,
                    bytes.decodeToString(throwOnInvalidSequence=true).lineSequence()
                        .single { it.startsWith("ExecStart=/usr/bin/podman ") }.substringAfter('='))
                checkpoint="EFFECTIVE_POLICY"
                policy!![unit]=RuntimeQuadletEffectiveAudit.audit(spec,rendered,p,
                    rendered.files.getValue("${unit.removeSuffix(".service")}.container").toByteArray(),
                    rendered.files.getValue("$unit.d/50-p0-lifecycle.conf").toByteArray(),
                    child(listOf("/usr/bin/systemctl","show","--no-pager",
                        "--property=LoadState,FragmentPath,SourcePath,DropInPaths,Type,Restart,User,Delegate,DelegateSubgroup,DelegateControllers,ExecStart,ExecStartPre,ExecStop,ExecStopPost",unit),65536),
                    generatedStart)
            }
            checkpoint="INACTIVE_STATE"
            generated[unit]=ReleaseLocks.sha256(bytes)
            val show=child(listOf("/usr/bin/systemctl","show","--no-pager",
                "--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,ControlPID,Job,SourcePath,DropInPaths",unit))
            val fields=show.lineSequence().filter { '=' in it }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
            require(fields["LoadState"]=="loaded" && fields["UnitFileState"]=="generated" &&
                fields["ActiveState"]=="inactive" && fields["SubState"]=="dead" &&
                fields["MainPID"]=="0" && fields["ControlPID"]=="0" &&
                fields["Job"] in setOf("0","") &&
                fields["SourcePath"]=="/etc/containers/systemd/p0-v3/${unit.removeSuffix(".service")}.container" &&
                fields["DropInPaths"]=="/etc/systemd/system/${unit}.d/50-p0-lifecycle.conf") {
                "q07 installed unit is live, foreign or not generated"
            }
            states[unit]="loaded:generated:inactive:dead:pid0:job0"
        } } finally {
            provenance?.first?.let { dir ->
                Files.list(dir).use { stream -> stream.forEach(Files::delete) }
                Files.delete(dir)
            }
        }
        checkpoint="Q07_CENSUS"
        val census=PrivateRootfulCommands(60,spec.store).run(listOf("container","ls","--all","--format","{{.Names}}"))
        require(census.exitCode==0 && census.output.toByteArray().size<=2000000 &&
            census.output.lineSequence().none { it.trim().startsWith("p0v3-live-${spec.name}-") })
        return Q07PartialInstalledUnitDisposition(generation=generation,member=spec.name,bundleSha256=expected,
            originalInstallIntentSha256=ReleaseLocks.sha256(originalBytes),originalSpecSha256=rendered.specSha256,
            copiedRootOwnedFiles=fileModes,generatedUnitHashes=generated,observedUnitStates=states,
            sudoUmaskRestrictedDirectories=restricted,
            rootfulContainerListingSha256=ReleaseLocks.sha256(census.output.toByteArray()))
        } catch (failure:Exception) {
            if (policy!=null) {
                val frame=failure.stackTrace.firstOrNull { it.className.startsWith("net.datamancy.platform.") }
                val category=failure.message?.takeIf { it in setOf("Q07_FRAGMENT_DIFF_EXEC_START",
                    "Q07_FRAGMENT_DIFF_SOURCE_PATH","Q07_FRAGMENT_DIFF_DEPENDENCY",
                    "Q07_FRAGMENT_DIFF_STOP_COMMAND","Q07_FRAGMENT_DIFF_GENERATOR_HEADER",
                    "Q07_FRAGMENT_DIFF_FRAGMENT_END","Q07_FRAGMENT_DIFF_OTHER_DIRECTIVE") }
                    ?.removePrefix("Q07_FRAGMENT_DIFF_")
                val marker="Q07_CURRENT_$checkpoint:${frame?.fileName?.substringBefore('.') ?: "unknown"}:${frame?.lineNumber ?: 0}"+
                    (if (category==null) "" else ":$category")
                throw IllegalStateException(marker,failure)
            }
            throw failure
        }
    }
    fun observe(bundle:GenerationBundle,expected:String):ActivationInput {
        require(listOf(intent,record,result).none { Files.exists(it,NOFOLLOW_LINKS) })
        val state=observed(bundle,expected)
        val original=json.encodeToString(mapOf("action" to "observe-partial-disabled-quadlet-install",
            "generation" to generation,"bundleSha256" to expected,
            "originalInstallIntentSha256" to state.originalInstallIntentSha256)).toByteArray()
        val bytes=json.encodeToString(state).toByteArray()
        ReleasePrivateFiles.save(intent,original);ReleasePrivateFiles.save(record,bytes)
        ReleasePrivateFiles.save(result,json.encodeToString(Q07PartialInstalledUnitResult(
            hash(intent,8192),ReleaseLocks.sha256(bytes))).toByteArray())
        return ActivationInput(record.toString(),ReleaseLocks.sha256(bytes))
    }
    fun verify(pin:ActivationInput):Q07PartialInstalledUnitDisposition {
        require(pin.path==record.toString() && pin.sha256==hash(record,262144))
        val d=json.decodeFromString<Q07PartialInstalledUnitDisposition>(ReleasePrivateFiles.read(record,262144)
            .decodeToString(throwOnInvalidSequence=true))
        val r=json.decodeFromString<Q07PartialInstalledUnitResult>(ReleasePrivateFiles.read(result,8192)
            .decodeToString(throwOnInvalidSequence=true))
        require(r.passed && r.intentSha256==hash(intent,8192) && r.dispositionSha256==pin.sha256 &&
            d.generation==generation && d.bundleSha256==bundleSha &&
            d.copiedRootOwnedFiles.size==268 && d.generatedUnitHashes.size==134 &&
            d.observedUnitStates.size==134 && d.sudoUmaskRestrictedDirectories==134 &&
            d.originalInstallResultAbsent && d.stageIntentAbsent && d.managedPrepareAbsent &&
            !d.applicationStarted && d.qualificationCycles==0)
        return d
    }
    fun verifyLive(bundle:GenerationBundle,pin:ActivationInput):Q07PartialInstalledUnitDisposition {
        val original=verify(pin)
        require(observed(bundle,bundleSha)==original) { "q07 retained partial install/native absence changed" }
        return original
    }
    /** A later acknowledged generation-only daemon-reload can regenerate q07
     * unit bytes. The original q07 evidence stays immutable: reconcile its
     * unchanged root-owned files, mode0700 parents and 134 inactive states
     * separately, never pretend the old generator hashes still match. */
    fun currentAfterQ74Reload(bundle:GenerationBundle,pin:ActivationInput):Current {
        val original=verify(pin)
        val q74=Q74ImportedImageInstalledUnitTerminal.verify(GenerationAfterQ74Lineage.predecessor)
        require(q74.originalInstallResultSha256==hash(GenerationRuntime.BASE.resolve(q74.generation)
            .resolve("quadlet-install-${q74.generation}-v2.result.json"),65536))
        val generatorLink=Path.of("/usr/lib/systemd/system-generators/podman-system-generator")
        val generator=Path.of("/usr/libexec/podman/quadlet")
        fun generatorDigest():String {
            require(Files.isSymbolicLink(generatorLink) &&
                Files.readSymbolicLink(generatorLink)==Path.of("../../../libexec/podman/quadlet") &&
                (Files.getAttribute(generatorLink,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                generatorLink.toRealPath()==generator && Files.isRegularFile(generator,NOFOLLOW_LINKS) &&
                (Files.getAttribute(generator,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                Files.getPosixFilePermissions(generator).none { it.name=="GROUP_WRITE" || it.name=="OTHERS_WRITE" } &&
                Files.size(generator) in 1..16777216)
            return ReleaseLocks.sha256(Files.readAllBytes(generator))
        }
        val generatorSha=generatorDigest()
        val controller=requireNotNull(bundle.members.single().spec.fragmentBinding?.controllerSha256)
        PinnedBackupController.verifyDistribution(
            Path.of("/mnt/media/p0-v3/runtime-supervision/releases/$controller"),controller,"p0-v3-platform")
        val policies=linkedMapOf<String,String>()
        val current=observed(bundle,bundleSha,policies) {
            val version=RuntimeQuadletDiagnostics.invoke(listOf("--version"),null)
            require(version.exitCode==0 && version.output.trim()=="5.4.2")
            val rendered=RuntimeQuadlets.render(bundle.members.single().spec)
            val directory=Files.createTempDirectory("q07-sealed-generator-")
            try {
                rendered.files.filterKeys { it.endsWith(".container") }.forEach { (name,text) ->
                    Files.writeString(directory.resolve(name),text)
                }
                val output=RuntimeQuadletDiagnostics.invoke(listOf("--dryrun"),directory)
                val repeated=RuntimeQuadletDiagnostics.invoke(listOf("--dryrun"),directory)
                require(output.exitCode==0 && repeated.exitCode==0 &&
                    output.output.toByteArray().size<=2000000 && repeated.output.toByteArray().size<=2000000)
                val spec=bundle.members.single().spec
                RuntimeQuadletDiagnostics.audit(spec,output.output)
                RuntimeQuadletDiagnostics.audit(spec,repeated.output)
                // Repeat ALL 134 translations from the same sealed sources. The
                // generator's diagnostic PID/log lines are not unit directives.
                for (process in spec.processes) {
                    val unit=RuntimeQuadlets.unit(spec,process)+".service"
                    val isolated=directory.resolve("${unit.removeSuffix(".service")}.container")
                    val current="/etc/containers/systemd/p0-v3/${unit.removeSuffix(".service")}.container"
                    val second=isolatedFragment(repeated.output,unit)
                        .replace("SourcePath=$isolated", "SourcePath=$current")
                    requireGeneratedSemantics(unit,second.toByteArray(),isolatedFragment(output.output,unit),isolated,
                        process.image,{ RuntimeQuadletGeneratedStart.parse(spec,process,it) })
                }
                // Do not delete the provenance inputs until all 134 installed fragments are compared.
                directory to output.output
            } catch (failure:Throwable) {
                Files.list(directory).use { it.forEach(Files::delete) }; Files.delete(directory)
                throw failure
            }
        }
        // The old full-store census belongs to the old moment, not to the
        // successor's owned containers. The census still independently excludes
        // ALL q07-named containers; other generations retain their own admission.
        require(current.copy(generatedUnitHashes=original.generatedUnitHashes,
            rootfulContainerListingSha256=original.rootfulContainerListingSha256)==original &&
            current.generatedUnitHashes.size==134 && policies.keys==current.generatedUnitHashes.keys) {
            "q07 retained source, disabled unit state or original native absence changed beyond a later generator reload"
        }
        require(generatorDigest()==generatorSha) { "Pinned generator changed during current readback" }
        return Current(current,policies,"5.4.2",generatorSha)
    }
}
