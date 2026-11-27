package net.datamancy.platform

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** One-use, owner-locked command execution. A plan or a tag is NEVER an image receipt.
 * The caller holds RSS/generation and the original q07 native cohort through this call.
 * No command may be retried: its CREATE_NEW intent persists even if transport throws.
 */
@Serializable internal data class QualificationClientBuildRequest(val schemaVersion:Int=1,
    val phase:String, val buildId:String, val context:String, val assetContext:String,
    val inputInventory:ActivationInput? = null,
    val inputInspect:ActivationInput? = null, val officialAuthority:ActivationInput,
    val upstreamInRelease:ActivationInput, val upstreamSources:ActivationInput,
    val upstreamOriginalTar:ActivationInput, val toolPins:Map<String,String> = emptyMap(),
    val baseBuildId:String? = null)
@Serializable internal data class QualificationClientBuildCommandAck(val schemaVersion:Int=1,
    val phase:String, val argvSha256:String, val exitCode:Int, val stdoutSha256:String)
@Serializable internal data class QualificationClientBuildResult(val schemaVersion:Int=1,
    val phase:String, val buildId:String, val tag:String, val imageId:String,
    val manifestDigest:String, val pinnedImage:String? = null,
    val localImage:String? = null)
@Serializable internal data class QualificationClientPreparedBaseInputs(val schemaVersion:Int=1,
    val baseBuildId:String,val inventory:ActivationInput,val inspect:ActivationInput)

internal class QualificationClientBuildExecution(private val commands:RuntimeCommands,
    private val floors:()->Unit) {
    private val json=Json { encodeDefaults=true; ignoreUnknownKeys=false }
    private val hash=Regex("[a-f0-9]{64}")
    private val mode=PosixFilePermissions.fromString("rwx------")
    private val authorityParent=Path.of("/mnt/media/p0-v3/release-trust/qualification-client-selections")
    private fun pinned(pin:ActivationInput,limit:Int=4194304):ByteArray {
        require(hash.matches(pin.sha256))
        val bytes=ReleasePrivateFiles.read(Path.of(pin.path),limit)
        require(ReleaseLocks.sha256(bytes)==pin.sha256)
        return bytes
    }
    /** Immutable packaged final input producer; no worktree path or caller-supplied
     * script may become the final IMAGE context. The source hash pins are checked
     * before creating the one-use native build intent. */
    private fun finalContext(operation:Path):Path {
        val context=folder(operation,"context")
        for((name,expected,limit) in listOf(
            Triple("qualified-client.Containerfile",QualificationClientImageBuild.CONTAINERFILE_SHA256,65536),
            Triple("qualified-client-entry.py",QualificationClientImageBuild.ENTRY_SHA256,262144))) {
            val bytes=requireNotNull(javaClass.getResourceAsStream("/runtime/$name")) {
                "Missing packaged QClient source: $name"
            }.use { it.readNBytes(limit+1) }
            require(bytes.size in 1..limit && ReleaseLocks.sha256(bytes)==expected) {
                "Packaged QClient source changed: $name"
            }
            ReleasePrivateFiles.save(context.resolve(name),bytes)
        }
        return context
    }
    private fun folder(parent:Path,name:String):Path {
        ReleasePrivateFiles.directory(parent)
        val target=parent.resolve(name)
        require(!Files.exists(target,NOFOLLOW_LINKS)) { "Existing build ID is not replay authority" }
        Files.createDirectory(target,PosixFilePermissions.asFileAttribute(mode))
        ReleasePrivateFiles.sync(parent)
        return target.also(ReleasePrivateFiles::directory)
    }
    /** Do not accept a caller's self-issued official receipt or a URI in a source manifest
     * as a vendor signature. The independent root reviewer must have selected exact
     * materialized source bytes, JDK inventory and official Android SDK/license metadata.
     * This is a gate, not a producer of those assets or a licence acceptance action.
     */
    internal fun reviewed(request:QualificationClientBuildRequest,context:Path,
        inventory:ByteArray,inspect:String):QualificationOfficialPhaseReview {
        val authority=Path.of(request.officialAuthority.path)
        require(hash.matches(request.officialAuthority.sha256) &&
            authority==authorityParent.resolve("${request.officialAuthority.sha256}.review.json"))
        val parent=authority.parent
        require(parent.toRealPath()==parent && Files.isDirectory(parent,NOFOLLOW_LINKS) &&
            (Files.getAttribute(parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(parent,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rwxr-xr-x") &&
            Files.isRegularFile(authority,NOFOLLOW_LINKS) && authority.toRealPath()==authority &&
            (Files.getAttribute(authority,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            (Files.getAttribute(authority,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.size(authority) in 1..65536 &&
            Files.getPosixFilePermissions(authority,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rw-r--r--"))
        val raw=Files.readAllBytes(authority)
        require(raw.size in 1..65536 && ReleaseLocks.sha256(raw)==request.officialAuthority.sha256)
        val record=json.decodeFromString<QualificationOfficialPhaseReview>(
            raw.decodeToString(throwOnInvalidSequence=true))
        val originalContext=QualificationPrerequisites.reviewedOriginalContext(context,record)
        val operation=originalContext.parent
        val acquisition=ReleasePrivateFiles.read(operation.resolve("acquisition.result.json"),65536)
        val selected=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            acquisition.decodeToString(throwOnInvalidSequence=true))
        val baseSha=if(request.phase=="BASE") null else ReleaseLocks.sha256(ReleasePrivateFiles.read(
            GenerationRuntime.BASE.resolve("qualification-client-builds")
                .resolve(requireNotNull(request.baseBuildId)).resolve("verification.result.json"),65536))
        require(record.schemaVersion in setOf(1,2) &&
            record.reviewScope=="ROOT_REVIEWED_PHASE_SPECIFIC_OFFICIAL_SOURCE_INPUTS" &&
            record.phase==request.phase && record.contextPath==context.toString() &&
            record.acquisitionResultSha256==ReleaseLocks.sha256(acquisition) &&
            record.selectionSha256==selected.selectedSha256 &&
            record.inputInventorySha256==ReleaseLocks.sha256(inventory) &&
            record.inputInventorySha256==requireNotNull(request.inputInventory).sha256 &&
            record.inputInspectSha256==ReleaseLocks.sha256(inspect.encodeToByteArray()) &&
            record.inputInspectSha256==requireNotNull(request.inputInspect).sha256 &&
            record.baseBuildResultSha256==baseSha)
        if(record.schemaVersion==2) {
            require(record.imageOnlyRecipeSha256==QualificationImageOnlyDerivedReview.RECIPE &&
                originalContext==QualificationImageOnlyDerivedReview.original)
            QualificationImageOnlyDerivedReview.verify(context,originalContext,
                (Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong())
        } else require(record.originalContextPath==null && record.imageOnlyRecipeSha256==null)
        for((field,relative) in mapOf("assetManifestSha256" to "assets/source-manifest.json",
                "androidRepositorySha256" to "official/android-repository.xml",
                "androidLicenseSha256" to "official/android-sdk-license.txt")) {
            val file=context.resolve(relative)
            val maximum=if(field=="androidRepositorySha256") 64L*1024*1024 else 4194304L
            require(file.normalize()==file && file.toRealPath()==file && Files.isRegularFile(file,NOFOLLOW_LINKS) &&
                Files.size(file) in 1..maximum)
            val expected=when(field) {
                "assetManifestSha256" -> record.assetManifestSha256
                "androidRepositorySha256" -> record.androidRepositorySha256
                else -> record.androidLicenseSha256
            }
            require(hash.matches(expected) && ReleaseLocks.sha256(Files.readAllBytes(file))==expected)
        }
        val tools=context.resolve("assets/qualified-tools/seafile-v9.0.15")
        val selection=QualificationSeafileUpstreamSelection(request.upstreamInRelease,
            request.upstreamSources,request.upstreamOriginalTar)
        fun tool(name:String)=ReleasePrivateFiles.read(tools.resolve(name),1048576)
        reviewedBinaries(originalContext,selection,tool("signed-producer-closure.json"),
            tool("signed-producer-key.pem"),tool("signed-producer-closure.sig"),tools)
        return record
    }
    /** Rebind signed binary originals from the SAME completed acquisition that staged
     * this context. The seven-field manifest carries installed hashes, not proof that
     * opaque .deb files were authenticated by Debian's signed Packages index. */
    private fun reviewedBinaries(context:Path,source:QualificationSeafileUpstreamSelection,
        closure:ByteArray,key:ByteArray,signature:ByteArray,tools:Path) {
        val operation=context.parent
        require(context.fileName.toString()=="context" && operation.fileName.toString()
            .matches(Regex("qca-[a-f0-9]{12}")) &&
            operation.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions"))
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            ReleasePrivateFiles.read(operation.resolve("acquisition.result.json"),65536)
                .decodeToString(throwOnInvalidSequence=true))
        require(result.schemaVersion==1 && result.id==operation.fileName.toString() &&
            result.materializedContextReady && result.sdkLicenseReviewed &&
            !result.metadataObservationOnly && result.stagedContextPath==context.toString() &&
            hash.matches(result.selectedSha256))
        val selectionBytes=ReleasePrivateFiles.read(operation.resolve("selection.json"),4194304)
        require(ReleaseLocks.sha256(selectionBytes)==result.selectedSha256)
        val rootSelection=QualificationClientOfficialAssetAcquisition.selectionPath(result.selectedSha256)
        require(rootSelection.toRealPath()==rootSelection && Files.isRegularFile(rootSelection,NOFOLLOW_LINKS) &&
            Files.size(rootSelection)==selectionBytes.size.toLong() &&
            Files.readAllBytes(rootSelection).contentEquals(selectionBytes))
        val reviewed=json.decodeFromString<QualificationOfficialSelection>(
            selectionBytes.decodeToString(throwOnInvalidSequence=true))
        QualificationClientOfficialAssetAcquisition.real(floors = {}).validate(reviewed)
        require(reviewed.schemaVersion==1 && reviewed.mode=="VERIFIED_ORIGINALS" &&
            hash.matches(reviewed.derivedClosureSha256) &&
            reviewed.sdkLicenseReviewed && reviewed.assets.map { it.id }.distinct().size==reviewed.assets.size &&
            result.artifacts.keys==reviewed.assets.map { it.id }.toSet())
        fun selected(kind:String)=reviewed.assets.single { it.category==kind }
        val originalEvidence=QualificationClientOfficialAssetAcquisition.real(floors={})
        fun original(asset:QualificationOfficialAsset):ActivationInput {
            require(asset.id.matches(Regex("(?:deb-[a-z][a-z0-9+.-]{1,79}|[a-z][a-z0-9-]{1,63})")) &&
                result.artifacts[asset.id]?.let(hash::matches)==true &&
                (asset.expectedSha256==result.artifacts[asset.id] ||
                    asset.category=="ANDROID_SDK_ARCHIVE" && asset.expectedSha256.isEmpty() &&
                    asset.publishedSha1.matches(Regex("[a-f0-9]{40}"))))
            val ack=json.decodeFromString<QualificationOfficialTransferAck>(
                originalEvidence.originalAckEvidence(
                    operation,asset,result.artifacts.getValue(asset.id))
                    .decodeToString(throwOnInvalidSequence=true))
            require(ack.schemaVersion==1 && ack.id==asset.id && ack.httpStatus==200 &&
                ack.metadataObservationOnly==(asset.category=="JDK_UPSTREAM_METADATA") &&
                ack.actualSha256==result.artifacts[asset.id] &&
                (asset.publishedSha1.isEmpty() || ack.actualSha1==asset.publishedSha1) &&
                ack.bytes==asset.expectedBytes)
            val file=operation.resolve("${asset.id}.original")
            require(Files.size(file)==ack.bytes && shaFile(file)==ack.actualSha256)
            return ActivationInput(file.toString(),ack.actualSha256)
        }
        // Every selected original has an actual prior HTTP ACK, directly retained
        // or explicitly linked through a measured COPY/JDK metadata predecessor;
        // no current-copy HTTP ACK is invented. Hash even the large ZIPs.
        val originals=reviewed.assets.associate { it.id to original(it) }
        fun originalPin(asset:QualificationOfficialAsset)=originals.getValue(asset.id)
        // The signed Sources stanza binds the canonical tar member name; the
        // separately pinned acquired file may carry an opaque one-use asset ID.
        for((kind,pin) in listOf("SEAFILE_DEBIAN_INRELEASE" to source.inRelease,
            "SEAFILE_DEBIAN_SOURCES" to source.sources,
            "SEAFILE_ORIGINAL_TAR" to source.originalTar)) {
            require(originalPin(selected(kind)).sha256==pin.sha256)
        }
        val debAssets=reviewed.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        require(debAssets.size in 4..512 && debAssets.map { it.id }.distinct().size==debAssets.size)
        val packageNames=debAssets.map { asset ->
            asset.packageName.also { require(asset.id=="deb-$it" &&
                it.matches(Regex("[a-z][a-z0-9+.-]{1,79}"))) }
        }.toSet()
        require(packageNames.size==debAssets.size)
        val binarySelection=QualificationSeafileBinarySelection(source,
            originalPin(selected("SEAFILE_DEBIAN_PACKAGES")),debAssets.map(::originalPin))
        val proof=QualificationSeafileUpstreamSource.verifyDependencyBinaries(binarySelection,packageNames)
        require(proof.size==debAssets.size)
        val signed=QualificationLocalProducerTrust.verifyReviewedAsSubsetOfCurrentOriginals(closure,key,signature,
            binarySelection,packageNames,tools)
        require(signed.producerScope=="FIRST_PARTY_LOCAL" && !signed.sourceToBinaryReproduced)
        val prefix="https://snapshot.debian.org/archive/debian/20250813T120000Z/"
        for(asset in debAssets) require(proof.singleOrNull { row ->
            asset.id=="deb-${row.packageName}" && asset.url==prefix+row.filename &&
                asset.expectedSha256==row.archiveSha256 && asset.expectedBytes==row.archiveBytes }!=null)
        val signedRoot="/opt/qualified-tools/seafile-v9.0.15/"
        val stagedClosure=ReleasePrivateFiles.read(context.resolve(
            "assets/qualified-tools/seafile-v9.0.15/signed-producer-closure.json"),1048576)
        require(stagedClosure.contentEquals(closure) &&
            ReleaseLocks.sha256(stagedClosure)==reviewed.derivedClosureSha256)
        val derived=signed.files + mapOf(
            "signed-producer-closure.json" to ReleaseLocks.sha256(stagedClosure),
            "signed-producer-key.pem" to shaFile(context.resolve(
                "assets/qualified-tools/seafile-v9.0.15/signed-producer-key.pem")),
            "signed-producer-closure.sig" to shaFile(context.resolve(
                "assets/qualified-tools/seafile-v9.0.15/signed-producer-closure.sig")))
        val derivedRows=reviewed.contextFiles.filter { it.imagePath.startsWith(signedRoot) }
        val localAssetId="first-party-local-seafile-closure"
        val signerFiles=setOf("signed-producer-closure.json","signed-producer-key.pem",
            "signed-producer-closure.sig")
        require(derivedRows.size==derived.size && derivedRows.map { it.imagePath.removePrefix(signedRoot) }.toSet()==derived.keys &&
            signed.memberOrigins.keys==signed.files.keys &&
            derivedRows.all { row ->
                row.archiveFormat=="LOCAL_VERIFIED" && row.origin=="first-party-derived" &&
                row.archiveMember==row.imagePath.removePrefix(signedRoot) &&
                derived[row.archiveMember]==row.installedSha256 &&
                if(row.archiveMember in signerFiles) row.assetId==localAssetId else {
                    val origin=requireNotNull(signed.memberOrigins[row.archiveMember])
                    val asset=debAssets.single { it.id==row.assetId &&
                        it.packageName==origin.packageName }
                    origin.installedSha256==row.installedSha256 &&
                        origin.installedBytes==row.installedBytes &&
                        origin.debSha256==asset.expectedSha256 &&
                        origin.debBytes==asset.expectedBytes
                }
            })
        val originById=reviewed.assets.associateBy { it.id }
        val manifest=json.parseToJsonElement(stagedManifest(context)
            .decodeToString(throwOnInvalidSequence=true)).jsonObject.getValue("assets").jsonArray
        require(manifest.size==reviewed.contextFiles.size)
        val avds=reviewedAvds(operation,context,reviewed,manifest)
        val byPath=reviewed.contextFiles.associateBy { it.imagePath }
        require(byPath.size==manifest.size && manifest.all { row ->
            val fields=row.jsonObject
            val file=byPath[fields.getValue("imagePath").jsonPrimitive.content] ?: return@all false
            val local=file.assetId==localAssetId
            val asset=originById[file.assetId]
            if(local != (file.archiveMember in signerFiles && file.imagePath.startsWith(signedRoot)) ||
                !local && asset==null) return@all false
            fields.getValue("sha256").jsonPrimitive.content==
                (avds[file.imagePath]?.first ?: file.installedSha256) &&
                fields.getValue("size").jsonPrimitive.long==
                (avds[file.imagePath]?.second ?: file.installedBytes) &&
                fields.getValue("sourceUri").jsonPrimitive.content==
                    (if(local) "first-party-local:sha256:${reviewed.derivedClosureSha256}"
                        else requireNotNull(asset).url) &&
                fields.getValue("sourceSha256").jsonPrimitive.content==
                    (if(local) file.installedSha256 else result.artifacts[requireNotNull(asset).id]) &&
                fields.getValue("origin").jsonPrimitive.content==file.origin &&
                (!file.imagePath.startsWith(signedRoot) ||
                    file.origin=="first-party-derived" && (local || asset in debAssets))
        }) { "Reviewed installed-file provenance diverged from signed original selection" }
    }
    /** The eight AVD template bytes are not caller-declared GENERATED hashes. Bind
     * the actual four avdmanager intents, transport ACKs, retained generated originals,
     * deterministic path rebasing and staged seven-field manifest to the producer. */
    private fun reviewedAvds(operation:Path,context:Path,selection:QualificationOfficialSelection,
        manifest:JsonArray):Map<String,Pair<String,Long>> {
        val names=listOf(34,36).flatMap { api -> listOf("", "-reader").map { "p0v3-api$api$it" } }
        val stage=operation.resolve("avd-generation")
        val result=json.parseToJsonElement(ReleasePrivateFiles.read(stage.resolve("result.json"),65536)
            .decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(result.keys==setOf("schemaVersion","assets","invocations") &&
            result.getValue("schemaVersion").jsonPrimitive.int==1)
        val invocations=result.getValue("invocations").jsonArray
        require(invocations.size==4 && invocations.map { it.jsonObject.getValue("name").jsonPrimitive.content }==names)
        for((index,name) in names.withIndex()) {
            val row=invocations[index].jsonObject
            require(row.keys==setOf("name","intentSha256","ackSha256"))
            val intent=ReleasePrivateFiles.read(stage.resolve("$name.intent.json"),8192)
            val ackBytes=ReleasePrivateFiles.read(stage.resolve("$name.ack.json"),8192)
            require(row.getValue("intentSha256").jsonPrimitive.content==ReleaseLocks.sha256(intent) &&
                row.getValue("ackSha256").jsonPrimitive.content==ReleaseLocks.sha256(ackBytes))
            val argv=json.parseToJsonElement(intent.decodeToString(throwOnInvalidSequence=true)).jsonArray
                .map { it.jsonPrimitive.content }
            val api=if(name.startsWith("p0v3-api34")) 34 else 36
            // The actual four invocations used the audited root-owned unshare
            // executable and detached, measured SDK copy: no AVD GET or network.
            val unshare=Path.of("/usr/bin/unshare")
            val generator=stage.resolve("sdk/cmdline-tools/latest/bin/avdmanager")
            val installed=context.resolve("assets/android-sdk/cmdline-tools/latest/bin/avdmanager")
            require(argv.size==15 && argv.slice(0..4)==listOf(
                    unshare.toString(),"--user","--map-root-user","--net","--") &&
                argv[5]==generator.toString() &&
                argv.slice(6..10)==listOf("create","avd","--force","--name",name) &&
                argv[11]=="--package" && argv[12]=="system-images;android-$api;google_apis;x86_64" &&
                argv[13]=="--path" && argv[14]==stage.resolve("avd/$name.avd").toString() &&
                Files.isRegularFile(unshare,NOFOLLOW_LINKS) && unshare.toRealPath()==unshare &&
                (Files.getAttribute(unshare,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                Files.getPosixFilePermissions(unshare,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rwxr-xr-x") &&
                shaFile(unshare)=="e7d3961bd874d5a4fe531efe6feb61b358b8000bd8c5fe91c5f1bdd9af81a002" &&
                Files.isRegularFile(generator,NOFOLLOW_LINKS) &&
                Files.isRegularFile(installed,NOFOLLOW_LINKS) &&
                Files.size(generator)==Files.size(installed) &&
                shaFile(generator)==shaFile(installed))
            val ack=json.parseToJsonElement(ackBytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
            val stdoutPath=stage.resolve("$name.stdout")
            require(Files.isRegularFile(stdoutPath,NOFOLLOW_LINKS) && stdoutPath.toRealPath()==stdoutPath &&
                (Files.getAttribute(stdoutPath,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                    (Files.getAttribute(stage,"unix:uid",NOFOLLOW_LINKS) as Number).toLong() &&
                (Files.getAttribute(stdoutPath,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.getPosixFilePermissions(stdoutPath,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rw-------") &&
                Files.size(stdoutPath) in 0..65536)
            val stdout=Files.readAllBytes(stdoutPath)
            require(ack.keys==setOf("exit","stdoutBytes","stdoutSha256") &&
                ack.getValue("exit").jsonPrimitive.content=="0" &&
                ack.getValue("stdoutBytes").jsonPrimitive.content==stdout.size.toString() &&
                ack.getValue("stdoutSha256").jsonPrimitive.content==ReleaseLocks.sha256(stdout))
        }
        val selected=selection.contextFiles.filter { it.archiveFormat=="AVD_GENERATED" }
        val expected=names.flatMap { name -> listOf("/opt/android-avd/$name.ini",
            "/opt/android-avd/$name.avd/config.ini") }.toSet()
        val rows=result.getValue("assets").jsonArray
        require(selected.size==8 && selected.map { it.imagePath }.toSet()==expected &&
            rows.size==8 && rows.map { it.jsonObject.getValue("imagePath").jsonPrimitive.content }.toSet()==expected)
        val byPath=selected.associateBy { it.imagePath }
        val inManifest=manifest.associateBy { it.jsonObject.getValue("imagePath").jsonPrimitive.content }
        return rows.associate { raw ->
            val row=raw.jsonObject
            require(row.keys==setOf("imagePath","sha256","size","mode","generator"))
            val path=row.getValue("imagePath").jsonPrimitive.content
            val source=byPath.getValue(path)
            val hashValue=row.getValue("sha256").jsonPrimitive.content
            val size=row.getValue("size").jsonPrimitive.long
            val staged=context.resolve("assets/android-avd/"+path.removePrefix("/opt/android-avd/"))
            val original=stage.resolve("avd/"+path.removePrefix("/opt/android-avd/"))
            require(hash.matches(hashValue) && size in 1..65536 &&
                row.getValue("mode").jsonPrimitive.int==source.installedMode &&
                row.getValue("generator").jsonPrimitive.content==
                    selection.assets.single { it.id==source.assetId }.url &&
                Files.isRegularFile(staged,NOFOLLOW_LINKS) && staged.toRealPath()==staged &&
                Files.size(staged)==size && shaFile(staged)==hashValue &&
                Files.isRegularFile(original,NOFOLLOW_LINKS) && original.toRealPath()==original &&
                Files.size(original) in 1..65536)
            val rawText=Files.readString(original)
            val rebased=if(path.endsWith(".ini") && !path.endsWith("/config.ini")) {
                val name=path.removePrefix("/opt/android-avd/").removeSuffix(".ini")
                val old="path=${stage.resolve("avd/$name.avd")}";
                require(rawText.lines().count { it==old }==1)
                rawText.replace(old,"path=/opt/android-avd/$name.avd")
            } else rawText
            require(Files.readAllBytes(staged).contentEquals(rebased.encodeToByteArray()) &&
                inManifest.getValue(path).jsonObject.getValue("sha256").jsonPrimitive.content==hashValue &&
                inManifest.getValue(path).jsonObject.getValue("size").jsonPrimitive.long==size)
            path to (hashValue to size)
        }
    }
    /** Persist ACTUAL transport exit ACK immediately on return, even exit zero whose later
     * semantic OCI readback fails. A thrown command has an intent and separate transport
     * failure, NEVER an invented execution ACK or automatic replay. */
    internal fun command(root:Path,phase:String,argv:List<String>):RuntimeCommandResult {
        ReleasePrivateFiles.directory(root)
        require(phase.matches(Regex("[a-z][a-z0-9-]{1,48}")) && argv.isNotEmpty() &&
            argv.size<=100 && argv.all { it.length in 1..4096 && '\u0000' !in it } &&
            !Files.exists(root.resolve("$phase.intent.json"),NOFOLLOW_LINKS))
        floors()
        val args=json.encodeToString(argv).encodeToByteArray()
        ReleasePrivateFiles.save(root.resolve("$phase.intent.json"),args)
        val returned=try {
            if(commands is PrivateRootfulCommands && phase in setOf("base-build","client-build"))
                commands.runWithRetainedStderr(argv,root.resolve("$phase.stderr"))
            else commands.run(argv)
        } catch (failure:Exception) {
            ReleasePrivateFiles.save(root.resolve("$phase.transport-failure.json"),
                json.encodeToString(mapOf("kind" to failure.javaClass.simpleName,
                    "argvSha256" to ReleaseLocks.sha256(args))).encodeToByteArray())
            throw failure
        }
        val output=returned.output.encodeToByteArray()
        // Record the actual exit BEFORE semantic checks, including an oversized response.
        // A truncated/oversized transport response cannot become a successful readback.
        ReleasePrivateFiles.save(root.resolve("$phase.ack.json"),json.encodeToString(
            QualificationClientBuildCommandAck(phase=phase,argvSha256=ReleaseLocks.sha256(args),
                exitCode=returned.exitCode,stdoutSha256=ReleaseLocks.sha256(output))).encodeToByteArray())
        if(output.size<=2_000_000 && output.isNotEmpty())
            ReleasePrivateFiles.save(root.resolve("$phase.stdout"),output)
        require(output.size<=2_000_000) { "Native output exceeds retained readback bound" }
        return returned
    }
    /** This is an explicitly copied, non-root-readable 0644 build input, not a
     * 0600 private control record. Keep its private context ancestor and exact
     * reviewed hash checks separate from ReleasePrivateFiles.read. */
    private fun stagedManifest(context:Path):ByteArray {
        val assets=context.resolve("assets")
        val path=assets.resolve("source-manifest.json")
        require(Files.isDirectory(assets,NOFOLLOW_LINKS) && assets.toRealPath()==assets &&
            Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rw-r--r--") &&
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                (Files.getAttribute(context,"unix:uid",NOFOLLOW_LINKS) as Number).toLong() &&
            (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.size(path) in 1..4194304)
        return Files.newInputStream(path,NOFOLLOW_LINKS).use { it.readNBytes(4194305) }
            .also { require(it.size in 1..4194304) }
    }
    /** The reviewed original-context manifest, not a caller's map, supplies the
     * installed-file hashes. Archive hashes in sourceSha256 must never be used as
     * tool pins: extraction can change the installed bytes. */
    private fun reviewedToolPins(context:Path,pins:Map<String,String>) {
        val raw=stagedManifest(context)
        val manifest=json.parseToJsonElement(raw.decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(manifest.keys==setOf("schemaVersion","assets") &&
            manifest.getValue("schemaVersion").jsonPrimitive.int==1)
        val rows=manifest.getValue("assets").jsonArray
        require(rows.size in QualificationClientImageBuild.toolPaths.size..200000)
        val installed=HashMap<String,String>()
        for(row in rows) {
            val item=row.jsonObject
            require(item.keys==setOf("imagePath","sourcePath","sha256","size",
                "sourceUri","sourceSha256","origin"))
            val path=item.getValue("imagePath").jsonPrimitive.content
            val digest=item.getValue("sha256").jsonPrimitive.content
            require(hash.matches(digest) && hash.matches(item.getValue("sourceSha256").jsonPrimitive.content) &&
                item.getValue("size").jsonPrimitive.long>0 && installed.put(path,digest)==null)
        }
        require(pins.keys==QualificationClientImageBuild.toolPaths.keys &&
            pins.all { (name,sha) -> installed[QualificationClientImageBuild.toolPaths.getValue(name)]==sha }) {
            "Final build tool pins must equal reviewed installed-file hashes"
        }
    }
    /** A local OCI build is addressable by its observed canonical-store config ID even
     * when Podman does not publish a RepoDigest. Bind the retained BASE result, tag and
     * export digest before allowing it as IMAGE's offline FROM; never infer a digest ref. */
    private fun localBaseInventory(id:String,root:Path):Pair<ByteArray,AcquiredImage> {
        require(id.matches(Regex("qcb-base-[a-f0-9]{12}")))
        val result=json.decodeFromString<QualificationClientBuildResult>(ReleasePrivateFiles.read(
            root.resolve(id).resolve("verification.result.json"),65536).decodeToString(throwOnInvalidSequence=true))
        require(result.schemaVersion==1 && result.phase=="BASE" && result.buildId==id &&
            result.tag=="localhost/p0v3-qualified-client-base:build-$id" &&
            hash.matches(result.imageId) && result.manifestDigest.matches(Regex("sha256:[a-f0-9]{64}")) &&
            result.localImage=="sha256:${result.imageId}")
        val image=AcquiredImage("qualification-client-base","FIRST_PARTY_LOCAL_QCLIENT_BASE",
            result.tag,result.localImage,result.imageId,emptyList(),result.manifestDigest,"amd64","linux")
        return json.encodeToString(AcquiredInventory(1,"acquired",listOf(image))).encodeToByteArray() to image
    }
    /** Before an independent IMAGE-phase review, produce actual input evidence from
     * the already completed BASE and CURRENT canonical native store. The retained
     * one-use inspect ACK cannot be replayed or replaced by caller-crafted JSON. */
    fun prepareImageInputs(baseBuildId:String,root:Path):QualificationClientPreparedBaseInputs {
        require(root==GenerationRuntime.BASE.resolve("qualification-client-builds"))
        ReleasePrivateFiles.directory(root)
        val (inventory,image)=localBaseInventory(baseBuildId,root)
        val operation=root.resolve(baseBuildId)
        ReleasePrivateFiles.directory(operation)
        require(!Files.exists(operation.resolve("image-parent-inventory.json"),NOFOLLOW_LINKS) &&
            !Files.exists(operation.resolve("image-parent-prepared.json"),NOFOLLOW_LINKS))
        val native=command(operation,"image-parent-inspect",listOf("image","inspect",image.pinnedImage))
        check(native.exitCode==0 && native.output.encodeToByteArray().size in 1..65536)
        val observed=json.parseToJsonElement(native.output).jsonArray.single().jsonObject
        require(observed.getValue("Id").jsonPrimitive.content.removePrefix("sha256:")==image.imageId &&
            observed.getValue("Os").jsonPrimitive.content=="linux" &&
            observed.getValue("Architecture").jsonPrimitive.content=="amd64" &&
            image.reference in observed.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content })
        val inventoryPath=operation.resolve("image-parent-inventory.json")
        ReleasePrivateFiles.save(inventoryPath,inventory)
        val inspectedPath=operation.resolve("image-parent-inspect.stdout")
        require(ReleasePrivateFiles.read(inspectedPath,65536).contentEquals(native.output.encodeToByteArray()))
        val result=QualificationClientPreparedBaseInputs(baseBuildId=baseBuildId,
            inventory=ActivationInput(inventoryPath.toString(),ReleaseLocks.sha256(inventory)),
            inspect=ActivationInput(inspectedPath.toString(),ReleaseLocks.sha256(native.output.encodeToByteArray())))
        ReleasePrivateFiles.save(operation.resolve("image-parent-prepared.json"),
            json.encodeToString(result).encodeToByteArray())
        return result
    }
    private fun reviewedLocalBase(image:AcquiredImage,inspect:String,root:Path,
        request:QualificationClientBuildRequest) {
        require(image.source=="FIRST_PARTY_LOCAL_QCLIENT_BASE" &&
            image.product=="qualification-client-base" &&
            image.pinnedImage=="sha256:${image.imageId}" && image.repoDigests.isEmpty() &&
            image.reference.matches(Regex("localhost/p0v3-qualified-client-base:build-qcb-base-[a-f0-9]{12}")))
        val id=image.reference.removePrefix("localhost/p0v3-qualified-client-base:build-")
        val baseOperation=root.resolve(id)
        val baseRequest=json.decodeFromString<QualificationClientBuildRequest>(ReleasePrivateFiles.read(
            baseOperation.resolve("request.json"),65536).decodeToString(throwOnInvalidSequence=true))
        require(baseRequest.schemaVersion==1 && baseRequest.phase=="BASE" &&
            baseRequest.buildId==id && baseRequest.context==request.assetContext &&
            baseRequest.assetContext==request.assetContext &&
            baseRequest.upstreamInRelease==request.upstreamInRelease &&
            baseRequest.upstreamSources==request.upstreamSources &&
            baseRequest.upstreamOriginalTar==request.upstreamOriginalTar)
        val result=json.decodeFromString<QualificationClientBuildResult>(ReleasePrivateFiles.read(
            baseOperation.resolve("verification.result.json"),65536).decodeToString(throwOnInvalidSequence=true))
        require(result.schemaVersion==1 && result.phase=="BASE" && result.buildId==id &&
            result.tag==image.reference && result.imageId==image.imageId &&
            result.manifestDigest==image.selectedManifestDigest &&
            result.localImage==image.pinnedImage &&
            (result.pinnedImage==null || result.pinnedImage==
                "localhost/p0v3-qualified-client-base@${result.manifestDigest}"))
        val observed=json.parseToJsonElement(inspect).jsonArray.single().jsonObject
        require(observed.getValue("Id").jsonPrimitive.content.removePrefix("sha256:")==result.imageId &&
            image.reference in observed.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content })
    }
    private fun shaFile(path:Path):String {
        require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
            Files.size(path) in 1..(16L*1024*1024*1024))
        val md=MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path,NOFOLLOW_LINKS).use { input ->
            val buffer=ByteArray(1048576)
            while(true) { val n=input.read(buffer); if(n<0) break; md.update(buffer,0,n) }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
    /** Strict OCI tar extraction: only the three regular OCI path families, no
     * symlink, hardlink, PAX extension, traversal, device, or undeclared overlay.
     * Unsupported archive shapes refuse and retain the original successful save ACK.
     */
    private fun unpack(archive:Path,target:Path) {
        ReleasePrivateFiles.directory(target)
        require(Files.isRegularFile(archive,NOFOLLOW_LINKS) && archive.toRealPath()==archive &&
            Files.size(archive) in 1024..(16L*1024*1024*1024) &&
            Files.getFileStore(target).usableSpace >= (10240L*1048576 + Files.size(archive))) {
            "Bounded OCI extraction must retain protected free disk"
        }
        val header=ByteArray(512)
        val allowed=Regex("(?:oci-layout|index\\.json|blobs/sha256/[a-f0-9]{64})")
        var total=0L
        FileChannel.open(archive,READ,NOFOLLOW_LINKS).use { input ->
            while(input.position()<input.size()) {
                val block=ByteBuffer.wrap(header)
                while(block.hasRemaining()) require(input.read(block)>0)
                if(header.all { it==0.toByte() }) {
                    // OCI tar writers commonly pad the two zero blocks to a record
                    // boundary. Permit bounded zero padding, never hidden entries.
                    require(input.size()-input.position()<=1048576 &&
                        (input.size()-input.position())%512==0L)
                    while(input.position()<input.size()) {
                        val tail=ByteBuffer.wrap(header)
                        while(tail.hasRemaining()) require(input.read(tail)>0)
                        require(header.all { it==0.toByte() }) { "Nonzero OCI archive trailer" }
                    }
                    break
                }
                fun field(start:Int,len:Int)=header.copyOfRange(start,start+len).takeWhile { it!=0.toByte() }
                    .toByteArray().decodeToString(throwOnInvalidSequence=true)
                val rawName=field(0,100)
                val name=rawName.removePrefix("./")
                val directory=header[156]=='5'.code.toByte()
                require(rawName==name || rawName=="./$name")
                require((if(directory) name in setOf("blobs/","blobs/sha256/")
                    else allowed.matches(name)) &&
                    header[156] in setOf('0'.code.toByte(),'5'.code.toByte()) &&
                    field(257,6)=="ustar" && field(345,155).isEmpty() &&
                    header.copyOfRange(148,156).all { it==0.toByte() || it==32.toByte() || it.toInt() in 48..55 })
                val claimed=field(148,8).trim().toLong(8)
                val checksum=header.indices.sumOf { index ->
                    if(index in 148..155) 32 else header[index].toInt() and 0xff
                }
                require(checksum.toLong()==claimed) { "OCI archive tar header changed" }
                val size=field(124,12).trim().toLong(8)
                require((if(directory) size==0L else size in 1..(16L*1024*1024*1024)) &&
                    total+size<=16L*1024*1024*1024)
                total+=size
                if(directory) {
                    val path=target.resolve(name)
                    if(!Files.exists(path,NOFOLLOW_LINKS)) folder(path.parent,path.fileName.toString())
                    else ReleasePrivateFiles.directory(path)
                    continue
                }
                val file=target.resolve(name)
                require(file.normalize()==file && file.startsWith(target))
                if(name.startsWith("blobs/")) {
                    val blobs=target.resolve("blobs")
                    if(!Files.exists(blobs,NOFOLLOW_LINKS)) folder(target,"blobs")
                    val hashes=blobs.resolve("sha256")
                    if(!Files.exists(hashes,NOFOLLOW_LINKS)) folder(blobs,"sha256")
                }
                ReleasePrivateFiles.directory(file.parent)
                FileChannel.open(file,setOf(CREATE_NEW,WRITE,NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { output ->
                    var remaining=size
                    val buffer=ByteBuffer.allocate(1048576)
                    while(remaining>0) {
                        buffer.clear();buffer.limit(minOf(remaining,buffer.capacity().toLong()).toInt())
                        require(input.read(buffer)>0)
                        buffer.flip(); while(buffer.hasRemaining()) output.write(buffer)
                        remaining-=buffer.limit().toLong()
                    }
                    output.force(true)
                }
                val pad=(512-size%512)%512
                input.position(input.position()+pad)
                ReleasePrivateFiles.sync(file.parent)
            }
        }
        require(Files.isRegularFile(target.resolve("index.json"),NOFOLLOW_LINKS) &&
            Files.isRegularFile(target.resolve("oci-layout"),NOFOLLOW_LINKS))
    }
    private fun observe(root:Path,tag:String,containedReadback:Boolean=false):Triple<String,Path?,Path> {
        val inspect=command(root,"native-inspect",listOf("image","inspect",tag))
        check(inspect.exitCode==0 && inspect.output.toByteArray().size in 1..65536)
        val raw=json.parseToJsonElement(inspect.output).jsonArray.single().jsonObject
        require(tag in raw.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content })
        val archive=root.resolve("image.oci.tar")
        require(!Files.exists(archive,NOFOLLOW_LINKS))
        check(command(root,"oci-save",listOf("save","--format","oci-archive","--output",
            archive.toString(),tag)).exitCode==0)
        floors()
        val unpacked=folder(root,"oci")
        unpack(archive,unpacked)
        // Rootful canonical graph is deliberately not traversable by the owner.
        // The approved IMAGE-only candidate verifies all installed bytes with a
        // bounded native container readback, not an unprivileged host mount walk.
        if(containedReadback) return Triple(inspect.output,null,unpacked)
        val mounted=command(root,"image-mount",listOf("image","mount",tag))
        check(mounted.exitCode==0)
        val mount=Path.of(mounted.output.trim())
        require(mount.isAbsolute && mount.normalize()==mount && mount.toRealPath()==mount &&
            Files.isDirectory(mount,NOFOLLOW_LINKS) && mount.startsWith(Path.of(RuntimeStore.CANONICAL_V2.graph)))
        return Triple(inspect.output,mount,unpacked)
    }
    private fun baseReadback(plan:QualificationClientBasePlan,inspect:String,mount:Path?,oci:Path,
        operation:Path):QualificationClientBuildResult {
        val native=json.parseToJsonElement(inspect).jsonArray.single().jsonObject
        val id=native.getValue("Id").jsonPrimitive.content.removePrefix("sha256:")
        val layout=json.parseToJsonElement(ReleasePrivateFiles.read(oci.resolve("oci-layout"),4096)
            .decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(layout.getValue("imageLayoutVersion").jsonPrimitive.content=="1.0.0")
        val index=json.parseToJsonElement(ReleasePrivateFiles.read(oci.resolve("index.json"),1048576)
            .decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(index.getValue("schemaVersion").jsonPrimitive.int==2)
        val descriptor=index.getValue("manifests").jsonArray.single().jsonObject
        val digest=descriptor.getValue("digest").jsonPrimitive.content
        require(hash.matches(id) && id!=plan.jdk.imageId && digest.matches(Regex("sha256:[a-f0-9]{64}")))
        val manifest=oci.resolve("blobs/sha256/${digest.removePrefix("sha256:")}")
        require(shaFile(manifest)==digest.removePrefix("sha256:") &&
            descriptor.getValue("size").jsonPrimitive.long==Files.size(manifest))
        val selected=json.parseToJsonElement(Files.readString(manifest)).jsonObject
        require(selected.getValue("schemaVersion").jsonPrimitive.int==2 &&
            selected.getValue("mediaType").jsonPrimitive.content=="application/vnd.oci.image.manifest.v1+json")
        val config=selected.getValue("config").jsonObject
        require(config.getValue("digest").jsonPrimitive.content=="sha256:$id" &&
            config.getValue("size").jsonPrimitive.long==Files.size(oci.resolve("blobs/sha256/$id")) &&
            shaFile(oci.resolve("blobs/sha256/$id"))==id &&
            native.getValue("Os").jsonPrimitive.content=="linux" &&
            native.getValue("Architecture").jsonPrimitive.content=="amd64")
        val baseConfig=json.parseToJsonElement(Files.readString(oci.resolve("blobs/sha256/$id"))).jsonObject
        require(baseConfig.getValue("os").jsonPrimitive.content=="linux" &&
            baseConfig.getValue("architecture").jsonPrimitive.content=="amd64" &&
            baseConfig.getValue("config").jsonObject.getValue("User").jsonPrimitive.content=="1000:1000" &&
            native.getValue("Config").jsonObject.getValue("User").jsonPrimitive.content=="1000:1000")
        val layers=selected.getValue("layers").jsonArray
        require(layers.isNotEmpty() && layers.size<=256 && layers.all { row ->
            val layer=row.jsonObject
            val layerDigest=layer.getValue("digest").jsonPrimitive.content
            layerDigest.matches(Regex("sha256:[a-f0-9]{64}")) &&
                layer.getValue("mediaType").jsonPrimitive.content in setOf(
                    "application/vnd.oci.image.layer.v1.tar",
                    "application/vnd.oci.image.layer.v1.tar+gzip",
                    "application/vnd.oci.image.layer.v1.tar+zstd") &&
                oci.resolve("blobs/sha256/${layerDigest.removePrefix("sha256:")}").let { file ->
                    layer.getValue("size").jsonPrimitive.long==Files.size(file) &&
                        shaFile(file)==layerDigest.removePrefix("sha256:")
                }
        })
        val rows=json.parseToJsonElement(stagedManifest(plan.context)
            .decodeToString(throwOnInvalidSequence=true)).jsonObject
            .getValue("assets").jsonArray
        if(plan.recipeSha256==QualificationImageOnlyDerivedReview.RECIPE) {
            require(mount==null && rows.size==3074 &&
                plan.manifestSha256==QualificationImageOnlyDerivedReview.MANIFEST)
            val probe="""import hashlib,json,os,pathlib,stat
p=pathlib.Path('/opt/p0v3/base-source-manifest.json')
raw=p.read_bytes();rows=json.loads(raw)['assets'];bad=[]
for item in rows:
 f=pathlib.Path(item['imagePath']);info=f.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_size!=item['size']:
  bad.append(item['imagePath']);continue
 h=hashlib.sha256()
 with f.open('rb') as source:
  while data:=source.read(1048576):h.update(data)
 if h.hexdigest()!=item['sha256']:bad.append(item['imagePath'])
print(json.dumps({'uid':os.getuid(),'manifestSha256':hashlib.sha256(raw).hexdigest(),
 'expectedRows':len(rows),'rowsVerified':len(rows)-len(bad),'mismatches':bad[:5]},sort_keys=True))
if bad:raise SystemExit(1)
"""
            val native=command(operation,"image-contained-byte-readback",listOf("run","--rm",
                "--network","none","--read-only","--user","0:0","--entrypoint",
                "/usr/bin/python3","sha256:$id","-c",probe))
            check(native.exitCode==0 && native.output.length in 1..4096)
            val measured=json.parseToJsonElement(native.output).jsonObject
            require(measured.keys==setOf("uid","manifestSha256","expectedRows","rowsVerified","mismatches") &&
                measured.getValue("uid").jsonPrimitive.int==0 &&
                measured.getValue("manifestSha256").jsonPrimitive.content==plan.manifestSha256 &&
                measured.getValue("expectedRows").jsonPrimitive.int==rows.size &&
                measured.getValue("rowsVerified").jsonPrimitive.int==rows.size &&
                measured.getValue("mismatches").jsonArray.isEmpty())
        } else {
            val mounted=requireNotNull(mount)
            for(row in rows) {
                val item=row.jsonObject
                val path=mounted.resolve(item.getValue("imagePath").jsonPrimitive.content.removePrefix("/"))
                require(path.normalize()==path && path.startsWith(mounted) &&
                    shaFile(path)==item.getValue("sha256").jsonPrimitive.content)
            }
        }
        val exact="localhost/p0v3-qualified-client-base@$digest"
        val refs=native["RepoDigests"]?.let { if(it is JsonNull) emptyList() else
            it.jsonArray.map { ref -> ref.jsonPrimitive.content } } ?: emptyList()
        // The canonical store may advertise its own native manifest digest, while
        // `podman save --format oci-archive` exports a different, independently
        // hashed manifest. Neither digest may be silently substituted for the other.
        val nativeDigest=native["Digest"]?.jsonPrimitive?.contentOrNull
        require(refs.all { ref -> ref==exact || nativeDigest?.let { observed ->
            observed.matches(Regex("sha256:[a-f0-9]{64}")) &&
                ref=="localhost/p0v3-qualified-client-base@$observed" }==true })
        return QualificationClientBuildResult(phase="BASE",buildId=plan.buildId,tag=plan.tag,
            imageId=id,manifestDigest=digest,pinnedImage=exact.takeIf { it in refs },
            localImage="sha256:$id")
    }
    /** Isolated byte proof, not the launcher or a case. Use only the config ID already
     * verified against the export. No bind mounts, host graph traversal or escalated UID. */
    internal fun finalReadback(operation:Path,plan:QualificationClientImagePlan,inspect:String,
        oci:Path,assetContext:Path,manifestSha:String):QualificationClientImageReadback {
        val verified=QualificationClientImageBuild.verifyExport(plan,inspect,oci)
        val manifest=stagedManifest(assetContext)
        require(hash.matches(manifestSha) && ReleaseLocks.sha256(manifest)==manifestSha)
        val rows=json.parseToJsonElement(manifest.decodeToString(throwOnInvalidSequence=true))
            .jsonObject.getValue("assets").jsonArray.size
        require(rows in QualificationClientImageBuild.toolPaths.size..200000)
        val response=command(operation,"image-contained-byte-readback",
            finalReadbackArgv(plan.buildId,verified.imageId,manifestSha,rows))
        return verified.copy(toolSha256=verifyFinalProbe(response,plan.toolPins,manifestSha,rows))
    }
    companion object {
    private val probeHash=Regex("[a-f0-9]{64}")
    internal fun finalReadbackArgv(buildId:String,id:String,manifestSha:String,rows:Int):List<String> {
        require(buildId.matches(Regex("qcb-[a-f0-9]{12}")) && probeHash.matches(id) &&
            probeHash.matches(manifestSha) && rows in QualificationClientImageBuild.toolPaths.size..200000)
        val paths=Json.encodeToString<Map<String,String>>(QualificationClientImageBuild.toolPaths.toSortedMap())
        val probe="""import hashlib,json,os,pathlib,stat,sys
want,n,paths=sys.argv[1:];paths=json.loads(paths)
def measure(path,size=None):
 p=pathlib.Path(path); st=p.lstat()
 if not stat.S_ISREG(st.st_mode) or p.resolve(strict=True)!=p or not 0<st.st_size<=17179869184 or size is not None and size!=st.st_size:
  raise SystemExit(1)
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
p=pathlib.Path('/opt/p0v3/base-source-manifest.json')
with p.open('rb') as f:raw=f.read(4194305)
m=hashlib.sha256(raw).hexdigest()
if len(raw)>4194304 or m!=want:raise SystemExit(1)
rows=json.loads(raw)['assets']; measured={}
if len(rows)!=int(n):raise SystemExit(1)
for row in rows:
 path=row['imagePath']
 if path in measured:raise SystemExit(1)
 digest=measure(path,row['size'])
 if digest!=row['sha256']:raise SystemExit(1)
 measured[path]=digest
entry='${QualificationClientImageBuild.INSTALLED_ENTRY}'
if pathlib.Path(entry).lstat().st_uid!=1000:raise SystemExit(1)
print(json.dumps({'uid':os.getuid(),'gid':os.getgid(),'manifestSha256':m,'rowsVerified':len(measured),
 'entrySha256':measure(entry),'toolSha256':{k:measured[v] for k,v in paths.items()}},sort_keys=True))
"""
        return listOf("run","--rm","--name","$buildId-readback","--pull=never","--network=none",
            "--read-only","--read-only-tmpfs=false","--image-volume=ignore","--cap-drop=ALL",
            "--security-opt=no-new-privileges","--pids-limit=32","--memory=256m","--user","1000:1000",
            "--entrypoint","/usr/bin/python3","sha256:$id","-I","-B","-c",probe,manifestSha,
            rows.toString(),paths)
    }
    internal fun verifyFinalProbe(response:RuntimeCommandResult,pins:Map<String,String>,
        manifestSha:String,rows:Int):Map<String,String> {
        check(response.exitCode==0 && response.output.encodeToByteArray().size in 1..4096)
        require(pins.keys==QualificationClientImageBuild.toolPaths.keys && pins.values.all(probeHash::matches))
        val measured=Json.parseToJsonElement(response.output).jsonObject
        require(measured.keys==setOf("uid","gid","manifestSha256","rowsVerified","entrySha256","toolSha256") &&
            measured.getValue("uid").jsonPrimitive.int==1000 &&
            measured.getValue("gid").jsonPrimitive.int==1000 &&
            measured.getValue("manifestSha256").jsonPrimitive.content==manifestSha &&
            measured.getValue("rowsVerified").jsonPrimitive.int==rows &&
            measured.getValue("entrySha256").jsonPrimitive.content==QualificationClientImageBuild.ENTRY_SHA256)
        val actual=measured.getValue("toolSha256").jsonObject.mapValues { it.value.jsonPrimitive.content }
        require(actual==pins) { "Contained final tool bytes differ from independently reviewed pins" }
        return actual
    }
    }
    /** Reinspect the actual content-addressed local image after OCI verification.
     * RepoDigests are OPTIONAL: local image ID is a real native reference, while the
     * separately verified OCI manifest digest is not advertised as a pullable ref. */
    private fun localReadback(operation:Path,result:QualificationClientBuildResult) {
        require(result.localImage=="sha256:${result.imageId}" &&
            result.manifestDigest.matches(Regex("sha256:[a-f0-9]{64}")))
        val response=command(operation,"local-image-inspect",listOf("image","inspect",result.localImage))
        check(response.exitCode==0 && response.output.encodeToByteArray().size in 1..65536)
        val row=json.parseToJsonElement(response.output).jsonArray.single().jsonObject
        val observed=row["Digest"]?.jsonPrimitive?.contentOrNull
        require(row.getValue("Id").jsonPrimitive.content.removePrefix("sha256:")==result.imageId &&
            row.getValue("Os").jsonPrimitive.content=="linux" &&
            row.getValue("Architecture").jsonPrimitive.content=="amd64" &&
            result.tag in row.getValue("RepoTags").jsonArray.map { it.jsonPrimitive.content } &&
            (observed==null || observed.isEmpty() ||
                observed.matches(Regex("sha256:[a-f0-9]{64}"))))
        val refs=row["RepoDigests"]?.let { if(it is JsonNull) emptyList() else
            it.jsonArray.map { ref -> ref.jsonPrimitive.content } } ?: emptyList()
        require(result.pinnedImage==null || result.pinnedImage in refs)
        if(result.phase=="IMAGE") {
            val tagged=json.parseToJsonElement(ReleasePrivateFiles.read(operation.resolve("native-inspect.stdout"),
                65536).decodeToString(throwOnInvalidSequence=true)).jsonArray.single().jsonObject
            require(listOf("Digest","RepoDigests","Config","RootFS").all { row[it]==tagged[it] }) {
                "Final native config-ID observation differs from tagged export source"
            }
        }
    }
    /** Called only inside GenerationRuntime's held q07 + RSS/generation lock, and only
     * after independent root review and source materialization. An absent RepoDigest
     * remains null, but the independently checked local image ID is usable offline.
     */
    fun execute(request:QualificationClientBuildRequest,root:Path):QualificationClientBuildResult {
        require(request.schemaVersion==1 && request.phase in setOf("BASE","IMAGE") &&
            request.buildId.matches(if(request.phase=="BASE") Regex("qcb-base-[a-f0-9]{12}")
                else Regex("qcb-[a-f0-9]{12}")) &&
            root==GenerationRuntime.BASE.resolve("qualification-client-builds") &&
            request.context.startsWith("/mnt/media/p0-v3/"))
        val context=Path.of(request.context)
        val assetContext=Path.of(request.assetContext)
        require(context.isAbsolute && context.normalize()==context &&
            assetContext.isAbsolute && assetContext.normalize()==assetContext &&
            assetContext.toRealPath()==assetContext &&
            request.assetContext.startsWith("/mnt/media/p0-v3/") &&
            (if(request.phase=="BASE") context==assetContext && context.toRealPath()==context
                else context==root.resolve(request.buildId).resolve("context") &&
                    !Files.exists(context,NOFOLLOW_LINKS)))
        require(request.inputInventory!=null && request.inputInspect!=null &&
            (request.phase=="BASE" && request.baseBuildId==null ||
                request.phase=="IMAGE" &&
                    request.baseBuildId?.matches(Regex("qcb-base-[a-f0-9]{12}"))==true))
        val lineage=if(request.phase=="IMAGE") QualificationPrerequisites.finalImageLineage(request) else null
        ReleasePrivateFiles.directory(root)
        val operation=folder(root,request.buildId)
        ReleasePrivateFiles.save(operation.resolve("request.json"),json.encodeToString(request).encodeToByteArray())
        try {
            if(request.phase=="IMAGE") require(finalContext(operation)==context)
            val inventory:ByteArray
            val selected:AcquiredInventory
            val inspected:String
            if(request.phase=="BASE") {
                inventory=pinned(requireNotNull(request.inputInventory))
                selected=json.decodeFromString(inventory.decodeToString(throwOnInvalidSequence=true))
                require(selected.images.size==1)
                val expected=pinned(requireNotNull(request.inputInspect),65536)
                val fresh=command(operation,"source-inspect",listOf("image","inspect",
                    selected.images.single().pinnedImage))
                check(fresh.exitCode==0 && fresh.output.encodeToByteArray().contentEquals(expected))
                inspected=fresh.output
            } else {
                val baseId=requireNotNull(request.baseBuildId)
                val (derived,image)=localBaseInventory(baseId,root)
                val baseOperation=root.resolve(baseId)
                val prepared=json.decodeFromString<QualificationClientPreparedBaseInputs>(ReleasePrivateFiles.read(
                    baseOperation.resolve("image-parent-prepared.json"),65536).decodeToString(throwOnInvalidSequence=true))
                require(prepared.schemaVersion==1 && prepared.baseBuildId==baseId &&
                    prepared.inventory==request.inputInventory && prepared.inspect==request.inputInspect &&
                    request.inputInventory.path==baseOperation.resolve("image-parent-inventory.json").toString() &&
                    request.inputInspect.path==baseOperation.resolve("image-parent-inspect.stdout").toString())
                inventory=pinned(requireNotNull(request.inputInventory),65536)
                require(inventory.contentEquals(derived))
                selected=json.decodeFromString(derived.decodeToString(throwOnInvalidSequence=true))
                val expected=pinned(requireNotNull(request.inputInspect),65536)
                val fresh=command(operation,"source-inspect",listOf("image","inspect",image.pinnedImage))
                check(fresh.exitCode==0 && fresh.output.encodeToByteArray().contentEquals(expected))
                inspected=fresh.output
                reviewedLocalBase(image,inspected,root,request)
            }
            val review=reviewed(request,assetContext,inventory,inspected)
            require(lineage==null || lineage.review==review)
            val result=if(request.phase=="BASE") {
                val plan=QualificationClientBaseMaterialization.plan(context,selected,inspected,request.buildId,
                    review.imageOnlyRecipeSha256)
                QualificationClientBaseMaterialization.validate(plan)
                check(command(operation,"base-build",plan.argv).exitCode==0)
                val contained=plan.recipeSha256==QualificationImageOnlyDerivedReview.RECIPE
                val (native,mount,oci)=observe(operation,plan.tag,contained)
                val checked=baseReadback(plan,native,mount,oci,operation)
                if(!contained) check(command(operation,"image-unmount",listOf("image","unmount",plan.tag)).exitCode==0)
                checked
            } else {
                reviewedToolPins(assetContext,request.toolPins)
                val plan=QualificationClientImageBuild.plan(context,selected,inspected,request.toolPins,request.buildId)
                QualificationClientImageBuild.validate(plan)
                check(command(operation,"client-build",plan.argv).exitCode==0)
                val (native,mount,oci)=observe(operation,plan.tag,containedReadback=true)
                check(mount==null)
                val verified=finalReadback(operation,plan,native,oci,assetContext,review.assetManifestSha256)
                QualificationClientBuildResult(phase="IMAGE",buildId=plan.buildId,tag=plan.tag,
                    imageId=verified.imageId,manifestDigest=verified.manifestDigest,
                    pinnedImage=verified.pinnedImage,localImage="sha256:${verified.imageId}")
            }
            localReadback(operation,result)
            ReleasePrivateFiles.save(operation.resolve("verification.result.json"),
                json.encodeToString(result).encodeToByteArray())
            return result
        } catch(failure:Exception) {
            ReleasePrivateFiles.save(operation.resolve("verification.failed.json"),
                json.encodeToString(mapOf("kind" to failure.javaClass.simpleName,
                    "phase" to request.phase)).encodeToByteArray())
            throw failure
        }
    }
}
