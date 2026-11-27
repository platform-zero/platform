package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** One scoped first-party local DERIVED-member signing, not vendor identity,
 * source reproduction, root trust publication or a native-runtime pass. */
@Serializable internal data class QualificationSeafileSignRequest(val schemaVersion:Int=1,
    val id:String,val acquisitionId:String,val selectionSha256:String,
    val lineageSha256:String,val publicPemSha256:String)
internal object QualificationSeafileLocalSigning {
    private val json=Json { encodeDefaults=true;ignoreUnknownKeys=false }
    private const val selectionSha="cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd"
    private const val lineageSha="1dc0f62ac970fe6f9e879f1edd2ade3c04a9ea015a3eae2161f8e9d4500bf99b"
    private const val keySha="a37bc6cca419af9673e1673416d83901438ce09618a91c3c782c7596393db29d"
    private val base=GenerationRuntime.BASE
    private val privateDir=PosixFilePermissions.fromString("rwx------")
    private val privateFile=PosixFilePermissions.fromString("rw-------")
    internal fun validate(request:QualificationSeafileSignRequest) {
        require(request.schemaVersion==1 && request.id.matches(Regex("qsign-[a-f0-9]{12}")) &&
            request.acquisitionId=="qca-40ada7004550" && request.selectionSha256==selectionSha &&
            request.lineageSha256==lineageSha && request.publicPemSha256==keySha)
    }
    private fun privateOriginal(path:Path,owner:Long,max:Long):ByteArray {
        require(path.isAbsolute && path.normalize()==path && Files.isRegularFile(path,NOFOLLOW_LINKS) &&
            path.toRealPath()==path && (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
            (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==privateFile && Files.size(path) in 1..max)
        return Files.readAllBytes(path)
    }
    private fun ownedRoot(path:Path) {
        require(Files.isDirectory(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==privateDir)
    }
    fun sign(requestPath:Path):String {
        require(UnixSystem().uid==0L && requestPath.isAbsolute && requestPath.normalize()==requestPath &&
            requestPath.fileName.toString()=="request.json" &&
            requestPath.parent.parent==base.resolve("qualification-client-signing-proposals"))
        val requestDir=requestPath.parent
        require(Files.isDirectory(requestDir,NOFOLLOW_LINKS) && requestDir.toRealPath()==requestDir &&
            Files.getPosixFilePermissions(requestDir,NOFOLLOW_LINKS)==privateDir)
        val owner=(Files.getAttribute(requestDir,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()
        require(owner in 1..65534)
        val request=json.decodeFromString<QualificationSeafileSignRequest>(
            privateOriginal(requestPath,owner,8192).decodeToString(throwOnInvalidSequence=true))
        validate(request)
        require(requestDir.fileName.toString()==request.id)
        val mem=Files.readAllLines(Path.of("/proc/meminfo")).first { it.startsWith("MemAvailable:") }
            .split(Regex("\\s+"))[1].toLong()/1024
        val disk=Files.getFileStore(base).usableSpace/(1024*1024)
        require(mem>=16384 && disk>=10240)
        val qca=base.resolve("qualification-client-acquisitions").resolve(request.acquisitionId)
        require(qca.toRealPath()==qca && Files.isDirectory(qca,NOFOLLOW_LINKS) &&
            (Files.getAttribute(qca,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner)
        val selectedBytes=privateOriginal(qca.resolve("selection.json"),owner,4194304)
        val resultBytes=privateOriginal(qca.resolve("acquisition.result.json"),owner,65536)
        require(ReleaseLocks.sha256(selectedBytes)==selectionSha)
        val selected=json.decodeFromString<QualificationOfficialSelection>(selectedBytes.decodeToString())
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(resultBytes.decodeToString())
        require(selected.mode=="VERIFIED_ORIGINALS" && selected.contextFiles.isEmpty() &&
            selected.preliminaryDebMembers.size==14 && result.id==request.acquisitionId &&
            result.selectedSha256==selectionSha && !result.materializedContextReady &&
            result.artifacts.size==83)
        val draftPath=base.parent.resolve("image-acquisition-receipts/seafile-unsigned-member-lineage-review-$lineageSha.json")
        val draft=privateOriginal(draftPath,owner,65536)
        require(ReleaseLocks.sha256(draft)==lineageSha)
        val tree=Json.parseToJsonElement(draft.decodeToString()).jsonObject
        require(tree.getValue("signed").jsonPrimitive.content=="false" &&
            tree.getValue("binarySelectionSha256").jsonPrimitive.content==selectionSha &&
            tree.getValue("binaryAcquisitionId").jsonPrimitive.content==request.acquisitionId &&
            tree.getValue("binaryAcquisitionResultSha256").jsonPrimitive.content==ReleaseLocks.sha256(resultBytes))
        val origins=json.decodeFromString<Map<String,QualificationLocalDebMemberProof>>(
            tree.getValue("memberOrigins").toString())
        val selectedMembers=selected.preliminaryDebMembers.associateBy { it.relativeFile }
        require(selectedMembers.size==14 && origins.keys==selectedMembers.keys)
        fun original(id:String):ActivationInput {
            val asset=selected.assets.single { it.id==id }
            require(result.artifacts[id]==asset.expectedSha256)
            return ActivationInput(qca.resolve("$id.original").toString(),asset.expectedSha256)
        }
        val upstream=QualificationSeafileUpstreamSelection(original("seafile-inrelease"),
            original("seafile-sources"),original("seafile-original-tar"))
        val packages=selected.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        val binary=QualificationSeafileBinarySelection(upstream,original("seafile-packages"),
            packages.map { original(it.id) })
        // Existing producer authenticates archive release, dependency proof, each
        // original transfer ACK, exact member extraction command and staged bytes.
        val keyRoot=base.resolve("qualification-client-signer-preparations/"+
            "seafile-first-party-local-7bf15acc69d95d35")
        val pem=privateOriginal(keyRoot.resolve("seafile-first-party-local.public.pem"),owner,4096)
        require(ReleaseLocks.sha256(pem)==keySha &&
            Files.readAllBytes(base.parent.resolve("release-trust/seafile-reviewed-producer-key.sha256"))
                .contentEquals("$keySha\n".encodeToByteArray()))
        val publicText=pem.decodeToString(throwOnInvalidSequence=true)
        require(publicText.startsWith("-----BEGIN PUBLIC KEY-----\n") &&
            publicText.endsWith("-----END PUBLIC KEY-----\n"))
        val publicEncoded=Base64.getMimeDecoder().decode(publicText
            .removePrefix("-----BEGIN PUBLIC KEY-----\n")
            .removeSuffix("\n-----END PUBLIC KEY-----\n"))
        val publicKey=KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(publicEncoded))
        val privatePath=keyRoot.resolve("seafile-first-party-local.private.pem")
        val keyBytes=privateOriginal(privatePath,owner,4096)
        val keyText=keyBytes.decodeToString(throwOnInvalidSequence=true)
        keyBytes.fill(0)
        require(keyText.startsWith("-----BEGIN PRIVATE KEY-----\n") && keyText.endsWith("\n-----END PRIVATE KEY-----\n"))
        val privateEncoded=Base64.getMimeDecoder().decode(keyText
            .removePrefix("-----BEGIN PRIVATE KEY-----\n").removeSuffix("\n-----END PRIVATE KEY-----\n"))
        val privateKey=try { KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(privateEncoded)) }
            finally { privateEncoded.fill(0) }
        val signingRoot=base.resolve("qualification-client-signing")
        if(!Files.exists(signingRoot,NOFOLLOW_LINKS)) Files.createDirectory(signingRoot,
            PosixFilePermissions.asFileAttribute(privateDir))
        ownedRoot(signingRoot)
        val operation=signingRoot.resolve(request.id)
        require(!Files.exists(operation,NOFOLLOW_LINKS))
        Files.createDirectory(operation,PosixFilePermissions.asFileAttribute(privateDir));ownedRoot(operation)
        val stage=operation.resolve("prefix")
        Files.createDirectory(stage,PosixFilePermissions.asFileAttribute(privateDir));ownedRoot(stage)
        val sourcePrefix=qca.resolve("context/assets/qualified-tools/seafile-v9.0.15")
        for((name,row) in selectedMembers.toSortedMap()) {
            val source=sourcePrefix.resolve(name)
            require(Files.isRegularFile(source,NOFOLLOW_LINKS) && source.toRealPath()==source &&
                (Files.getAttribute(source,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
                Files.size(source)==row.installedBytes && ReleaseLocks.sha256(Files.readAllBytes(source))==row.installedSha256)
            val target=stage.resolve(name)
            var parent=stage
            for(part in name.split('/').dropLast(1)) {
                parent=parent.resolve(part)
                if(!Files.exists(parent,NOFOLLOW_LINKS))
                    Files.createDirectory(parent,PosixFilePermissions.asFileAttribute(privateDir))
                ownedRoot(parent)
            }
            ReleasePrivateFiles.save(target,Files.readAllBytes(source))
            Files.setPosixFilePermissions(target,PosixFilePermissions.fromString(
                if(row.installedMode==448) "rwx------" else "rw-------"))
        }
        val signature=QualificationLocalProducerTrust.signVerifiedSourceForOwnedIntent(binary,
            packages.map { it.packageName }.toSet(),stage,origins,privateKey,publicKey)
        require(signature.publicKeyPem.contentEquals(pem) && signature.detachedSignature.size==64)
        ReleasePrivateFiles.save(stage.resolve("signed-producer-closure.json"),signature.closure)
        ReleasePrivateFiles.save(stage.resolve("signed-producer-key.pem"),signature.publicKeyPem)
        ReleasePrivateFiles.save(stage.resolve("signed-producer-closure.sig"),signature.detachedSignature)
        val closureSha=ReleaseLocks.sha256(signature.closure)
        ReleasePrivateFiles.save(operation.resolve("result.json"),json.encodeToString(mapOf(
            "scope" to "FIRST_PARTY_LOCAL_SEAFILE_V9.0.15_ONLY",
            "closureSha256" to closureSha,"publicPemSha256" to keySha,
            "sourceAcquisitionId" to request.acquisitionId,
            "reviewedDerivedPublication" to "false","runtimeQualified" to "false",
            "notVendorIdentity" to "true","sourceToBinaryReproduced" to "false")).encodeToByteArray())
        return closureSha
    }

    /** Exact independently approved signed closure; reopens signed snapshot and
     * all original member receipts BEFORE a CREATE_NEW reviewed root. The only
     * published scope is the existing Seafile FIRST_PARTY_LOCAL member closure. */
    fun publishReviewed():String {
        require(UnixSystem().uid==0L)
        val reviewed="1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd"
        val source=base.resolve("qualification-client-signing/qsign-49e46a41770d/prefix")
        ownedRoot(source)
        val qca=base.resolve("qualification-client-acquisitions/qca-40ada7004550")
        val selection=json.decodeFromString<QualificationOfficialSelection>(
            Files.readString(qca.resolve("selection.json")))
        require(ReleaseLocks.sha256(Files.readAllBytes(qca.resolve("selection.json")))==selectionSha &&
            selection.preliminaryDebMembers.size==14)
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            Files.readString(qca.resolve("acquisition.result.json")))
        require(result.id=="qca-40ada7004550" && result.selectedSha256==selectionSha &&
            result.artifacts.size==83 && !result.materializedContextReady)
        fun original(id:String):ActivationInput {
            val a=selection.assets.single { it.id==id }
            require(result.artifacts[id]==a.expectedSha256)
            return ActivationInput(qca.resolve("$id.original").toString(),a.expectedSha256)
        }
        val binaries=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        require(binaries.size==78)
        val binary=QualificationSeafileBinarySelection(QualificationSeafileUpstreamSelection(
            original("seafile-inrelease"),original("seafile-sources"),original("seafile-original-tar")),
            original("seafile-packages"),binaries.map { original(it.id) })
        val closure=Files.readAllBytes(source.resolve("signed-producer-closure.json"))
        val key=Files.readAllBytes(source.resolve("signed-producer-key.pem"))
        val signature=Files.readAllBytes(source.resolve("signed-producer-closure.sig"))
        require(closure.size==37954 && ReleaseLocks.sha256(closure)==reviewed &&
            ReleaseLocks.sha256(key)==keySha &&
            ReleaseLocks.sha256(signature)==
                "13f06254d06c872232804d7989d979258e1ad8bcc0834707ee42a9d51006b002")
        val evidence=base.parent.resolve("image-acquisition-receipts/"+
            "seafile-derived-closure-proposal-1082c65d41b3a782")
        val review=Files.readAllBytes(evidence.resolve("review.json"))
        require(ReleaseLocks.sha256(review)==
            "a3f7acd63ff554476c49a92bc28963a6112429bdca858bad30e0d891d677d336" &&
            mapOf("signed-producer-closure.json" to closure,"signed-producer-key.pem" to key,
                "signed-producer-closure.sig" to signature).all { (name,data) ->
                Files.readAllBytes(evidence.resolve(name)).contentEquals(data) })
        val verified=QualificationLocalProducerTrust.verifyReviewed(closure,key,signature,
            binary,binaries.map { it.packageName }.toSet(),source)
        require(verified.files.size==14 && verified.memberOrigins.size==14 &&
            verified.producerScope=="FIRST_PARTY_LOCAL" && !verified.sourceToBinaryReproduced &&
            verified.binaryAcquisitionId=="qca-40ada7004550")
        val root=base.parent.resolve("release-trust/seafile-derived-closures")
        val destination=root.resolve(reviewed)
        require(!Files.exists(destination,NOFOLLOW_LINKS))
        if(!Files.exists(root,NOFOLLOW_LINKS)) {
            Files.createDirectory(root,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x")))
            // Root's restrictive umask must not silently make this newly
            // created reviewed parent unreadable to the existing verifier.
            Files.setPosixFilePermissions(root,PosixFilePermissions.fromString("rwxr-xr-x"))
        }
        require(root.toRealPath()==root && Files.isDirectory(root,NOFOLLOW_LINKS) &&
            (Files.getAttribute(root,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(root,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwxr-xr-x"))
        Files.createDirectory(destination,PosixFilePermissions.asFileAttribute(privateDir))
        val names=(verified.files.keys+listOf("signed-producer-closure.json",
            "signed-producer-key.pem","signed-producer-closure.sig")).sorted()
        require(names.size==17)
        for(name in names) {
            var parent=destination
            for(part in name.split('/').dropLast(1)) {
                parent=parent.resolve(part)
                if(!Files.exists(parent,NOFOLLOW_LINKS))
                    Files.createDirectory(parent,PosixFilePermissions.asFileAttribute(privateDir))
                ownedRoot(parent)
            }
            val target=destination.resolve(name)
            ReleasePrivateFiles.save(target,Files.readAllBytes(source.resolve(name)))
            if(name in setOf("app/seaf-cli","bin/seaf-daemon"))
                Files.setPosixFilePermissions(target,PosixFilePermissions.fromString("rwx------"))
        }
        val reopened=QualificationLocalProducerTrust.reviewedDerivedFiles(destination.toString(),
            reviewed,binary,binaries.map { it.packageName }.toSet())
        require(reopened.size==17 && reopened["signed-producer-closure.json"]==reviewed)
        return reviewed
    }
}
