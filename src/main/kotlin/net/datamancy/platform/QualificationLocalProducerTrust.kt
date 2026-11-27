package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.long

/** Signature is FIRST-PARTY LOCAL provenance for actual derived files, NEVER a
 * Haiwen signature, a reproducible-source-build proof or independent custody.
 * The genuine Debian signed ORIGINAL archive is a separately checked input. */
@Serializable internal data class QualificationLocalDebMemberProof(
    val packageName:String,val packageVersion:String,val packageArchitecture:String,
    val debSha256:String,val debBytes:Long,val archiveMember:String,
    val memberSha256:String,val memberBytes:Long,
    val installedSha256:String,val installedBytes:Long,
    val originalTransferAckSha256:String,val memberExtractionAckSha256:String)
@Serializable internal data class QualificationLocalSeafileClosure(val schemaVersion:Int=2,
    val upstream:String="haiwen/seafile", val version:String="v9.0.15",
    val producerScope:String="FIRST_PARTY_LOCAL",
    val sourceToBinaryReproduced:Boolean=false,
    val upstreamEvidence:QualificationSeafileUpstreamProof,
    val signedBinaryEvidence:QualificationSeafileSignedBinaryProof,
    val binaryAcquisitionId:String,val binarySelectionSha256:String,
    val binaryAcquisitionResultSha256:String,
    val memberOrigins:Map<String,QualificationLocalDebMemberProof>,
    val files:Map<String,String>)
internal data class QualificationLocalSeafileSignature(val closure:ByteArray,
    val publicKeyPem:ByteArray,val detachedSignature:ByteArray)

internal object QualificationLocalProducerTrust {
    private val json=Json { encodeDefaults=true; ignoreUnknownKeys=false }
    private val hex=Regex("[a-f0-9]{64}")
    private val trust=Path.of("/mnt/media/p0-v3/release-trust/seafile-reviewed-producer-key.sha256")
    private val reviewedDerived=Path.of("/mnt/media/p0-v3/release-trust/seafile-derived-closures")
    private val required=setOf("app/seaf-cli","bin/seaf-daemon","python/seafile/__init__.py",
        "python/seafile/rpcclient.py","python/pysearpc/__init__.py")
    private val allowed=Regex("(?:app|bin|lib|python)/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*")
    private fun allowedName(name:String)=allowed.matches(name) &&
        name.split('/').none { it=="." || it==".." }
    private fun fileHash(path:Path):String {
        val md=MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path,NOFOLLOW_LINKS).use { input ->
            val buffer=ByteArray(65536)
            while(true) { val n=input.read(buffer); if(n<0) break; md.update(buffer,0,n) }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
    private fun elfAmd64(path:Path) {
        val header=ByteArray(64)
        Files.newInputStream(path,NOFOLLOW_LINKS).use { input ->
            require(input.readNBytes(header,0,header.size)==header.size)
        }
        require(header.copyOfRange(0,4).contentEquals(byteArrayOf(0x7f,0x45,0x4c,0x46)) &&
            header[4]==2.toByte() && header[5]==1.toByte() && header[6]==1.toByte() &&
            header[16].toInt() in 2..3 && header[17]==0.toByte() &&
            header[18]==62.toByte() && header[19]==0.toByte()) {
            "Derived Seafile native file is not an amd64 ELF executable or shared object"
        }
    }
    /** Verify staged ELF architecture, Python source and the complete listed file
     * prefix. This is local file custody, NOT source-to-binary reproducibility or
     * proof that dynamic dependencies absent from this prefix exist in the image. */
    fun files(root:Path):Map<String,String> {
        require(root.isAbsolute && root.normalize()==root)
        ReleasePrivateFiles.directory(root)
        val entries=Files.walk(root).use { it.limit(1025).toList() }
        require(entries.size in 6..1024 && entries.first()==root)
        val selected=linkedMapOf<String,String>()
        var aggregate=0L
        var libraries=0
        for(path in entries.drop(1)) {
            require(path.startsWith(root) && !Files.isSymbolicLink(path) && path.toRealPath()==path &&
                (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==UnixSystem().uid &&
                Files.getPosixFilePermissions(path,NOFOLLOW_LINKS).none {
                    it.name in setOf("GROUP_WRITE","OTHERS_WRITE") })
            if(Files.isDirectory(path,NOFOLLOW_LINKS)) continue
            require(Files.isRegularFile(path,NOFOLLOW_LINKS) &&
                (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L)
            val name=root.relativize(path).toString()
            if(name in setOf("signed-producer-closure.json","signed-producer-key.pem",
                    "signed-producer-closure.sig")) {
                require(Files.size(path) in 1L..1048576L)
                continue
            }
            require(allowedName(name) && Files.size(path) in 1L..268435456L)
            when {
                name=="bin/seaf-daemon" -> elfAmd64(path)
                name=="app/seaf-cli" -> {
                    val prefix=ByteArray(32)
                    Files.newInputStream(path,NOFOLLOW_LINKS).use { input -> input.readNBytes(prefix,0,prefix.size) }
                    require(prefix.decodeToString().startsWith("#!/usr/bin/python3") ||
                        prefix.decodeToString().startsWith("#! /usr/bin/python3") ||
                        prefix.decodeToString().startsWith("#!/usr/bin/env python3"))
                }
                name.endsWith(".so") || name.contains(Regex("\\.so\\.[0-9]")) -> {
                    elfAmd64(path)
                    if(name.startsWith("lib/")) libraries++
                }
                name.startsWith("python/") && name.endsWith(".py") -> {
                    require(Files.size(path)<=4194304)
                    val text=Files.readAllBytes(path).decodeToString(throwOnInvalidSequence=true)
                    require('\u0000' !in text)
                }
            }
            aggregate=Math.addExact(aggregate,Files.size(path))
            require(aggregate<=1073741824L)
            selected[name]=fileHash(path)
        }
        require(selected.size in 6..512 && selected.keys.containsAll(required) && libraries>0 &&
            selected.keys.any { it.startsWith("python/") } &&
            selected.keys.none { it.startsWith("signed-producer-") }) {
            "Incomplete local Seafile native, ELF or Python file closure"
        }
        return selected.toSortedMap()
    }
    fun unsigned(upstream:QualificationSeafileUpstreamProof,
        signedBinaryEvidence:QualificationSeafileSignedBinaryProof,
        memberOrigins:Map<String,QualificationLocalDebMemberProof>,
        files:Map<String,String>,binaryAcquisitionId:String,
        binarySelectionSha256:String,binaryAcquisitionResultSha256:String):ByteArray {
        require(upstream.schemaVersion==1 && upstream.scope=="DEBIAN_ARCHIVE_SIGNED_SOURCE_NOT_VENDOR_SIGNED" &&
            upstream.upstream=="haiwen/seafile" && upstream.version=="v9.0.15" &&
            upstream.distribution=="sid" && upstream.sourcePackage=="seafile" &&
            listOf(upstream.inReleaseSha256,upstream.authenticatedReleaseSha256,
                upstream.sourcesSha256,upstream.originalTarSha256,upstream.archiveKeyringSha256).all(hex::matches) &&
            upstream.originalTarBytes in 1L..(1024L*1024*1024) &&
            files.size in 6..512 && files.keys.containsAll(required) &&
            files.keys.all(::allowedName) && files.values.all(hex::matches))
        require(binaryAcquisitionId.matches(Regex("qca-[a-f0-9]{12}")) &&
            hex.matches(binarySelectionSha256) && hex.matches(binaryAcquisitionResultSha256))
        validateMembers(upstream,signedBinaryEvidence,memberOrigins,files)
        return json.encodeToString(QualificationLocalSeafileClosure(
            upstreamEvidence=upstream,signedBinaryEvidence=signedBinaryEvidence,
            binaryAcquisitionId=binaryAcquisitionId,binarySelectionSha256=binarySelectionSha256,
            binaryAcquisitionResultSha256=binaryAcquisitionResultSha256,
            memberOrigins=memberOrigins.toSortedMap(),files=files.toSortedMap())).encodeToByteArray()
    }
    /** Pure structural check. Authentication of every package ORIGINAL and every
     * retained transfer/extraction ACK additionally occurs at the root producer. */
    internal fun validateMembers(upstream:QualificationSeafileUpstreamProof,
        binary:QualificationSeafileSignedBinaryProof,
        origins:Map<String,QualificationLocalDebMemberProof>,files:Map<String,String>) {
        require(binary.schemaVersion==1 && binary.scope=="DEBIAN_ARCHIVE_SIGNED_BINARY_NOT_VENDOR_SIGNED" &&
            !binary.sourceToBinaryReproduced && binary.originalSource==upstream &&
            hex.matches(binary.signedPackagesGzSha256) && hex.matches(binary.historicalDispositionSha256) &&
            binary.packages.size in 4..240 && binary.packages.map { it.packageName }.distinct().size==binary.packages.size &&
            binary.packages.map { it.packageName }.containsAll(setOf("seafile-cli","seafile-daemon",
                "python3-seafile","libseafile0t64","python3-searpc")) &&
            origins.keys==files.keys && origins.keys.size==origins.size &&
            origins.keys.all(::allowedName))
        val rows=binary.packages.associateBy { it.packageName }
        val members=HashSet<Pair<String,String>>()
        origins.forEach { (path, proof) ->
            val row=requireNotNull(rows[proof.packageName])
            require(row.version==proof.packageVersion && row.architecture==proof.packageArchitecture &&
                row.archiveSha256==proof.debSha256 && row.archiveBytes==proof.debBytes &&
                proof.installedSha256==files.getValue(path) && proof.installedSha256==proof.memberSha256 &&
                proof.installedBytes==proof.memberBytes && proof.installedBytes in 1..268435456 &&
                listOf(proof.originalTransferAckSha256,proof.memberExtractionAckSha256).all(hex::matches) &&
                proof.archiveMember.startsWith("usr/") && proof.archiveMember.length in 5..512 &&
                proof.archiveMember.split('/').none { it.isEmpty() || it=="." || it==".." } &&
                members.add(proof.packageName to proof.archiveMember)) {
                "Derived Seafile file lacks unique authenticated Debian member provenance"
            }
        }
    }
    /** The root owner must first retain a one-use intent and independently review
     * the local signer fingerprint; no generated key, vendor signature or source
     * reproducibility is inferred by this producer. */
    fun signVerifiedSourceForOwnedIntent(binarySelection:QualificationSeafileBinarySelection,
        names:Set<String>,stagedTools:Path,memberOrigins:Map<String,QualificationLocalDebMemberProof>,
        privateKey:PrivateKey,publicKey:PublicKey):QualificationLocalSeafileSignature {
        require(UnixSystem().uid==0L)
        val binary=QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(binarySelection,names)
        val actual=files(stagedTools)
        val (id,selectionSha,resultSha)=verifyMemberReceipts(binarySelection,memberOrigins,actual,stagedTools)
        val encoded=Base64.getEncoder().encodeToString(publicKey.encoded)
        val pem=("-----BEGIN PUBLIC KEY-----\n"+encoded.chunked(64).joinToString("\n")+
            "\n-----END PUBLIC KEY-----\n").encodeToByteArray()
        // Independent root enrollment MUST precede even a local signature attempt.
        reviewedKey(pem)
        val signed=signForOwnedIntent(unsigned(binary.originalSource,binary,memberOrigins,actual,
            id,selectionSha,resultSha),privateKey,publicKey)
        require(signed.publicKeyPem.contentEquals(pem))
        return signed
    }
    /** Cryptographic primitive only: the owner must first retain a CREATE_NEW
     * one-use intent and reviewed upstream/build receipts under its generation
     * lock. No key is minted, persisted, published or approved by this method. */
    internal fun signForOwnedIntent(bytes:ByteArray,privateKey:PrivateKey,publicKey:PublicKey):
        QualificationLocalSeafileSignature {
        require(bytes.size in 1..1048576 && bytes.contentEquals(canonical(bytes)))
        val signature=Signature.getInstance("Ed25519").apply { initSign(privateKey); update(bytes) }.sign()
        val encoded=Base64.getEncoder().encodeToString(publicKey.encoded)
        val pem=("-----BEGIN PUBLIC KEY-----\n"+encoded.chunked(64).joinToString("\n")+
            "\n-----END PUBLIC KEY-----\n").encodeToByteArray()
        require(signature.size==64 && verifySignature(bytes,pem,signature))
        return QualificationLocalSeafileSignature(bytes,pem,signature)
    }
    /** Tests may generate an IN-MEMORY fixture only; not an enrolled producer. */
    internal fun fixtureKeyPair()=KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    private fun canonical(raw:ByteArray):ByteArray {
        require(raw.size in 1..1048576)
        val text=raw.decodeToString(throwOnInvalidSequence=true)
        val body=json.decodeFromString<QualificationLocalSeafileClosure>(text)
        require(body.schemaVersion==2 && body.upstream=="haiwen/seafile" && body.version=="v9.0.15" &&
            body.producerScope=="FIRST_PARTY_LOCAL" && !body.sourceToBinaryReproduced &&
            body.files.keys.toList()==body.files.keys.sorted() &&
            body.memberOrigins.keys.toList()==body.memberOrigins.keys.sorted() &&
            unsigned(body.upstreamEvidence,body.signedBinaryEvidence,
                body.memberOrigins,body.files,body.binaryAcquisitionId,
                body.binarySelectionSha256,body.binaryAcquisitionResultSha256).contentEquals(raw) &&
            json.encodeToString(body)==text) { "Foreign first-party producer scope or noncanonical receipt" }
        return raw
    }
    internal fun verifySignature(bytes:ByteArray,pem:ByteArray,signature:ByteArray):Boolean {
        val text=pem.decodeToString(throwOnInvalidSequence=true)
        require(text.startsWith("-----BEGIN PUBLIC KEY-----\n") &&
            text.endsWith("-----END PUBLIC KEY-----\n"))
        val body=text.removePrefix("-----BEGIN PUBLIC KEY-----\n")
            .removeSuffix("\n-----END PUBLIC KEY-----\n")
        require(body.replace("\n","").matches(Regex("[A-Za-z0-9+/=]{40,512}")))
        val key=KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(
            Base64.getDecoder().decode(body.replace("\n",""))))
        return signature.size==64 && Signature.getInstance("Ed25519").let {
            it.initVerify(key);it.update(bytes);it.verify(signature)
        }
    }
    /** Acquisition's actual first-party source path: root-reviewed directory and
     * signer, same authenticated ORIGINAL tar, and every signed derived byte. The
     * returned paths are relative to the reviewed root, not fabricated archive
     * members; source-manifest must label them first-party-derived. */
    fun reviewedDerivedFiles(directory:String,signedClosureSha256:String,
        binarySelection:QualificationSeafileBinarySelection,names:Set<String>):Map<String,String> {
        require(hex.matches(signedClosureSha256))
        val root=Path.of(directory)
        require(root.isAbsolute && root.normalize()==root && root.parent==reviewedDerived &&
            root.fileName.toString()==signedClosureSha256 &&
            reviewedDerived.toRealPath()==reviewedDerived &&
            Files.isDirectory(reviewedDerived,NOFOLLOW_LINKS) &&
            (Files.getAttribute(reviewedDerived,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(reviewedDerived,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwxr-xr-x") &&
            root.toRealPath()==root && Files.isDirectory(root,NOFOLLOW_LINKS) &&
            (Files.getAttribute(root,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(root,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwx------"))
        fun signed(name:String,maximum:Int):ByteArray {
            val file=root.resolve(name)
            require(Files.isRegularFile(file,NOFOLLOW_LINKS) && file.toRealPath()==file &&
                (Files.getAttribute(file,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                (Files.getAttribute(file,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.size(file) in 1..maximum)
            return Files.readAllBytes(file)
        }
        val closure=signed("signed-producer-closure.json",1048576)
        require(ReleaseLocks.sha256(closure)==signedClosureSha256)
        val pem=signed("signed-producer-key.pem",4096)
        val signature=signed("signed-producer-closure.sig",4096)
        val verified=verifyReviewedAsSubsetOfCurrentOriginals(closure,pem,signature,
            binarySelection,names,root)
        return (verified.files + mapOf(
            "signed-producer-closure.json" to ReleaseLocks.sha256(closure),
            "signed-producer-key.pem" to ReleaseLocks.sha256(pem),
            "signed-producer-closure.sig" to ReleaseLocks.sha256(signature))).toSortedMap()
    }
    /** Read-only binding at the root-published reviewer: only privileged existing
     * publisher may install/review this fingerprint. NEVER derive it from caller
     * envelope, self-signed closure, or a generated key alone. */
    fun verifyReviewed(closure:ByteArray,pem:ByteArray,signature:ByteArray,
        binarySelection:QualificationSeafileBinarySelection,names:Set<String>,root:Path):QualificationLocalSeafileClosure =
        verifyReviewedOriginalProof(closure,pem,signature,
            QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(binarySelection,names),root)
    /** The enrolled 14-member signer attests its exact retained 78-package
     * producer lineage. A later full client context may have MORE separately
     * authenticated packages (Chromium/emulator), never fewer or changed
     * identities for any signed member ancestor. The extra packages are NOT
     * first-party-signed by the 14-member closure. */
    internal fun verifyReviewedAsSubsetOfCurrentOriginals(closure:ByteArray,pem:ByteArray,
        signature:ByteArray,currentSelection:QualificationSeafileBinarySelection,
        names:Set<String>,root:Path):QualificationLocalSeafileClosure {
        val full=QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(currentSelection,names)
        val signed=json.decodeFromString<QualificationLocalSeafileClosure>(canonical(closure).decodeToString())
            .signedBinaryEvidence
        require(signed.schemaVersion==full.schemaVersion && signed.scope==full.scope &&
            signed.originalSource==full.originalSource &&
            signed.signedPackagesGzSha256==full.signedPackagesGzSha256 &&
            signed.historicalDispositionSha256==full.historicalDispositionSha256 &&
            !signed.sourceToBinaryReproduced && !full.sourceToBinaryReproduced &&
            signed.packages.isNotEmpty() && signed.packages.all { ancestor ->
                full.packages.singleOrNull { it.packageName==ancestor.packageName }==ancestor
            }) { "Current original package selection changes the signed-member ancestors" }
        return verifyReviewedOriginalProof(closure,pem,signature,signed,root)
    }
    /** Root-only review reopens signed indexes and every original .deb. The
     * prior qca's immutable transfer/extraction receipts were checked at signing;
     * a distinct final qca may re-acquire identical verified bytes. */
    internal fun verifyReviewedOriginalProof(closure:ByteArray,pem:ByteArray,signature:ByteArray,
        binaryProof:QualificationSeafileSignedBinaryProof,root:Path):QualificationLocalSeafileClosure {
        val body=json.decodeFromString<QualificationLocalSeafileClosure>(canonical(closure).decodeToString())
        require(body.signedBinaryEvidence==binaryProof && body.upstreamEvidence==binaryProof.originalSource &&
            body.files==files(root) && verifySignature(closure,pem,signature))
        val preliminary=preliminarySelection(body)
        require(QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(preliminary,
            binaryProof.packages.map { it.packageName }.toSet())==binaryProof)
        val binding=verifyMemberReceipts(preliminary,body.memberOrigins,body.files,root)
        require(binding==Triple(body.binaryAcquisitionId,body.binarySelectionSha256,
            body.binaryAcquisitionResultSha256))
        for((name,raw) in mapOf("signed-producer-closure.json" to closure,
                "signed-producer-key.pem" to pem,"signed-producer-closure.sig" to signature)) {
            val file=root.resolve(name)
            require(Files.isRegularFile(file,NOFOLLOW_LINKS) && file.toRealPath()==file &&
                Files.size(file)==raw.size.toLong() && Files.size(file)<=1048576 &&
                Files.readAllBytes(file).contentEquals(raw)) {
                "First-party signer bytes differ from staged derived tool closure"
            }
        }
        reviewedKey(pem)
        return body
    }
    /** Reopen ONE retained preliminary qca, never search generations or accept
     * an ACK hash without its actual selected intent, original and stdout. */
    private fun preliminarySelection(body:QualificationLocalSeafileClosure):QualificationSeafileBinarySelection {
        val operation=GenerationRuntime.BASE.resolve("qualification-client-acquisitions")
            .resolve(body.binaryAcquisitionId)
        require(body.binaryAcquisitionId.matches(Regex("qca-[a-f0-9]{12}")) &&
            operation.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions"))
        val selected=json.decodeFromString<QualificationOfficialSelection>(
            receipt(operation,"selection.json",4194304).decodeToString(throwOnInvalidSequence=true))
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            receipt(operation,"acquisition.result.json",4194304).decodeToString(throwOnInvalidSequence=true))
        require(selected.mode=="VERIFIED_ORIGINALS" && selected.contextFiles.isEmpty() &&
            result.id==body.binaryAcquisitionId && !result.metadataObservationOnly &&
            !result.materializedContextReady && result.stagedContextPath==null &&
            result.selectedSha256==body.binarySelectionSha256 &&
            ReleaseLocks.sha256(receipt(operation,"selection.json",4194304))==body.binarySelectionSha256 &&
            ReleaseLocks.sha256(receipt(operation,"acquisition.result.json",4194304))==body.binaryAcquisitionResultSha256)
        fun pin(kind:String):ActivationInput {
            val asset=selected.assets.filter { it.category==kind }.single()
            val sha=requireNotNull(result.artifacts[asset.id])
            require(sha==asset.expectedSha256 && hex.matches(sha))
            return ActivationInput(operation.resolve("${asset.id}.original").toString(),sha)
        }
        val source=QualificationSeafileUpstreamSelection(pin("SEAFILE_DEBIAN_INRELEASE"),
            pin("SEAFILE_DEBIAN_SOURCES"),pin("SEAFILE_ORIGINAL_TAR"))
        val debs=selected.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        require(debs.size in 5..240 && debs.map { it.packageName }.toSet()==
            body.signedBinaryEvidence.packages.map { it.packageName }.toSet())
        val originals=debs.map { asset ->
            val digest=requireNotNull(result.artifacts[asset.id]);require(digest==asset.expectedSha256)
            ActivationInput(operation.resolve("${asset.id}.original").toString(),digest)
        }
        return QualificationSeafileBinarySelection(source,pin("SEAFILE_DEBIAN_PACKAGES"),originals)
    }
    private fun receipt(operation:Path,name:String,maximum:Int):ByteArray {
        require(operation.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions") &&
            operation.fileName.toString().matches(Regex("qca-[a-f0-9]{12}")) &&
            operation.toRealPath()==operation && Files.isDirectory(operation,NOFOLLOW_LINKS))
        val owner=(Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()
        val path=operation.resolve(name)
        require(name.matches(Regex("""(?:selection|acquisition\.result|deb-[a-z0-9+.-]+\.verified|extract-[0-9]{4}\.(?:plan|intent|ack))\.json|extract-[0-9]{4}\.stdout""")) &&
            Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
            (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rw-------") && Files.size(path) in 1..maximum)
        return Files.readAllBytes(path)
    }
    /** Check actual preliminary extractor output, not merely its proposed plan,
     * stdout digest or the later root-reviewed copy. */
    internal fun observedExtractedMember(context:Path,name:String,expectedSha:String,
        expectedBytes:Long,mode:Int) {
        require(context.isAbsolute && context.normalize()==context &&
            Files.isDirectory(context,NOFOLLOW_LINKS) && context.toRealPath()==context &&
            allowedName(name) && hex.matches(expectedSha) && expectedBytes in 1..268435456L &&
            mode in setOf(384,448))
        val base=context.resolve("assets/qualified-tools/seafile-v9.0.15")
        require(Files.isDirectory(base,NOFOLLOW_LINKS) && base.toRealPath()==base &&
            Files.getPosixFilePermissions(base,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwx------"))
        val path=base.resolve(name)
        require(path.normalize()==path && path.startsWith(base) &&
            path.parent.toRealPath()==path.parent && Files.isRegularFile(path,NOFOLLOW_LINKS) &&
            path.toRealPath()==path &&
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                (Files.getAttribute(context,"unix:uid",NOFOLLOW_LINKS) as Number).toLong() &&
            (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString(if(mode==448) "rwx------" else "rw-------") &&
            Files.size(path)==expectedBytes && fileHash(path)==expectedSha) {
            "No exact owned preliminary Debian member output after extractor ACK"
        }
    }
    private fun verifyMemberReceipts(selection:QualificationSeafileBinarySelection,
        origins:Map<String,QualificationLocalDebMemberProof>,files:Map<String,String>,root:Path):Triple<String,String,String> {
        val operation=Path.of(selection.packagesGz.path).parent
        require(operation.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions") &&
            operation.fileName.toString().matches(Regex("qca-[a-f0-9]{12}")) &&
            (selection.debs + listOf(selection.signedSource.inRelease,selection.signedSource.sources,
                selection.signedSource.originalTar)).all { Path.of(it.path).parent==operation })
        val selectionRaw=receipt(operation,"selection.json",4194304)
        val resultRaw=receipt(operation,"acquisition.result.json",4194304)
        val selected=json.decodeFromString<QualificationOfficialSelection>(selectionRaw.decodeToString())
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(resultRaw.decodeToString())
        require(selected.mode=="VERIFIED_ORIGINALS" && selected.contextFiles.isEmpty() &&
            result.id==operation.fileName.toString() && result.selectedSha256==ReleaseLocks.sha256(selectionRaw) &&
            !result.metadataObservationOnly && !result.materializedContextReady && result.stagedContextPath==null)
        val binary=QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(selection,
            selected.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
                .map { it.packageName }.toSet())
        validateMembers(binary.originalSource,binary,origins,files)
        val stages=(1..240).mapNotNull { number ->
            val stage="extract-%04d".format(number)
            val plan=operation.resolve("$stage.plan.json")
            if(!Files.exists(plan,NOFOLLOW_LINKS)) null else stage to receipt(operation,"$stage.plan.json",4194304)
        }
        require(stages.isNotEmpty())
        origins.forEach { (name,proof) ->
            val row=binary.packages.single { it.packageName==proof.packageName }
            val asset=selected.assets.single { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" &&
                it.packageName==proof.packageName }
            require(asset.id=="deb-${row.packageName}" && asset.expectedSha256==row.archiveSha256 &&
                asset.expectedBytes==row.archiveBytes &&
                asset.url=="https://snapshot.debian.org/archive/debian/20250813T120000Z/"+row.filename &&
                result.artifacts[asset.id]==row.archiveSha256 &&
                selection.debs.single { it.sha256==row.archiveSha256 }.path==
                    operation.resolve("${asset.id}.original").toString())
            val transfer=receipt(operation,"${asset.id}.verified.json",8192)
            val ack=json.decodeFromString<QualificationOfficialTransferAck>(transfer.decodeToString())
            require(ReleaseLocks.sha256(transfer)==proof.originalTransferAckSha256 &&
                ack.id==asset.id && ack.httpStatus==200 && ack.bytes==row.archiveBytes &&
                ack.actualSha256==row.archiveSha256 &&
                Files.size(operation.resolve("${asset.id}.original"))==ack.bytes &&
                fileHash(operation.resolve("${asset.id}.original"))==ack.actualSha256)
            val sourcePath="assets/qualified-tools/seafile-v9.0.15/$name"
            val matches=stages.mapNotNull { (stage,bytes) ->
                val rows=json.parseToJsonElement(bytes.decodeToString()).jsonObject["files"]
                    ?.jsonArray ?: error("No exact extraction plan")
                val found=rows.filter { it.jsonObject["sourcePath"]?.jsonPrimitive?.content==sourcePath }
                require(found.size<=1)
                if(found.isEmpty()) null else Triple(stage,bytes,found.single().jsonObject)
            }
            require(matches.size==1) { "No unique retained original Debian member extraction" }
            val (stage,plan,member)=matches.single()
            require(member.keys==setOf("archiveFormat","archiveMember","sourcePath","installedBytes",
                "installedSha256","installedMode","generatedText") &&
                member.getValue("archiveFormat").jsonPrimitive.content=="DEB" &&
                member.getValue("archiveMember").jsonPrimitive.content==proof.archiveMember &&
                member.getValue("installedSha256").jsonPrimitive.content==proof.memberSha256 &&
                member.getValue("installedBytes").jsonPrimitive.long==proof.memberBytes &&
                member.getValue("installedMode").jsonPrimitive.int==
                    (if(name in setOf("app/seaf-cli","bin/seaf-daemon")) 448 else 384) &&
                member.getValue("generatedText").jsonPrimitive.content=="")
            val intent=json.parseToJsonElement(receipt(operation,"$stage.intent.json",65536)
                .decodeToString()).jsonObject
            require(intent.keys==setOf("assetId","originalSha256","planSha256") &&
                intent.getValue("assetId").jsonPrimitive.content==asset.id &&
                intent.getValue("originalSha256").jsonPrimitive.content==ack.actualSha256 &&
                intent.getValue("planSha256").jsonPrimitive.content==ReleaseLocks.sha256(plan))
            val output=receipt(operation,"$stage.stdout",65536)
            val actual=receipt(operation,"$stage.ack.json",65536)
            val extracted=json.parseToJsonElement(actual.decodeToString()).jsonObject
            require(ReleaseLocks.sha256(actual)==proof.memberExtractionAckSha256 &&
                extracted.keys==setOf("actualExit","outputBytes","outputSha256") &&
                extracted.getValue("actualExit").jsonPrimitive.content=="0" &&
                extracted.getValue("outputBytes").jsonPrimitive.content==output.size.toString() &&
                extracted.getValue("outputSha256").jsonPrimitive.content==ReleaseLocks.sha256(output) &&
                Files.size(root.resolve(name))==proof.installedBytes &&
                fileHash(root.resolve(name))==proof.installedSha256)
            observedExtractedMember(operation.resolve("context"),name,proof.memberSha256,
                proof.memberBytes,member.getValue("installedMode").jsonPrimitive.int)
        }
        return Triple(operation.fileName.toString(),ReleaseLocks.sha256(selectionRaw),ReleaseLocks.sha256(resultRaw))
    }
    private fun reviewedKey(pem:ByteArray) {
        require(Files.isRegularFile(trust,NOFOLLOW_LINKS) && trust.toRealPath()==trust &&
            (Files.getAttribute(trust.parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(trust.parent,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rwxr-xr-x") &&
            (Files.getAttribute(trust,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            (Files.getAttribute(trust,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(trust,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rw-r--r--") &&
            Files.size(trust)==65L)
        val publicSha=ReleaseLocks.sha256(pem)
        require(Files.readAllBytes(trust).contentEquals("$publicSha\n".encodeToByteArray())) {
            "Separate root-published first-party producer review is absent"
        }
    }
}

