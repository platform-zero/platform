package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import kotlinx.serialization.json.*

/** Exact, independently rechecked IMAGE-only source delta. Both the privileged phase
 * reviewer and the unprivileged BASE/IMAGE builder call this before any build intent.
 * Owner member readbacks alone are not signing authority: rebind their bytes to the
 * actual signed-index package hashes, original HTTP 200 ACKs and frozen manifest. */
internal object QualificationImageOnlyDerivedReview {
    private val json=Json { ignoreUnknownKeys=false }
    private val base=Path.of("/mnt/media/p0-v3")
    private val acquisitions=base.resolve("release-generations/qualification-client-acquisitions")
    internal val original=acquisitions.resolve("qca-7348cf25a429/context")
    internal val derived=base.resolve("image-acquisition-receipts/image-only-qt-xcb-derived-context-qctx-91eca0e2/context")
    private val receipts=base.resolve("image-acquisition-receipts")
    internal const val MANIFEST="e33b19e44ef26c155be8596f28b075fdcb9edbb708ef05f25cb83ec75a33564e"
    internal const val RECIPE="5696dfa33a2f2967e182559e9d0509792131270ed4f5ac2ac39523b7eeb3c4a3"
    private const val ORIGINAL="1bfa535b11ad7ebf2c997f683a61af2eea4204fc2c35ce823256283129a5eea4"
    private const val SOURCE_SELECTION="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4"
    private const val SID_PACKAGES="c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209"
    private val omission=setOf("/opt/android-sdk/build-tools/36.0.0/bcc_compat",
        "/opt/android-sdk/build-tools/36.0.0/lib64/libLLVM_android.so",
        "/opt/android-sdk/build-tools/36.0.0/lib64/libclang_android.so",
        "/opt/android-sdk/build-tools/36.0.0/llvm-rs-cc",
        "/opt/android-sdk/emulator/lib64/qt/plugins/imageformats/libqtiffAndroidEmu.so")
    private data class Added(val name:String,val image:String,val sha:String,val bytes:Long,
        val deb:String,val member:String,val alias:String?=null)
    private val additions=listOf(
        Added("libxtst6","/usr/lib/x86_64-linux-gnu/libXtst.so.6","90289665882c7f141ef6ac4853c17ac473d8644576db5d86961433ed3c586eac",26976,"4f254f80b8984203474745d6428e8c2de2148f19b37aa01a601dbe9ac03196eb","usr/lib/x86_64-linux-gnu/libXtst.so.6.1.0","libXtst.so.6.1.0"),
        Added("libxtst6","/usr/share/doc/libxtst6/copyright","304f78731e1e0e78132fbba4e1909c8642878a3b8c4837b36cb2d38891bf2204",5914,"4f254f80b8984203474745d6428e8c2de2148f19b37aa01a601dbe9ac03196eb","usr/share/doc/libxtst6/copyright"),
        Added("libxkbfile1","/usr/lib/x86_64-linux-gnu/libxkbfile.so.1","7629ae1673868231ebb26b5cce5dde38720add4f2b0c785cafa9f0be4d9e3d8e",163936,"989b61e0eb7f1f99d0e969a5957e9a857a95941d5c0e86d5e2b502008b4ac28e","usr/lib/x86_64-linux-gnu/libxkbfile.so.1.0.2","libxkbfile.so.1.0.2"),
        Added("libxkbfile1","/usr/share/doc/libxkbfile1/copyright","41044d815bd99a5d1267fdabc79b5041fa83c7134639bb81e84f367cefe68316",3404,"989b61e0eb7f1f99d0e969a5957e9a857a95941d5c0e86d5e2b502008b4ac28e","usr/share/doc/libxkbfile1/copyright"),
        Added("libice6","/usr/lib/x86_64-linux-gnu/libICE.so.6","551550ecec0044de5548693d3feaa53a10c76b95e1bd1ae21476e3481e00da59",106352,"38185997162793b5dfb768644badc57852879784a2f9d83c6c4e47efa5e36698","usr/lib/x86_64-linux-gnu/libICE.so.6.3.0","libICE.so.6.3.0"),
        Added("libice6","/usr/share/doc/libice6/copyright","fc16500a74acc2d0a7bb2fa1005956a52551abdce2afe0642a9a8dc2b6af53c6",1256,"38185997162793b5dfb768644badc57852879784a2f9d83c6c4e47efa5e36698","usr/share/doc/libice6/copyright"),
        Added("libsm6","/usr/lib/x86_64-linux-gnu/libSM.so.6","8bacaea082b2ce4284bff87ab3c2aa9852d97b38e088206394665788d9e7f1b2",39120,"03038b3002e6f44322554e335d60d8ff87acfcf2e21c904b6866610a9913ee00","usr/lib/x86_64-linux-gnu/libSM.so.6.0.1","libSM.so.6.0.1"),
        Added("libsm6","/usr/share/doc/libsm6/copyright","333d829128c80619625f7e43a0ff0e79f36812b2b7ba12696eec9b4b42ce729b",1224,"03038b3002e6f44322554e335d60d8ff87acfcf2e21c904b6866610a9913ee00","usr/share/doc/libsm6/copyright"))
    private fun sha(path:Path):String {
        require(path.toRealPath()==path && Files.isRegularFile(path,NOFOLLOW_LINKS) &&
            Files.size(path) in 1..(16L*1024*1024*1024))
        val md=MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path,NOFOLLOW_LINKS).use { f -> val buffer=ByteArray(1048576)
            while(true) { val n=f.read(buffer);if(n<0) break;md.update(buffer,0,n) } }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
    private fun objectFile(path:Path,max:Long):ByteArray {
        require(path.toRealPath()==path && Files.isRegularFile(path,NOFOLLOW_LINKS) &&
            Files.size(path) in 1..max && (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toInt()==1)
        return Files.readAllBytes(path)
    }
    private fun origin(pin:String)=acquisitions.resolve(pin)
    internal fun verify(context:Path,originalContext:Path,owner:Long) {
        require(context==derived && originalContext==original && context.toRealPath()==context &&
            originalContext.toRealPath()==originalContext &&
            (Files.getAttribute(context,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
            (Files.getAttribute(context.parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
            Files.getPosixFilePermissions(context.parent,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwx------"))
        val originalBytes=objectFile(original.resolve("assets/source-manifest.json"),4194304)
        val derivedBytes=objectFile(context.resolve("assets/source-manifest.json"),4194304)
        require(ReleaseLocks.sha256(originalBytes)==ORIGINAL &&
            ReleaseLocks.sha256(derivedBytes)==MANIFEST &&
            sha(context.resolve("qualified-client-base-image-only-v4.Containerfile"))==RECIPE &&
            Files.getPosixFilePermissions(context.resolve("qualified-client-base-image-only-v4.Containerfile"),NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rw-r--r--"))
        val packaged=requireNotNull(javaClass.getResourceAsStream(
            "/runtime/qualified-client-base-image-only-v4.Containerfile")).use { it.readAllBytes() }
        require(ReleaseLocks.sha256(packaged)==RECIPE &&
            packaged.contentEquals(Files.readAllBytes(context.resolve("qualified-client-base-image-only-v4.Containerfile"))))
        fun rows(bytes:ByteArray):Map<String,JsonObject> {
            val obj=json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
            require(obj.keys==setOf("schemaVersion","assets") && obj.getValue("schemaVersion").jsonPrimitive.int==1)
            val list=obj.getValue("assets").jsonArray.map { it.jsonObject }
            val mapped=list.associateBy { it.getValue("imagePath").jsonPrimitive.content }
            require(list.size==mapped.size);return mapped
        }
        val before=rows(originalBytes);val after=rows(derivedBytes)
        require(before.size==3071 && after.size==3074 && before.keys-after.keys==omission &&
            after.keys-before.keys==additions.map { it.image }.toSet() &&
            before.all { (path,row) -> path in omission || after[path]==row })
        for(path in omission) {
            val row=before.getValue(path)
            require(!Files.exists(context.resolve(row.getValue("sourcePath").jsonPrimitive.content),NOFOLLOW_LINKS) &&
                Files.isRegularFile(original.resolve(row.getValue("sourcePath").jsonPrimitive.content),NOFOLLOW_LINKS))
        }
        val selectionBytes=objectFile(origin("qca-7348cf25a429").resolve("selection.json"),4194304)
        require(ReleaseLocks.sha256(selectionBytes)==SOURCE_SELECTION &&
            sha(origin("qca-7348cf25a429").resolve("seafile-packages.original"))==SID_PACKAGES)
        val prior=json.decodeFromString<QualificationOfficialSelection>(selectionBytes.decodeToString())
        val signed=QualificationSeafileUpstreamSelection(
            ActivationInput(origin("qca-7348cf25a429/seafile-inrelease.original").toString(),
                prior.assets.single { it.category=="SEAFILE_DEBIAN_INRELEASE" }.expectedSha256),
            ActivationInput(origin("qca-7348cf25a429/seafile-sources.original").toString(),
                prior.assets.single { it.category=="SEAFILE_DEBIAN_SOURCES" }.expectedSha256),
            ActivationInput(origin("qca-7348cf25a429/seafile-original-tar.original").toString(),
                prior.assets.single { it.category=="SEAFILE_ORIGINAL_TAR" }.expectedSha256))
        val names=prior.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
            .map { it.packageName }.toSet()+additions.map { it.name }+
            setOf("x11-common","lsb-base","sysvinit-utils")
        val packages=ActivationInput(origin("qca-7348cf25a429/seafile-packages.original").toString(),SID_PACKAGES)
        val index=QualificationSeafileUpstreamSource.verifiedBinaryIndex(signed,packages,names)
            .associateBy { it.packageName }
        require(index.keys==names && additions.all { it.deb==index.getValue(it.name).archiveSha256 &&
            it.bytes>0 })
        val sets=listOf(Triple("qca-971aeb533cdc","162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3",
            "signed-x11-two-elf-two-copyright-member-readback-qmember-b97a1634"),
            Triple("qca-566aae77fb19","51578b5f5601845e06ca3f4f510e6a22db0681d1c0ab212d0f0eafb0e8c5d911",
            "signed-qt-xcb-two-elf-two-copyright-member-readback-qmember-e70d4507"))
        for((id,pin,receiptName) in sets) {
            val operation=origin(id)
            require((Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
                Files.getPosixFilePermissions(operation,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rwx------"))
            val selected=objectFile(operation.resolve("selection.json"),4194304)
            require(ReleaseLocks.sha256(selected)==pin && Files.readAllBytes(
                QualificationClientOfficialAssetAcquisition.selectionPath(pin)).contentEquals(selected))
            val selection=json.decodeFromString<QualificationOfficialSelection>(selected.decodeToString())
            QualificationClientOfficialAssetAcquisition.real(floors={}).validate(selection)
            val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
                objectFile(operation.resolve("acquisition.result.json"),65536).decodeToString())
            require(result.selectedSha256==pin && result.id==id && !result.materializedContextReady &&
                result.artifacts.keys==selection.assets.map { it.id }.toSet())
            val receipt=receipts.resolve(receiptName)
            val expectedReceipt=if(id=="qca-971aeb533cdc")
                "7d06dfa5095c4818b8af0e0a5547751f4ac24bdc2aeca40a92249baf7844f411" else
                "89c7dd45ac128d0d1f46f32d7a8419321f927fd9227694e0242703806cf9197a"
            val readback=objectFile(receipt.resolve("result.json"),65536)
            require(ReleaseLocks.sha256(readback)==expectedReceipt)
            val members=json.parseToJsonElement(readback.decodeToString()).jsonObject
                .getValue("members").jsonArray.map { it.jsonObject }
            val expected=additions.filter { it.name in selection.assets.map { a -> a.packageName } }
            require(expected.size==4 && members.size==6)
            for (item in expected) {
                val asset=selection.assets.single { it.packageName==item.name }
                require(asset.id=="deb-${item.name}" && asset.expectedSha256==item.deb &&
                    asset.expectedBytes==index.getValue(item.name).archiveBytes &&
                    asset.url=="https://snapshot.debian.org/archive/debian/20250813T120000Z/"+
                        index.getValue(item.name).filename && result.artifacts[asset.id]==item.deb)
                val ackBytes=objectFile(operation.resolve("${asset.id}.ack.json"),8192)
                val ack=json.decodeFromString<QualificationOfficialTransferAck>(ackBytes.decodeToString())
                require(ack.id==asset.id && ack.httpStatus==200 && ack.bytes==asset.expectedBytes &&
                    ack.actualSha256==item.deb &&
                    objectFile(operation.resolve("${asset.id}.verified.json"),8192).contentEquals(ackBytes) &&
                    sha(operation.resolve("${asset.id}.original"))==item.deb)
                val pinRow=members.single { it.getValue("imagePath").jsonPrimitive.content==item.image &&
                    it.getValue("role").jsonPrimitive.content!="packagedAlias" }
                val row=after.getValue(item.image)
                val path=context.resolve(row.getValue("sourcePath").jsonPrimitive.content)
                val member=Path.of(pinRow.getValue("memberReadbackPath").jsonPrimitive.content)
                require(member.startsWith(receipt.resolve("measured-members")) &&
                    (Files.getAttribute(member,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==owner &&
                    pinRow.getValue("signedArchiveMember").jsonPrimitive.content==item.member &&
                    pinRow.getValue("packageArchiveSha256").jsonPrimitive.content==item.deb &&
                    pinRow.getValue("transferAckSha256").jsonPrimitive.content==ReleaseLocks.sha256(ackBytes) &&
                    pinRow.getValue("sha256").jsonPrimitive.content==item.sha &&
                    pinRow.getValue("bytes").jsonPrimitive.long==item.bytes &&
                    pinRow.getValue("packagedRegularMode").jsonPrimitive.int==420 &&
                    pinRow.getValue("materializedImageModeProposed").jsonPrimitive.int==420 &&
                    (pinRow["packagedAliasLinkTarget"]?.jsonPrimitive?.contentOrNull)==item.alias &&
                    pinRow.getValue("role").jsonPrimitive.content==if(item.alias==null) "notice" else "target")
                require(row.keys==setOf("imagePath","sourcePath","sha256","size","sourceUri","sourceSha256","origin") &&
                    row.getValue("imagePath").jsonPrimitive.content==item.image &&
                    row.getValue("sha256").jsonPrimitive.content==item.sha &&
                    row.getValue("size").jsonPrimitive.long==item.bytes &&
                    row.getValue("sourceSha256").jsonPrimitive.content==item.deb &&
                    row.getValue("sourceUri").jsonPrimitive.content==asset.url &&
                    row.getValue("origin").jsonPrimitive.content=="distribution-package" &&
                    Files.size(path)==item.bytes && sha(path)==item.sha && sha(member)==item.sha &&
                    Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rw-r--r--"))
                if(item.alias!=null) {
                    val alias=members.single { it.getValue("role").jsonPrimitive.content=="packagedAlias" &&
                        it.getValue("imagePath").jsonPrimitive.content==item.image }
                    require(alias.getValue("packagedAliasLinkTarget").jsonPrimitive.content==item.alias &&
                        alias.getValue("regularTargetSha256").jsonPrimitive.content==item.sha &&
                        alias.getValue("noSymlinkInImageManifest").jsonPrimitive.boolean)
                }
            }
        }
        QualificationClientBaseMaterialization.validateStagedContext(context)
    }
}
