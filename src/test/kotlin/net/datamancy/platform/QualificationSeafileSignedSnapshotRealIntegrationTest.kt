package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Explicit selected nativeIntegrationTest only: reads the exact acquired originals,
 * installed Debian keyring and root-published historical disposition. No downloads. */
class QualificationSeafileSignedSnapshotRealIntegrationTest {
    @Test fun exactArchiveSignedSourceAndOriginalTar() {
        val root=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-f74c4f2dd11c")
        val trust=Path.of("/mnt/media/p0-v3/release-trust/seafile-historical-sid-20250813.json")
        assertTrue(Files.isRegularFile(trust))
        assertEquals("f928a95a13e06834fbbfbb65e56e820c77652ffd83b7fef787b37f4e34f7c083",
            ReleaseLocks.sha256(Files.readAllBytes(trust)))
        fun original(name:String,sha:String)=ActivationInput(root.resolve("$name.original").toString(),sha)
        val proof=QualificationSeafileUpstreamSource.verify(QualificationSeafileUpstreamSelection(
            original("seafile-inrelease","95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9"),
            original("seafile-sources","32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3"),
            original("seafile-original-tar","7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf")))
        assertEquals("DEBIAN_ARCHIVE_SIGNED_SOURCE_NOT_VENDOR_SIGNED",proof.scope)
        assertEquals("sid",proof.distribution)
        assertEquals("seafile",proof.sourcePackage)
        assertEquals(770548L,proof.originalTarBytes)
        assertEquals("7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf",
            proof.originalTarSha256)
        assertEquals("506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017",
            proof.archiveKeyringSha256)
        assertTrue(proof.authenticatedReleaseSha256.matches(Regex("[a-f0-9]{64}")))
    }

    @Test fun actual8DebianMembersPassReadOnlyLocalPrefixAndElfInventoryWithoutSigner() {
        val root=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/"+
            "qca-906bb0474951/context/assets/qualified-tools/seafile-v9.0.15")
        val files=QualificationLocalProducerTrust.files(root)
        assertEquals(8,files.size)
        assertEquals("58edfe18f758ccae3b35f459840d3d65a531800559a5d07ecb113812b5ebf66d",
            files.getValue("app/seaf-cli"))
        assertEquals("03d20af2fe2804cb9c17179716998199f5329d4470547316e6f596402e6b936e",
            files.getValue("lib/libseafile.so.0"))
        assertEquals("594edf28d356cd10354cfd0ed693ccab9535ee10487b1894fa1a45c21bd26235",
            files.getValue("lib/libsearpc.so.1"))
        assertTrue(files.keys.none { it.startsWith("signed-producer-") })
    }

    @Test fun exactProposed8PreliminaryMemberSelectionHasNoContextOrLocalSignerClaim() {
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d.json")
        val raw=Files.readAllBytes(path)
        assertEquals(54378,raw.size)
        assertEquals("312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d",
            ReleaseLocks.sha256(raw))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Preliminary member proposal must not GET") },{}).validate(selection)
        assertEquals(83,selection.assets.size)
        assertEquals(8,selection.preliminaryDebMembers.size)
        assertTrue(selection.contextFiles.isEmpty())
        assertEquals("",selection.derivedClosureSha256)
        assertEquals(setOf("lib/libseafile.so.0","lib/libsearpc.so.1"),
            selection.preliminaryDebMembers.filter { it.relativeFile.startsWith("lib/") }
                .map { it.relativeFile }.toSet())
    }

    @Test fun exactUnreviewed14MemberPythonImportProposalAddsOnlySixSignedModules() {
        val prior=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "312a69a82009c1ff2dc27154402cc36fe15d3552b73efb82ac8f8402a378f14d.json")
        val proposed=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd.json")
        val raw=Files.readAllBytes(proposed)
        assertEquals(56007,raw.size)
        assertEquals("cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd",
            ReleaseLocks.sha256(raw))
        val before=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(prior))
        val after=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        assertEquals(before.copy(preliminaryDebMembers=emptyList()),
            after.copy(preliminaryDebMembers=emptyList()))
        assertEquals(before.preliminaryDebMembers.toSet(),
            after.preliminaryDebMembers.toSet().intersect(before.preliminaryDebMembers.toSet()))
        val added=after.preliminaryDebMembers.toSet()-before.preliminaryDebMembers.toSet()
        assertEquals(setOf("common","server","transport","named_pipe","utils","errors")
            .map { "python/pysearpc/$it.py" }.toSet(),added.map { it.relativeFile }.toSet())
        assertTrue(added.all { it.packageName=="python3-searpc" })
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Signed-member candidate inspection must never GET") },{}).validate(after)
        assertTrue(after.contextFiles.isEmpty())
        assertEquals("",after.derivedClosureSha256)
    }

    @Test fun oneMissingAtkBridgePackageIsAnUnreviewedSignedIndexDeltaNotRuntimeProof() {
        val receipts=Path.of("/mnt/media/p0-v3/image-acquisition-receipts")
        val id="1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59"
        val bytes=Files.readAllBytes(receipts.resolve("selection-review-$id.json"))
        assertEquals(87727,bytes.size)
        assertEquals(id,ReleaseLocks.sha256(bytes))
        val candidate=Json.decodeFromString<QualificationOfficialSelection>(bytes.decodeToString())
        val approved=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(
            receipts.resolve("selection-review-2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35.json")))
        assertEquals(167,candidate.assets.size)
        assertEquals(166,approved.assets.size)
        assertTrue(approved.assets.all { it in candidate.assets })
        val new=candidate.assets.filter { it.id !in approved.assets.map { a -> a.id }.toSet() }.single()
        assertEquals("libatk-bridge2.0-0t64",new.packageName)
        assertEquals(68848,new.expectedBytes)
        assertEquals("0a7461e794ce0c5971f3481de4fbc14cd85e452a76e29140e54375c9018fc48a",
            new.expectedSha256)
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Unreviewed missing ELF provider must never GET") },{}).validate(candidate)
        val root=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-1f044bb7e281")
        val index=ActivationInput(root.resolve("seafile-packages.original").toString(),
            "c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209")
        val source=QualificationSeafileUpstreamSelection(
            ActivationInput(root.resolve("seafile-inrelease.original").toString(),
                "95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9"),
            ActivationInput(root.resolve("seafile-sources.original").toString(),
                "32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3"),
            ActivationInput(root.resolve("seafile-original-tar.original").toString(),
                "7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf"))
        val proof=QualificationSeafileUpstreamSource.verifiedBinaryIndex(source,index,
            candidate.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
                .map { it.packageName }.toSet())
        val row=proof.single { it.packageName==new.packageName }
        assertEquals(new.expectedSha256,row.archiveSha256)
        assertEquals(new.expectedBytes,row.archiveBytes)
        assertEquals(new.url,"https://snapshot.debian.org/archive/debian/20250813T120000Z/"+row.filename)
    }

    @Test fun full162OriginalsMustRetainAll78SignedMemberAncestorsWithoutExpandingSignerScope() {
        val base=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-9c042b37d7ba")
        val selection=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(base.resolve("selection.json")))
        val rows=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        assertEquals(162,rows.size)
        fun original(id:String):ActivationInput {
            val asset=selection.assets.single { it.id==id }
            return ActivationInput(base.resolve("$id.original").toString(),asset.expectedSha256)
        }
        val full=QualificationSeafileBinarySelection(QualificationSeafileUpstreamSelection(
            original("seafile-inrelease"),original("seafile-sources"),original("seafile-original-tar")),
            original("seafile-packages"),rows.map { original(it.id) })
        val proposal=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/"+
            "seafile-derived-closure-proposal-1082c65d41b3a782")
        val closure=Files.readAllBytes(proposal.resolve("signed-producer-closure.json"))
        val pem=Files.readAllBytes(proposal.resolve("signed-producer-key.pem"))
        val signature=Files.readAllBytes(proposal.resolve("signed-producer-closure.sig"))
        val stage=proposal.resolve("derived-prefix")
        val checked=QualificationLocalProducerTrust.verifyReviewedAsSubsetOfCurrentOriginals(
            closure,pem,signature,full,rows.map { it.packageName }.toSet(),stage)
        assertEquals(14,checked.files.size)
        assertEquals(78,checked.signedBinaryEvidence.packages.size)
        assertEquals("qca-40ada7004550",checked.binaryAcquisitionId)
        assertFalse(checked.sourceToBinaryReproduced)
        val changed=rows.map { if(it.packageName=="python3-seafile")
            it.copy(expectedSha256="0".repeat(64)) else it }
        assertFailsWith<IllegalArgumentException> {
            QualificationLocalProducerTrust.verifyReviewedAsSubsetOfCurrentOriginals(
                closure,pem,signature,full.copy(debs=changed.map { asset ->
                    ActivationInput(base.resolve("${asset.id}.original").toString(),asset.expectedSha256)
                }),rows.map { it.packageName }.toSet(),stage)
        }
    }

    @Test fun correctedCombinedContextProposalPassesSourceSchemaButIsNotYetPublishedOrRuntimeProven() {
        val sha="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4"
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/combined-full-context-review-$sha.json")
        val bytes=Files.readAllBytes(path)
        assertEquals(1209220,bytes.size)
        assertEquals(sha,ReleaseLocks.sha256(bytes))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(bytes.decodeToString())
        assertEquals(180,selection.assets.size)
        assertEquals(3071,selection.contextFiles.size)
        assertEquals(162,selection.assets.count { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" })
        assertEquals(17,selection.contextFiles.count {
            it.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/") })
        val extras=selection.contextFiles.filter {
            it.imagePath in QualificationClientExecutablePaths.additional }
        assertEquals(45,extras.size)
        assertTrue(extras.all { it.installedMode==493 })
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Unpublished corrected context must never GET") },{}).validate(selection)
    }

    @Test fun combinedContextDraftIsNotReadyWhenOfficialEmulatorExecutablesFailModePolicy() {
        val name="29fd38a1b633d01329c033e4263b28229d0026bd939cc9f6e295047f570a63eb"
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/combined-full-context-review-$name.json")
        val bytes=Files.readAllBytes(path)
        assertEquals(1208019,bytes.size)
        assertEquals(name,ReleaseLocks.sha256(bytes))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(bytes.decodeToString())
        assertEquals(179,selection.assets.size)
        assertEquals(3069,selection.contextFiles.size)
        assertEquals(161,selection.assets.count { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" })
        assertEquals(17,selection.contextFiles.count {
            it.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/") })
        assertEquals(8,selection.contextFiles.count { it.archiveFormat=="AVD_GENERATED" })
        assertEquals("1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd",
            selection.derivedClosureSha256)
        val failure=assertFailsWith<IllegalArgumentException> {
            QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
                error("Unpublished combined context proposal must never GET") },{}).validate(selection)
        }
        assertTrue(failure.message.orEmpty().contains("Invalid installed context row:"))
    }

    @Test fun scopedSigned14MemberReviewStageReopensOriginalDebAndReceiptProofWithoutPublication() {
        val proposal=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/"+
            "seafile-derived-closure-proposal-1082c65d41b3a782")
        val closure=Files.readAllBytes(proposal.resolve("signed-producer-closure.json"))
        val pem=Files.readAllBytes(proposal.resolve("signed-producer-key.pem"))
        val signature=Files.readAllBytes(proposal.resolve("signed-producer-closure.sig"))
        assertEquals("1082c65d41b3a782482cdf070164d97cdc16837941e78c094eea1de3d9cb92bd",
            ReleaseLocks.sha256(closure))
        assertEquals("a37bc6cca419af9673e1673416d83901438ce09618a91c3c782c7596393db29d",
            ReleaseLocks.sha256(pem))
        assertEquals(64,signature.size)
        val qca=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-40ada7004550")
        val selected=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(qca.resolve("selection.json")))
        fun original(id:String):ActivationInput {
            val asset=selected.assets.single { it.id==id }
            return ActivationInput(qca.resolve("$id.original").toString(),asset.expectedSha256)
        }
        val binaries=selected.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        assertEquals(78,binaries.size)
        val binary=QualificationSeafileBinarySelection(QualificationSeafileUpstreamSelection(
            original("seafile-inrelease"),original("seafile-sources"),original("seafile-original-tar")),
            original("seafile-packages"),binaries.map { original(it.id) })
        val proof=QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(binary,
            binaries.map { it.packageName }.toSet())
        val reviewed=QualificationLocalProducerTrust.verifyReviewedOriginalProof(closure,pem,signature,
            proof,proposal.resolve("derived-prefix"))
        assertEquals(14,reviewed.files.size)
        assertEquals(14,reviewed.memberOrigins.size)
        assertEquals("qca-40ada7004550",reviewed.binaryAcquisitionId)
        assertEquals("FIRST_PARTY_LOCAL",reviewed.producerScope)
        assertFalse(reviewed.sourceToBinaryReproduced)
        val review=Json.parseToJsonElement(Files.readString(proposal.resolve("review.json"))).jsonObject
        assertFalse(review.getValue("approvedForRootTrustPublication").jsonPrimitive.boolean)
        assertFalse(review.getValue("runtimeQualified").jsonPrimitive.boolean)
    }

    @Test fun exactCombined161SignedDebPackageInputProposalExtendsPrior83Only() {
        val receipts=Path.of("/mnt/media/p0-v3/image-acquisition-receipts")
        val path=receipts.resolve("selection-review-"+
            "2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35.json")
        val raw=Files.readAllBytes(path)
        assertEquals(87276,raw.size)
        assertEquals("2bfd0d3ece269518feb617c19afc2a2a4809c10b41843a2ae613c1f9aa760e35",
            ReleaseLocks.sha256(raw))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        val prior=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(
            receipts.resolve("selection-review-5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725.json")))
        val byId=selection.assets.associateBy { it.id }
        assertTrue(prior.assets.all { byId[it.id]==it })
        assertEquals(83,selection.assets.size-prior.assets.size)
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Unreviewed signed-index package proposal must never GET") },{}).validate(selection)
        val root=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-40ada7004550")
        fun original(id:String,sha:String)=ActivationInput(root.resolve("$id.original").toString(),sha)
        val source=QualificationSeafileUpstreamSelection(
            original("seafile-inrelease","95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9"),
            original("seafile-sources","32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3"),
            original("seafile-original-tar","7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf"))
        val candidates=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        assertEquals(161,candidates.size)
        val proofs=QualificationSeafileUpstreamSource.verifiedBinaryIndex(source,
            original("seafile-packages","c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209"),
            candidates.map { it.packageName }.toSet())
        assertEquals(161,proofs.size)
        for(candidate in candidates) {
            val proof=proofs.single { it.packageName==candidate.packageName }
            assertEquals("https://snapshot.debian.org/archive/debian/20250813T120000Z/"+proof.filename,
                candidate.url)
            assertEquals(proof.archiveSha256,candidate.expectedSha256)
            assertEquals(proof.archiveBytes,candidate.expectedBytes)
        }
        assertTrue(selection.contextFiles.isEmpty())
        assertEquals("",selection.derivedClosureSha256)
    }

    @Test fun exactUnsigned14MemberLineageDraftBindsActualSignedDebAndExtractionAcks() {
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/seafile-unsigned-member-lineage-review-"+
            "1dc0f62ac970fe6f9e879f1edd2ade3c04a9ea015a3eae2161f8e9d4500bf99b.json")
        val raw=Files.readAllBytes(path)
        assertEquals(11546,raw.size)
        assertEquals("1dc0f62ac970fe6f9e879f1edd2ade3c04a9ea015a3eae2161f8e9d4500bf99b",
            ReleaseLocks.sha256(raw))
        val draft=Json.parseToJsonElement(raw.decodeToString()).jsonObject
        assertEquals("false",draft.getValue("signed").jsonPrimitive.content)
        val root=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-40ada7004550")
        val selection=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(root.resolve("selection.json")))
        fun original(id:String):ActivationInput {
            val asset=selection.assets.single { it.id==id }
            return ActivationInput(root.resolve("$id.original").toString(),asset.expectedSha256)
        }
        val source=QualificationSeafileUpstreamSelection(original("seafile-inrelease"),
            original("seafile-sources"),original("seafile-original-tar"))
        val packages=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        val binary=QualificationSeafileUpstreamSource.verifyDependencyBinaryProof(
            QualificationSeafileBinarySelection(source,original("seafile-packages"),
                packages.map { original(it.id) }),packages.map { it.packageName }.toSet())
        val origins=Json.decodeFromString<Map<String,QualificationLocalDebMemberProof>>(
            draft.getValue("memberOrigins").toString())
        val files=Json.decodeFromString<Map<String,String>>(draft.getValue("files").toString())
        assertEquals(14,origins.size)
        QualificationLocalProducerTrust.validateMembers(binary.originalSource,binary,origins,files)
        assertEquals(14,files.size)
        assertEquals("cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd",
            draft.getValue("binarySelectionSha256").jsonPrimitive.content)
    }

    @Test fun exactProposed78DebSelectionClosesSignedPackageDependenciesWithoutDownloading() {
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725.json")
        val bytes=Files.readAllBytes(path)
        assertEquals("5f21419c40b494a66e07023890eaab185a1da8462ae07d8519b8a383ba92d725",
            ReleaseLocks.sha256(bytes))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(bytes.decodeToString())
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Native read-only proposed-closure validation must not GET") },{}).validate(selection)
        val root=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-f74c4f2dd11c")
        fun original(name:String,sha:String)=ActivationInput(root.resolve("$name.original").toString(),sha)
        val source=QualificationSeafileUpstreamSelection(
            original("seafile-inrelease","95b29b526de2cee8d54648e86a5974f58ba9cbcca3f57610d8ccadc15518c0e9"),
            original("seafile-sources","32ed7d97adb0b4c88a6d56fe0f08b31b75f3f749d84f5770afada6401efaa4d3"),
            original("seafile-original-tar","7f71100095d98bc561f97370e40adfc0b16a8916b86d1a8f806df5b08754cddf"))
        val candidates=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        assertEquals(78,candidates.size)
        val proofs=QualificationSeafileUpstreamSource.verifiedBinaryIndex(source,
            original("seafile-packages","c26a01c4a3ffa93eefe241cb20de6e245d38d8fb97d29c2ae40a7dca7b747209"),
            candidates.map { it.packageName }.toSet())
        assertEquals(78,proofs.size)
        for(candidate in candidates) {
            val proof=proofs.single { it.packageName==candidate.packageName }
            assertEquals("https://snapshot.debian.org/archive/debian/20250813T120000Z/"+proof.filename,
                candidate.url)
            assertEquals(proof.archiveSha256,candidate.expectedSha256)
            assertEquals(proof.archiveBytes,candidate.expectedBytes)
        }
    }
}
