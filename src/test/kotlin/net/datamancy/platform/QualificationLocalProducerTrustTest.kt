package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import org.junit.jupiter.api.io.TempDir

/** Pure in-memory cryptographic fixtures; NO enrolled key, filesystem trust or upstream pass. */
class QualificationLocalProducerTrustTest {
    @TempDir lateinit var temp:Path
    private val h="a".repeat(64)
    private val provenance=QualificationSeafileUpstreamProof(distribution="sid",
        inReleaseSha256=h,authenticatedReleaseSha256=h,sourcesSha256=h,
        originalTarSha256=h,originalTarBytes=1024,archiveKeyringSha256=h)
    private val files=mapOf("app/seaf-cli" to h,"bin/seaf-daemon" to h,
        "python/seafile/__init__.py" to h,"python/seafile/rpcclient.py" to h,
        "python/pysearpc/__init__.py" to h,"lib/libseafile.so.0" to h)
    private val names=listOf("seafile-cli","seafile-daemon","python3-seafile",
        "libseafile0t64","python3-searpc")
    private val rows=names.map { name -> QualificationSeafileBinaryPackageProof(name,"9.0.15-1",
        if(name in setOf("seafile-cli","python3-seafile","python3-searpc")) "all" else "amd64",
        "pool/main/s/seafile/${name}_9.0.15-1_amd64.deb",h,1024) }
    private val binary=QualificationSeafileSignedBinaryProof(originalSource=provenance,
        signedPackagesGzSha256=h,historicalDispositionSha256=h,packages=rows)
    private val memberOrigins=files.mapValues { (file,sha) ->
        val packageName=when {
            file=="app/seaf-cli" -> "seafile-cli"
            file=="bin/seaf-daemon" -> "seafile-daemon"
            file.startsWith("python/pysearpc/") -> "python3-searpc"
            file.startsWith("python/") -> "python3-seafile"
            else -> "libseafile0t64"
        }
        val row=rows.single { it.packageName==packageName }
        QualificationLocalDebMemberProof(packageName,row.version,row.architecture,
            row.archiveSha256,row.archiveBytes,"usr/"+file,sha,128,sha,128,h,h)
    }
    private fun unsigned(p:QualificationSeafileUpstreamProof=provenance,
        members:Map<String,QualificationLocalDebMemberProof> = memberOrigins,
        entries:Map<String,String> = files,
        binaries:QualificationSeafileSignedBinaryProof = binary) =
        QualificationLocalProducerTrust.unsigned(p,binaries,members,entries,
            "qca-123456789abc",h,h)
    @Test fun `first party receipt explicitly disclaims vendor signing and reproduced binary`() {
        val bytes=unsigned()
        val raw=bytes.decodeToString()
        assertTrue(raw.contains("\"producerScope\":\"FIRST_PARTY_LOCAL\""))
        assertTrue(raw.contains("\"sourceToBinaryReproduced\":false"))
        assertTrue(raw.contains("DEBIAN_ARCHIVE_SIGNED_SOURCE_NOT_VENDOR_SIGNED"))
        // Closure source and the signed binary proof's originalSource are distinct,
        // while both bind the same authenticated upstream source package.
        assertEquals(3, raw.split("\"upstream\":\"haiwen/seafile\"").size-1)
        val key=QualificationLocalProducerTrust.fixtureKeyPair()
        val signed=QualificationLocalProducerTrust.signForOwnedIntent(bytes,key.private,key.public)
        assertContentEquals(bytes,signed.closure)
        assertTrue(QualificationLocalProducerTrust.verifySignature(bytes,signed.publicKeyPem,signed.detachedSignature))
        assertFalse(QualificationLocalProducerTrust.verifySignature(bytes+byteArrayOf(10),
            signed.publicKeyPem,signed.detachedSignature))
        val other=QualificationLocalProducerTrust.fixtureKeyPair()
        val foreign=QualificationLocalProducerTrust.signForOwnedIntent(bytes,other.private,other.public)
        assertFalse(QualificationLocalProducerTrust.verifySignature(bytes,foreign.publicKeyPem,signed.detachedSignature))
        assertFails { QualificationLocalProducerTrust.signForOwnedIntent(
            bytes.decodeToString().replace("FIRST_PARTY_LOCAL","VENDOR_HAIWEN").encodeToByteArray(),
            key.private,key.public) }
    }
    @Test fun `reviewer reopens actual preliminary extracted member after original ACK`() {
        val context=Files.createDirectory(temp.resolve("context"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val base=context.resolve("assets/qualified-tools/seafile-v9.0.15")
        Files.createDirectories(base)
        Files.setPosixFilePermissions(base,PosixFilePermissions.fromString("rwx------"))
        val path=base.resolve("bin/seaf-daemon")
        Files.createDirectory(path.parent)
        val raw="actual synthetic member".encodeToByteArray()
        Files.write(path,raw)
        Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rwx------"))
        val sha=ReleaseLocks.sha256(raw)
        QualificationLocalProducerTrust.observedExtractedMember(context,"bin/seaf-daemon",sha,
            raw.size.toLong(),448)
        assertFails { QualificationLocalProducerTrust.observedExtractedMember(context,
            "bin/seaf-daemon","b".repeat(64),raw.size.toLong(),448) }
        assertFails { QualificationLocalProducerTrust.observedExtractedMember(context,
            "bin/seaf-daemon",sha,raw.size.toLong()+1,448) }
        Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"))
        assertFails { QualificationLocalProducerTrust.observedExtractedMember(context,
            "bin/seaf-daemon",sha,raw.size.toLong(),448) }
    }
    @Test fun `unsupported suite path or incomplete file set cannot become an original signed closure`() {
        assertFails { unsigned(p=provenance.copy(distribution="made-up")) }
        assertFails { unsigned(entries=files-"python/seafile/rpcclient.py") }
        assertFails { unsigned(entries=files+("python/../../escape" to h)) }
        assertFails { unsigned(entries=files+("lib/missing.so" to "not-a-hash")) }
        assertFails { unsigned(members=memberOrigins-"bin/seaf-daemon") }
        assertFails { unsigned(members=memberOrigins.mapValues { (name,origin) ->
            if(name=="app/seaf-cli") origin.copy(packageName="foreign") else origin }) }
        assertFails { unsigned(members=memberOrigins.mapValues { (name,origin) ->
            if(name=="bin/seaf-daemon") origin.copy(memberSha256="b".repeat(64)) else origin }) }
        assertFails { unsigned(binaries=binary.copy(sourceToBinaryReproduced=true)) }
        assertFails { unsigned(members=memberOrigins.mapValues { (name,origin) ->
            if(name=="lib/libseafile.so.0") origin.copy(originalTransferAckSha256="unverified") else origin }) }
        assertFails { unsigned(members=memberOrigins.mapValues { (name,origin) ->
            if(name=="python/seafile/rpcclient.py") origin.copy(
                archiveMember=memberOrigins.getValue("python/seafile/__init__.py").archiveMember)
            else origin }) }
    }
}
