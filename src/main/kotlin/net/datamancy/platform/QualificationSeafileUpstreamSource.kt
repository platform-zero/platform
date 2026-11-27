package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.io.ByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.util.zip.GZIPInputStream
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable

/** Debian archive attests the ORIGINAL source archive, not a Haiwen vendor signature.
 * These inputs are acquired separately; this source verifier never downloads them. */
internal data class QualificationSeafileUpstreamSelection(val inRelease: ActivationInput,
    val sources: ActivationInput, val originalTar: ActivationInput)
internal data class QualificationSeafileBinarySelection(
    val signedSource:QualificationSeafileUpstreamSelection,
    val packagesGz:ActivationInput,val debs:List<ActivationInput>)
@Serializable internal data class QualificationSeafileBinaryPackageProof(val packageName:String,
    val version:String,val architecture:String,val filename:String,val archiveSha256:String,
    val archiveBytes:Long, val depends:List<String> = emptyList())
@Serializable internal data class QualificationSeafileSignedBinaryProof(
    val schemaVersion:Int=1,val scope:String="DEBIAN_ARCHIVE_SIGNED_BINARY_NOT_VENDOR_SIGNED",
    val sourceToBinaryReproduced:Boolean=false,val originalSource:QualificationSeafileUpstreamProof,
    val signedPackagesGzSha256:String,val historicalDispositionSha256:String,
    val packages:List<QualificationSeafileBinaryPackageProof>)
@Serializable internal data class QualificationSeafileHistoricalDisposition(
    val schemaVersion:Int,val scope:String,val signedInReleaseSha256:String,
    val signedSourceIndexSha256:String,val signedPackagesGzSha256:String,
    val signedValidUntil:String,val archiveKeyringSha256:String)
@Serializable internal data class QualificationSeafileUpstreamProof(
    val schemaVersion:Int=1, val scope:String="DEBIAN_ARCHIVE_SIGNED_SOURCE_NOT_VENDOR_SIGNED",
    val upstream:String="haiwen/seafile", val version:String="v9.0.15",
    val distribution:String, val sourcePackage:String="seafile",
    val inReleaseSha256:String, val authenticatedReleaseSha256:String,
    val sourcesSha256:String, val originalTarSha256:String, val originalTarBytes:Long,
    val archiveKeyringSha256:String)

/** Never takes a caller-provided signing key or accepts hash-shaped verification flags.
 * System-owned Debian archive keyring + sqv validate InRelease, which binds Sources
 * and the exact original source tarball. The derived binary build is a SEPARATE
 * first-party claim and MUST NOT be presented as an upstream publisher signature. */
internal object QualificationSeafileUpstreamSource {
    private val hash=Regex("[a-f0-9]{64}")
    private val keyring=Path.of("/usr/share/keyrings/debian-archive-keyring.pgp")
    private val sqv=Path.of("/usr/bin/sqv")
    private val historical=Path.of("/mnt/media/p0-v3/release-trust/seafile-historical-sid-20250813.json")
    private val expectedBinary=setOf("seafile-cli","seafile-daemon","python3-seafile","libseafile0t64")
    private val packageName=Regex("[a-z0-9][a-z0-9+.-]{0,127}")
    private val fileMode=PosixFilePermissions.fromString("rw-------")
    /** Root publisher rechecks an actor's qca originals without changing ownership.
     * Non-root readers retain the original owner-only private boundary. */
    private fun originalOwner(path:Path):Long {
        require(path.isAbsolute && path.normalize()==path && path.toRealPath()==path)
        val parent=path.parent
        require(parent.toRealPath()==parent && Files.isDirectory(parent,NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(parent,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwx------"))
        val uid=(Files.getAttribute(parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()
        if(uid!=UnixSystem().uid) {
            require(UnixSystem().uid==0L && uid!=0L &&
                parent.parent==GenerationRuntime.BASE.resolve("qualification-client-acquisitions") &&
                parent.fileName.toString().matches(Regex("qca-[a-f0-9]{12}")) &&
                (Files.getAttribute(parent.parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==uid &&
                Files.getPosixFilePermissions(parent.parent,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rwx------"))
        }
        require(Files.isRegularFile(path,NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==fileMode &&
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==uid &&
            (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L)
        return uid
    }
    private fun source(pin:ActivationInput,maximum:Int):ByteArray {
        require(hash.matches(pin.sha256))
        val path=Path.of(pin.path)
        require(path.isAbsolute && path.normalize()==path)
        originalOwner(path)
        require(maximum in 1..134217728 && Files.size(path) in 1..maximum)
        val bytes=Files.newInputStream(path,NOFOLLOW_LINKS).use {
            it.readNBytes(maximum+1) }.also { require(it.size in 1..maximum) }
        require(ReleaseLocks.sha256(bytes)==pin.sha256)
        return bytes
    }
    private fun archiveSha(path:Path,expected:String):Long {
        // Acquisition stores the pinned original under an opaque one-use ID; the
        // authenticated Sources stanza, not the staging basename, selects the tar.
        originalOwner(path)
        val size=Files.size(path)
        require(size in 1L..(1024L*1024*1024))
        val digest=MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path,NOFOLLOW_LINKS).use { input ->
            val buffer=ByteArray(65536)
            while(true) { val n=input.read(buffer); if(n<0) break; digest.update(buffer,0,n) }
        }
        require(digest.digest().joinToString("") { "%02x".format(it) }==expected)
        return size
    }
    /** Parse ONLY the authenticated main/source/Sources digest. Signed release text
     * cannot be a caller-authored cache entry, and duplicate SHA rows refuse. */
    internal fun distribution(release:String):String = when {
        release.lines().contains("Codename: sid") && release.lines().contains("Suite: unstable") -> "sid"
        release.lines().contains("Codename: trixie") -> "trixie"
        else -> error("Unrecognized signed Debian source distribution")
    }
    private fun sourceIndexBinding(release:String,compressed:Boolean):Pair<String,Long> {
        require(release.length in 1..4194304)
        distribution(release)
        val lines=release.lines(); val start=lines.indexOfFirst { it=="SHA256:" }
        require(start>=0 && lines.count { it=="SHA256:" }==1)
        val rows=lines.drop(start+1).takeWhile { it.startsWith(' ') }.map { it.trim().split(Regex("\\s+")) }
        val selected=if(compressed) "main/source/Sources.gz" else "main/source/Sources"
        val found=rows.filter { it.size==3 && it[2]==selected }
        require(found.size==1 && hash.matches(found.single()[0]))
        val size=found.single()[1].toLong()
        require(size in 1..134217728)
        return found.single()[0] to size
    }
    internal fun sourceIndexDigest(release:String):String=sourceIndexBinding(release,false).first
    private fun expandedIndex(bytes:ByteArray,maximum:Int):ByteArray {
        require(bytes.size in 1..64*1024*1024)
        val output=ByteArrayOutputStream()
        GZIPInputStream(ByteArrayInputStream(bytes)).use { gzip ->
            val chunk=ByteArray(65536)
            while(true) {
                val count=gzip.read(chunk);if(count<0) break
                require(count>0 && output.size().toLong()+count<=maximum)
                output.write(chunk,0,count)
            }
        }
        require(output.size()>0)
        return output.toByteArray()
    }
    /** Select the *compressed* amd64 binary index by the signed release's
     * published hash and size. amd64 index also includes Architecture: all. */
    internal fun packageIndexBinding(release:String):Pair<String,Long> {
        require(release.length in 1..4194304 && distribution(release)=="sid")
        val lines=release.lines();val start=lines.indexOf("SHA256:")
        require(start>=0 && lines.count { it=="SHA256:" }==1)
        val rows=lines.drop(start+1).takeWhile { it.startsWith(' ') }
            .map { it.trim().split(Regex("\\s+")) }.filter {
                it.size==3 && it[2]=="main/binary-amd64/Packages.gz" }
        require(rows.size==1 && hash.matches(rows.single()[0]))
        val size=rows.single()[1].toLong()
        require(size in 1L..(64L*1024*1024))
        return rows.single()[0] to size
    }
    /** Accept only exact 9.0.15-1 signed-index stanzas, not an arbitrary .deb,
     * a SHA-1 snapshot listing or the already-verified SOURCE tar as binary proof. */
    internal fun binaryPackageBinding(packages:String,name:String):QualificationSeafileBinaryPackageProof {
        require(packages.length in 1..268435456 && name in expectedBinary)
        val matches=packages.split(Regex("\\n\\s*\\n")).filter {
            it.lines().contains("Package: $name") }
        require(matches.size==1)
        val block=matches.single()
        fun field(key:String):String=block.lines().filter { it.startsWith("$key: ") }
            .single().removePrefix("$key: ")
        val version=field("Version");require(version=="9.0.15-1")
        val arch=field("Architecture")
        require(arch==if(name in setOf("seafile-cli","python3-seafile")) "all" else "amd64")
        require(field("Source") in setOf("seafile","seafile (9.0.15-1)"))
        val file=field("Filename")
        require(file=="pool/main/s/seafile/${name}_9.0.15-1_${arch}.deb")
        val size=field("Size").toLong();require(size in 1L..268435456L)
        val digest=field("SHA256");require(hash.matches(digest))
        return QualificationSeafileBinaryPackageProof(name,version,arch,file,digest,size)
    }
    /** Bind a general Debian runtime dependency to the SAME authenticated sid
     * Packages.gz. Never treat a source-package or a reviewed URL as a binary proof.
     * Version/architecture is selected from the signed stanza, not caller inventory. */
    private fun runtimePackage(block:String):QualificationSeafileBinaryPackageProof {
        val lines=block.lines()
        fun field(key:String):String? {
            val positions=lines.indices.filter { lines[it].startsWith("$key: ") }
            if(positions.isEmpty()) return null
            require(positions.size==1)
            val index=positions.single()
            return (listOf(lines[index].removePrefix("$key: ")) +
                lines.drop(index+1).takeWhile { it.startsWith(' ') || it.startsWith('\t') }
                    .map { it.trim() }).joinToString(" ")
        }
        val name=requireNotNull(field("Package"));require(packageName.matches(name))
        val version=requireNotNull(field("Version"))
        require(version.length in 1..128 && version.matches(Regex("[A-Za-z0-9.+:~_-]+")))
        val arch=requireNotNull(field("Architecture"));require(arch in setOf("amd64","all"))
        val file=requireNotNull(field("Filename"))
        // Debian pool filenames omit the epoch (e.g. libgmp10 2:6.3.0+dfsg-3).
        // Both version and filename remain pinned to this signed Packages stanza.
        val filenameVersions=setOf(version,version.replace(":","%3a"),version.substringAfter(':'))
        require(file.startsWith("pool/main/") && filenameVersions.any {
            file.endsWith("/${name}_${it}_${arch}.deb") })
        require(file.length in 25..512 && file.split('/').none { it==".." || it=="." })
        val size=requireNotNull(field("Size")).toLong();require(size in 1L..268435456L)
        val digest=requireNotNull(field("SHA256"));require(hash.matches(digest))
        // Only actual Depends and Pre-Depends are load-bearing, not Suggests/Recommends.
        val depends=listOfNotNull(field("Pre-Depends"),field("Depends")).flatMap { dependency ->
            dependency.split(',').map { it.trim() }.filter { it.isNotEmpty() } }
        require(depends.size<=256 && depends.all { it.length in 1..512 })
        return QualificationSeafileBinaryPackageProof(name,version,arch,file,digest,size,depends)
    }
    /** Caller requests concrete package names; ambiguity (multiple candidate versions)
     * is refused rather than silently picking latest or trusting an arbitrary .deb. */
    internal fun verifiedBinaryIndex(signedSource:QualificationSeafileUpstreamSelection,
        packagesGz:ActivationInput,names:Set<String>):List<QualificationSeafileBinaryPackageProof> {
        require(names.size in 4..512 && names.containsAll(expectedBinary) && names.all(packageName::matches))
        val index=authenticatedPackages(signedSource,packagesGz)
        val selected=index.split(Regex("\\n\\s*\\n")).asSequence().filter { block ->
            block.lineSequence().any { line -> line.startsWith("Package: ") &&
                line.removePrefix("Package: ") in names }
        }.map(::runtimePackage).toList()
        require(selected.size==names.size && selected.map { it.packageName }.toSet()==names &&
            selected.map { it.archiveSha256 }.toSet().size==selected.size)
        for(row in selected.filter { it.packageName in expectedBinary }) {
            val original=binaryPackageBinding(index,row.packageName)
            require(row.copy(depends=emptyList())==original)
        }
        dependencyClosure(selected)
        return selected.sortedBy { it.packageName }
    }
    /** Every strong dependency must have at least one concrete selected alternative
     * at a compatible version. Virtual provides, foreign architectures and unsupported
     * qualifiers are refused rather than claiming an ABI-compatible image. */
    internal fun dependencyClosure(rows:List<QualificationSeafileBinaryPackageProof>) {
        val selected=rows.associateBy { it.packageName }
        for(row in rows) for(group in row.depends) {
            val alternatives=group.split('|').map { it.trim() }
            require(alternatives.size in 1..16 && alternatives.any { alternative ->
                val match=Regex("^([a-z0-9][a-z0-9+.-]{0,127})(?::(amd64|any|native))?(?: \\((>=|<=|=|>>|<<) ([A-Za-z0-9.+:~_-]+)\\))?(?: \\[[^]]+\\])?(?: <[^>]+>)?$")
                    .matchEntire(alternative) ?: return@any false
                // Architecture/profile-restricted expressions are not silently
                // discarded: selection must include an unqualified concrete option.
                if('[' in alternative || Regex(" <[^>]+>$").containsMatchIn(alternative)) return@any false
                val actual=selected[match.groupValues[1]] ?: return@any false
                val qualifier=match.groupValues[2]
                if(qualifier.isNotEmpty() && qualifier!="any" && qualifier!="native" && qualifier!="amd64") return@any false
                val op=match.groupValues[3];if(op.isEmpty()) return@any true
                val cmp=debianCompare(actual.version,match.groupValues[4])
                when(op) { ">=" -> cmp>=0; "<=" -> cmp<=0; "=" -> cmp==0;
                    ">>" -> cmp>0; "<<" -> cmp<0; else -> false }
            }) { "Unclosed signed Debian dependency for ${row.packageName}: $group" }
        }
    }
    /** Debian policy version ordering: epoch, upstream and revision; tilde sorts
     * before end, letters before other punctuation, then numeric runs. */
    private fun debianCompare(a:String,b:String):Int {
        fun split(value:String):Triple<Long,String,String> {
            val epoch=value.substringBefore(':',"").takeIf { ':' in value }?.toLong() ?: 0L
            val rest=value.substringAfter(':',value)
            return Triple(epoch,rest.substringBeforeLast('-',rest),
                rest.substringAfterLast('-',"0"))
        }
        fun part(a:String,b:String):Int {
            var i=0;var j=0
            fun order(c:Char?):Int=when { c=='~' -> -1; c==null -> 0;
                c.isLetter() -> c.code; else -> c.code+256 }
            while(i<a.length || j<b.length) {
                while((i<a.length && !a[i].isDigit()) || (j<b.length && !b[j].isDigit())) {
                    val d=order(a.getOrNull(i).takeIf { it?.isDigit()==false })-
                        order(b.getOrNull(j).takeIf { it?.isDigit()==false })
                    if(d!=0) return d.signum()
                    if(i<a.length && !a[i].isDigit()) i++
                    if(j<b.length && !b[j].isDigit()) j++
                }
                while(i<a.length && a[i]=='0') i++
                while(j<b.length && b[j]=='0') j++
                val ai=i;val bj=j
                while(i<a.length && a[i].isDigit()) i++
                while(j<b.length && b[j].isDigit()) j++
                if(i-ai!=j-bj) return (i-ai).compareTo(j-bj)
                for(k in 0 until i-ai) if(a[ai+k]!=b[bj+k])
                    return a[ai+k].compareTo(b[bj+k])
            }
            return 0
        }
        val x=split(a);val y=split(b)
        return x.first.compareTo(y.first).takeIf { it!=0 } ?: part(x.second,y.second).takeIf { it!=0 }
            ?: part(x.third,y.third)
    }
    private fun Int.signum():Int=compareTo(0)
    private fun authenticatedPackages(source:QualificationSeafileUpstreamSelection,
        packagesGz:ActivationInput):String {
        val release=authenticatedRelease(source.inRelease)
        val proof=verifiedSource(source,release)
        val signed=release.decodeToString(throwOnInvalidSequence=true)
        val (sha,size)=packageIndexBinding(signed)
        val zipped=sourceBytes(packagesGz,64*1024*1024)
        require(zipped.size.toLong()==size && ReleaseLocks.sha256(zipped)==sha)
        historicalDisposition(proof,signed,sha)
        return expandedIndex(zipped,268435456).decodeToString(throwOnInvalidSequence=true)
    }
    /** Verifies every selected original against its unique signed package row;
     * this strict dependency path is separate from the legacy four-root proof. */
    fun verifyDependencyBinaries(selection:QualificationSeafileBinarySelection,
        names:Set<String>):List<QualificationSeafileBinaryPackageProof> {
        val rows=verifiedBinaryIndex(selection.signedSource,selection.packagesGz,names)
        require(selection.debs.size==rows.size && selection.debs.map { it.sha256 }.toSet()==
            rows.map { it.archiveSha256 }.toSet())
        for(row in rows) {
            val pin=selection.debs.single { it.sha256==row.archiveSha256 }
            require(archivePackageSha(Path.of(pin.path),row.archiveSha256)==row.archiveBytes)
        }
        return rows
    }
    /** Full signed-index dependency proof, including every real selected .deb.
     * No locally assembled tool may be signed from a four-root-only proof. */
    fun verifyDependencyBinaryProof(selection:QualificationSeafileBinarySelection,
        names:Set<String>):QualificationSeafileSignedBinaryProof {
        val rows=verifyDependencyBinaries(selection,names)
        val release=authenticatedRelease(selection.signedSource.inRelease)
        val source=verifiedSource(selection.signedSource,release)
        val signed=release.decodeToString(throwOnInvalidSequence=true)
        val (indexSha,_)=packageIndexBinding(signed)
        require(indexSha==selection.packagesGz.sha256)
        return QualificationSeafileSignedBinaryProof(originalSource=source,
            signedPackagesGzSha256=indexSha,
            historicalDispositionSha256=historicalDisposition(source,signed,indexSha),packages=rows)
    }
    /** Exact Debian source stanza; neither debian maintainer key nor repository
     * Homepage is mislabeled a Haiwen vendor signature. */
    internal fun originalTarBinding(sources:String,filename:String):Pair<String,Long> {
        require(sources.length in 1..134217728 &&
            filename.matches(Regex("seafile_9\\.0\\.15\\.orig\\.tar\\.(?:xz|gz)")))
        val matches=sources.split(Regex("\\n\\s*\\n")).filter { block ->
            block.lines().contains("Package: seafile") && block.lines().contains("Version: 9.0.15-1")
        }
        require(matches.size==1)
        val block=matches.single()
        require(block.lines().contains("Directory: pool/main/s/seafile") &&
            block.lines().contains("Homepage: https://github.com/haiwen/seafile") &&
            block.lines().any { it.startsWith("Binary: ") &&
                listOf("seafile-cli","seafile-daemon","python3-seafile").all { name ->
                    name in it.removePrefix("Binary: ").split(", ")
                } })
        val lines=block.lines(); val start=lines.indexOf("Checksums-Sha256:")
        require(start>=0)
        val rows=lines.drop(start+1).takeWhile { it.startsWith(' ') }
            .map { it.trim().split(Regex("\\s+")) }.filter { it.size==3 && it[2]==filename }
        require(rows.size==1 && hash.matches(rows.single()[0]))
        val size=rows.single()[1].toLong()
        require(size in 1L..(1024L*1024*1024))
        return rows.single()[0] to size
    }
    private fun originalTarName(sources:String):String {
        val candidates=sources.lineSequence().map { it.trim().split(Regex("\\s+")) }
            .filter { it.size==3 && it[2].matches(Regex("seafile_9\\.0\\.15\\.orig\\.tar\\.(?:xz|gz)")) }
            .map { it[2] }.distinct().toList()
        require(candidates.size==1)
        return candidates.single()
    }
    internal fun signedReleaseSqvCommand(signed:Path,authenticated:Path):List<String> {
        require(signed.isAbsolute && authenticated.isAbsolute &&
            authenticated!=signed && authenticated.fileName.toString()!="-")
        return listOf(sqv.toString(),"--keyring",keyring.toString(),
            "--output",authenticated.toString(),"--cleartext",signed.toString())
    }
    private fun authenticatedRelease(pin:ActivationInput):ByteArray {
        source(pin,4194304)
        require(Files.isRegularFile(sqv,NOFOLLOW_LINKS) && Files.isExecutable(sqv) &&
            (Files.getAttribute(sqv,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.isRegularFile(keyring,NOFOLLOW_LINKS) &&
            (Files.getAttribute(keyring,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(keyring,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rw-r--r--"))
        val mode=PosixFilePermissions.asFileAttribute(fileMode)
        val privateDir=Files.createTempDirectory("p0v3-seafile-debian-release-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        // sqv refuses an existing --output destination: reserve its private parent,
        // NOT the output file. Retain all three files and the directory on failure.
        val authenticated=privateDir.resolve("release.authenticated")
        val out=Files.createFile(privateDir.resolve("sqv.stdout"),mode)
        val err=Files.createFile(privateDir.resolve("sqv.stderr"),mode)
        val process=ProcessBuilder(signedReleaseSqvCommand(Path.of(pin.path),authenticated))
            .redirectOutput(out.toFile()).redirectError(err.toFile()).start()
        try {
            if(!process.waitFor(30,TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor()
                error("Debian archive signature validation timed out; retain protected diagnostics")
            }
            // sqv itself creates the output with its process umask (the selected rig
            // produced 0664). Its fresh 0700 parent is the private access boundary;
            // don't misreport a valid signature as failure or mutate the original.
            require(process.exitValue()==0 && Files.isRegularFile(authenticated,NOFOLLOW_LINKS) &&
                (Files.getAttribute(authenticated,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==UnixSystem().uid &&
                (Files.getAttribute(authenticated,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.getPosixFilePermissions(privateDir,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rwx------") &&
                Files.size(authenticated) in 1..4194304 &&
                Files.size(out) in 1..65536 && Files.size(err)<=65536) {
                "Debian archive signature refused; retain protected diagnostics"
            }
            return Files.readAllBytes(authenticated)
        } catch(e:InterruptedException) {
            process.destroyForcibly()
            Thread.currentThread().interrupt(); throw e
        }
        // Original 0600 diagnostics are deliberately retained, not replayed or publicly logged.
    }
    fun verify(selection:QualificationSeafileUpstreamSelection):QualificationSeafileUpstreamProof =
        verifiedSource(selection,authenticatedRelease(selection.inRelease))
    private fun verifiedSource(selection:QualificationSeafileUpstreamSelection,release:ByteArray):
        QualificationSeafileUpstreamProof {
        val sources=source(selection.sources,134217728)
        val compressed=sources.size>=2 && sources[0]==0x1f.toByte() && sources[1]==0x8b.toByte()
        val (indexSha,indexSize)=sourceIndexBinding(release.decodeToString(throwOnInvalidSequence=true),compressed)
        require(sources.size.toLong()==indexSize && selection.sources.sha256==indexSha)
        val sourceText=(if(compressed) expandedIndex(sources,134217728) else sources)
            .decodeToString(throwOnInvalidSequence=true)
        val (digest,size)=originalTarBinding(sourceText,originalTarName(sourceText))
        require(selection.originalTar.sha256==digest &&
            archiveSha(Path.of(selection.originalTar.path),digest)==size)
        return QualificationSeafileUpstreamProof(distribution=distribution(release.decodeToString(throwOnInvalidSequence=true)),
            inReleaseSha256=selection.inRelease.sha256,
            authenticatedReleaseSha256=ReleaseLocks.sha256(release),sourcesSha256=selection.sources.sha256,
            originalTarSha256=digest,originalTarBytes=size,
            archiveKeyringSha256=ReleaseLocks.sha256(Files.readAllBytes(keyring)))
    }
    /** Historical expiry is a bounded exact exception, never a general disablement
     * of apt Valid-Until checking. Root must publish this exact signed snapshot. */
    private fun historicalDisposition(source:QualificationSeafileUpstreamProof,
        signedRelease:String,packagesSha:String):String {
        require(Files.isRegularFile(historical,NOFOLLOW_LINKS) && historical.toRealPath()==historical &&
            (Files.getAttribute(historical.parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            (Files.getAttribute(historical,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            (Files.getAttribute(historical,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(historical,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rw-r--r--") && Files.size(historical) in 1..4096)
        val bytes=Files.readAllBytes(historical)
        val body=Json { ignoreUnknownKeys=false }.decodeFromString<QualificationSeafileHistoricalDisposition>(
            bytes.decodeToString(throwOnInvalidSequence=true))
        val actual=signedRelease.lines().filter { it.startsWith("Valid-Until: ") }.single()
            .removePrefix("Valid-Until: ")
        require(body.schemaVersion==1 && body.scope=="EXACT_HISTORICAL_SID_20250813_EXPIRED_REVIEW" &&
            source.distribution=="sid" && source.inReleaseSha256==body.signedInReleaseSha256 &&
            source.sourcesSha256==body.signedSourceIndexSha256 &&
            source.archiveKeyringSha256==body.archiveKeyringSha256 &&
            packagesSha==body.signedPackagesGzSha256 && body.signedValidUntil==actual &&
            // Debian signs UTC, which RFC_1123_DATE_TIME's strict zone parser rejects.
            // This is an EXACT exception, not a generalized date/freshness override.
            actual=="Wed, 20 Aug 2025 08:14:41 UTC" &&
            signedRelease.lines().single { it.startsWith("Date: ") }==
                "Date: Wed, 13 Aug 2025 08:14:41 UTC") {
            "Absent or mismatched reviewed EXACT expired historical Debian snapshot"
        }
        return ReleaseLocks.sha256(bytes)
    }
    /** Authenticated package selection for the producer BEFORE GET of the four
     * binary originals. The caller must retain the selected SHA256/Size rows and
     * exact Filename URLs; this never approves installed files or vendor signing. */
    internal fun verifiedBinaryIndex(signedSource:QualificationSeafileUpstreamSelection,
        packagesGz:ActivationInput):List<QualificationSeafileBinaryPackageProof> {
        val release=authenticatedRelease(signedSource.inRelease)
        val source=verifiedSource(signedSource,release)
        val signed=release.decodeToString(throwOnInvalidSequence=true)
        val (indexSha,indexSize)=packageIndexBinding(signed)
        val zipped=sourceBytes(packagesGz,64*1024*1024)
        require(zipped.size.toLong()==indexSize && ReleaseLocks.sha256(zipped)==indexSha)
        historicalDisposition(source,signed,indexSha)
        val index=expandedIndex(zipped,268435456).decodeToString(throwOnInvalidSequence=true)
        return expectedBinary.sorted().map { binaryPackageBinding(index,it) }
    }
    /** Original Debian binaries are authenticated by the signed index, not by
     * the derived first-party closure or the local acquisition file basenames. */
    fun verifyBinaries(selection:QualificationSeafileBinarySelection):QualificationSeafileSignedBinaryProof {
        require(selection.debs.size==expectedBinary.size)
        val rows=verifiedBinaryIndex(selection.signedSource,selection.packagesGz)
        require(selection.debs.map { it.sha256 }.toSet()==rows.map { it.archiveSha256 }.toSet())
        for(row in rows) {
            val pin=selection.debs.single { it.sha256==row.archiveSha256 }
            require(archivePackageSha(Path.of(pin.path),row.archiveSha256)==row.archiveBytes)
        }
        val release=authenticatedRelease(selection.signedSource.inRelease)
        val source=verifiedSource(selection.signedSource,release)
        val signed=release.decodeToString(throwOnInvalidSequence=true)
        return QualificationSeafileSignedBinaryProof(originalSource=source,
            signedPackagesGzSha256=selection.packagesGz.sha256,
            historicalDispositionSha256=historicalDisposition(source,signed,selection.packagesGz.sha256),packages=rows)
    }
    private fun sourceBytes(pin:ActivationInput,maximum:Int):ByteArray=source(pin,maximum)
    private fun archivePackageSha(path:Path,expected:String):Long =
        // A one-use acquisition ID is an opaque filename. Its content must match
        // the unique signed Package SHA256 and Size, not a caller-chosen .deb name.
        archiveShaFile(path,expected)
    private fun archiveShaFile(path:Path,expected:String):Long {
        require(hash.matches(expected))
        originalOwner(path)
        val size=Files.size(path);require(size in 1L..268435456L)
        val digest=MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path,NOFOLLOW_LINKS).use { input ->
            val chunk=ByteArray(65536)
            while(true) { val count=input.read(chunk);if(count<0) break;digest.update(chunk,0,count) }
        }
        require(digest.digest().joinToString("") { "%02x".format(it) }==expected)
        return size
    }
}
