package net.datamancy.platform

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

/** Source-only shape fixtures; fake metadata can NEVER satisfy verify(signed archive). */
class QualificationSeafileUpstreamSourceTest {
    private val digest="a".repeat(64)
    private val tar="seafile_9.0.15.orig.tar.xz"
    private val release="""Suite: trixie
Codename: trixie
SHA256:
 $digest 12345 main/source/Sources
 ${"b".repeat(64)} 12345 main/binary-amd64/Packages
"""
    private val source="""Package: seafile
Binary: seafile-daemon, seafile-cli, python3-seafile
Version: 9.0.15-1
Directory: pool/main/s/seafile
Homepage: https://github.com/haiwen/seafile
Checksums-Sha256:
 $digest 1024 $tar
 ${"c".repeat(64)} 1024 seafile_9.0.15-1.debian.tar.xz
"""
    @Test fun `sqv authenticates release bytes into distinct file not signer stdout or literal dash`() {
        val original=Path.of("/tmp/selected-signed-inrelease")
        val output=Path.of("/tmp/new-authenticated-release")
        assertEquals(listOf("/usr/bin/sqv","--keyring",
            "/usr/share/keyrings/debian-archive-keyring.pgp","--output",output.toString(),
            "--cleartext",original.toString()),
            QualificationSeafileUpstreamSource.signedReleaseSqvCommand(original,output))
        assertFails { QualificationSeafileUpstreamSource.signedReleaseSqvCommand(original,Path.of("-")) }
        assertFails { QualificationSeafileUpstreamSource.signedReleaseSqvCommand(original,Path.of("/tmp/-")) }
        assertFails { QualificationSeafileUpstreamSource.signedReleaseSqvCommand(original,original) }
    }
    @Test fun `archive-signed index selects exact original source tar not vendor signing`() {
        assertEquals(digest,QualificationSeafileUpstreamSource.sourceIndexDigest(release))
        val unstable=release.replace("Suite: trixie","Suite: unstable").replace("Codename: trixie","Codename: sid")
        assertEquals("sid",QualificationSeafileUpstreamSource.distribution(unstable))
        assertEquals(digest,QualificationSeafileUpstreamSource.sourceIndexDigest(unstable))
        assertEquals(digest to 1024L,QualificationSeafileUpstreamSource.originalTarBinding(source,tar))
        assertFails { QualificationSeafileUpstreamSource.sourceIndexDigest(release.replace("trixie","sid")) }
        assertFails { QualificationSeafileUpstreamSource.sourceIndexDigest(release+
            " $digest 12345 main/source/Sources\n") }
    }
    @Test fun `signed sid binary index binds exact Debian-built original deb not source hash`() {
        val sid=release.replace("Suite: trixie","Suite: unstable")
            .replace("Codename: trixie","Codename: sid")
            .replace("main/binary-amd64/Packages","main/binary-amd64/Packages.gz")
        assertEquals("b".repeat(64) to 12345L,
            QualificationSeafileUpstreamSource.packageIndexBinding(sid))
        assertFails { QualificationSeafileUpstreamSource.packageIndexBinding(sid.replace("sid","trixie")) }
        assertFails { QualificationSeafileUpstreamSource.packageIndexBinding(sid+
            " ${"b".repeat(64)} 12345 main/binary-amd64/Packages.gz\n") }
        val pkg="""Package: seafile-cli
Version: 9.0.15-1
Source: seafile (9.0.15-1)
Architecture: all
Filename: pool/main/s/seafile/seafile-cli_9.0.15-1_all.deb
Size: 12345
SHA256: ${"d".repeat(64)}
"""
        val parsed=QualificationSeafileUpstreamSource.binaryPackageBinding(pkg,"seafile-cli")
        assertEquals("d".repeat(64),parsed.archiveSha256)
        assertEquals("all",parsed.architecture)
        assertFails { QualificationSeafileUpstreamSource.binaryPackageBinding(pkg.replace("9.0.15-1","9.0.13-1"),"seafile-cli") }
        assertFails { QualificationSeafileUpstreamSource.binaryPackageBinding(pkg.replace("Source: seafile","Source: other"),"seafile-cli") }
        assertFails { QualificationSeafileUpstreamSource.binaryPackageBinding(pkg.replace("SHA256:","SHA1:"),"seafile-cli") }
        assertFails { QualificationSeafileUpstreamSource.binaryPackageBinding(pkg.replace("Architecture: all","Architecture: amd64"),"seafile-cli") }
        assertFails { QualificationSeafileUpstreamSource.binaryPackageBinding(pkg+"\n"+pkg,"seafile-cli") }
    }
    @Test fun `selected signed binary dependency closure requires concrete version compatible packages`() {
        // Pure selected-row fixtures. This does not authenticate a Debian release or
        // claim these are the real historical package versions.
        fun row(name:String,version:String,depends:List<String> = emptyList()) =
            QualificationSeafileBinaryPackageProof(name,version,"amd64",
                "pool/main/x/$name/${name}_${version}_amd64.deb",digest,1024,depends)
        val selected=listOf(row("seafile-daemon","9.0.15-1",
            listOf("python3:any (>= 3.13~) | python3.13", "libseafile0t64 (= 9.0.15-1)")),
            row("python3","3.13.5-1"),row("libseafile0t64","9.0.15-1"))
        QualificationSeafileUpstreamSource.dependencyClosure(selected)
        assertFails { QualificationSeafileUpstreamSource.dependencyClosure(selected.filterNot {
            it.packageName=="libseafile0t64" }) }
        assertFails { QualificationSeafileUpstreamSource.dependencyClosure(selected.map {
            if(it.packageName=="libseafile0t64") it.copy(version="9.0.14-1") else it }) }
        assertFails { QualificationSeafileUpstreamSource.dependencyClosure(selected.map {
            if(it.packageName=="seafile-daemon") it.copy(depends=listOf("python3:any (>= 3.14~)")) else it }) }
        assertFails { QualificationSeafileUpstreamSource.dependencyClosure(selected.map {
            if(it.packageName=="seafile-daemon") it.copy(depends=listOf("libseafile0t64 [arm64]")) else it }) }
    }
    @Test fun `source refuses different version package tar and duplicate claimed origin`() {
        assertFails { QualificationSeafileUpstreamSource.originalTarBinding(source.replace("9.0.15-1","9.0.14-1"),tar) }
        assertFails { QualificationSeafileUpstreamSource.originalTarBinding(source, "seafile_9.0.14.orig.tar.xz") }
        assertFails { QualificationSeafileUpstreamSource.originalTarBinding(source.replace("pool/main/s/seafile","pool/main/x/other"),tar) }
        assertFails { QualificationSeafileUpstreamSource.originalTarBinding(source.replace("https://github.com/haiwen/seafile","https://example.org/fake"),tar) }
        assertFails { QualificationSeafileUpstreamSource.originalTarBinding(source+"\n\n"+source,tar) }
    }
}
