package net.datamancy.platform

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Duration
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** A separately root-reviewed ORIGINAL source selection, not a caller-chosen URL,
 * self-signed provenance, SDK licence acceptance or QClient candidate inventory. */
@Serializable internal data class QualificationOfficialAsset(val id:String,val url:String,
    val expectedSha256:String,val expectedBytes:Long,val category:String,
    val publishedSha1:String="",val reviewedMetadataSha256:String="",
    val androidPackagePath:String="",val packageName:String="",
    val androidArchiveRoot:String="")
@Serializable internal data class QualificationOfficialContextFile(val assetId:String,
    val archiveFormat:String,val archiveMember:String,val imagePath:String,
    val installedSha256:String,val installedBytes:Long,val installedMode:Int,
    val origin:String,val generatedText:String="")
@Serializable internal data class QualificationOfficialPreliminaryDebMember(val packageName:String,
    val archiveMember:String,val relativeFile:String,val installedSha256:String,
    val installedBytes:Long,val installedMode:Int)
@Serializable internal data class QualificationOfficialSelection(val schemaVersion:Int=1,
    val purpose:String="OFFICIAL_QCLIENT_INPUTS",val sdkLicenseReviewed:Boolean,
    val sdkLicenseSha256:String,val assets:List<QualificationOfficialAsset>,
    val mode:String="VERIFIED_ORIGINALS",val contextFiles:List<QualificationOfficialContextFile> = emptyList(),
    val preliminaryDebMembers:List<QualificationOfficialPreliminaryDebMember> = emptyList(),
    val reviewedLicenseText:String="",val derivedClosureSha256:String="",
    val jdkParentPinnedImage:String="",val jdkParentReference:String="")
@Serializable internal data class QualificationOfficialAcquisitionRequest(val schemaVersion:Int=1,
    val id:String,val selectionSha256:String,val assetId:String?=null,
    val copyFromNamedSuccessfulPredecessors:Boolean=false)
@Serializable internal data class QualificationOfficialOriginalCopyEvidence(val schemaVersion:Int=1,
    val assetId:String,val category:String,val url:String,val selectedSha256:String,
    val sourceAcquisitionId:String,val sourceSelectionSha256:String,val sourceResultSha256:String,
    val sourceTransferAckSha256:String,val sourceWrapperAckSha256:String,
    val originalSha256:String,val bytes:Long,val newHttpAttempt:Boolean=false,
    val copyComplete:Boolean=true)
@Serializable internal data class QualificationOfficialTransferAck(val schemaVersion:Int=1,
    val id:String,val httpStatus:Int,val bytes:Long,val actualSha256:String,
    val actualSha1:String,val metadataObservationOnly:Boolean=false)
@Serializable internal data class QualificationOfficialAcquisitionResult(val schemaVersion:Int=1,
    val id:String,val selectedSha256:String,val artifacts:Map<String,String>,
    val sdkLicenseReviewed:Boolean=false,val materializedContextReady:Boolean=false,
    val metadataObservationOnly:Boolean=false,val stagedContextPath:String?=null)

internal fun interface QualificationOfficialTransport {
    fun open(url:URI):Pair<Int,java.io.InputStream>
}

/** Effectful bounded official download producer. Only the owner invokes this under
 * fresh q07/RSS/generation/native exclusion and capacity floors. Each HTTP attempt
 * has a one-use CREATE_NEW intent; the actual complete HTTP transfer ACK is durable
 * before checking expected semantic digest. No retry on lost ACK or mismatched SHA.
 * Stages a base context only for independently reviewed member/installed-file pins;
 * the base validator must accept the complete copy closure before readiness is issued.
 * Seafile producer trust, SDK ABI and native image identity remain separate gates.
 */
internal class QualificationClientOfficialAssetAcquisition(private val transport:QualificationOfficialTransport,
    private val floors:()->Unit,
    private val stageReviewedDerived:((QualificationReviewedDerivedCopyRequest)->ActivationInput)?=null) {
    companion object {
        /** Trusted, non-shell Python stdlib archive reader. Extracts only exact selected
         * regular members, with immutable CREATE_NEW destinations and byte quotas.
         * No tar extractall, path from an archive, package maintainer script or network. */
        private val extractor = """
import ctypes, hashlib, io, json, os, pathlib, posixpath, shutil, stat, struct, sys, tarfile, zipfile
plan_path, archive_path, context_path = sys.argv[1:]
plan=json.loads(pathlib.Path(plan_path).read_bytes())
assert set(plan)=={'files'} and 1<=len(plan['files'])<=200000
root=pathlib.Path(context_path)
assert root.is_absolute() and root.is_dir() and not root.is_symlink()
archive=pathlib.Path(archive_path)
assert archive.is_absolute() and archive.is_file() and not archive.is_symlink()
formats={row['archiveFormat'] for row in plan['files']}
assert len(formats)==1
format=next(iter(formats))
z=None;t=None
if format=='ZIP': z=zipfile.ZipFile(archive)
elif format in ('TAR_GZ','TAR_XZ'): t=tarfile.open(archive,mode='r:gz' if format=='TAR_GZ' else 'r:xz')
elif format=='DEB':
    source=archive.read_bytes();assert len(source) in range(9,268435457) and source[:8]==b'!<arch>\n'
    offset=8;found=[]
    while offset<len(source):
        assert offset+60<=len(source)
        header=source[offset:offset+60];assert header[58:60]==b'`\n'
        name=header[:16].decode('ascii').strip().rstrip('/')
        size=int(header[48:58].decode('ascii').strip())
        assert size>=0 and offset+60+size<=len(source)
        if name in ('data.tar.xz','data.tar.gz','data.tar.zst'):
            found.append((name,source[offset+60:offset+60+size]))
        offset+=60+size+(size%2)
    assert len(found)==1
    name,data=found[0]
    if name.endswith('.zst'):
        # Use the host's standard system libzstd, no package scripts or shell.
        # A missing ABI/library is an explicit execution prerequisite, not a
        # fallback to another package, an unchecked member or an unbounded pipe.
        lib=ctypes.CDLL('libzstd.so.1')
        class In(ctypes.Structure):
            _fields_=[('src',ctypes.c_void_p),('size',ctypes.c_size_t),('pos',ctypes.c_size_t)]
        class Out(ctypes.Structure):
            _fields_=[('dst',ctypes.c_void_p),('size',ctypes.c_size_t),('pos',ctypes.c_size_t)]
        lib.ZSTD_createDStream.restype=ctypes.c_void_p
        lib.ZSTD_initDStream.argtypes=(ctypes.c_void_p,)
        lib.ZSTD_initDStream.restype=ctypes.c_size_t
        lib.ZSTD_decompressStream.argtypes=(ctypes.c_void_p,ctypes.POINTER(Out),ctypes.POINTER(In))
        lib.ZSTD_decompressStream.restype=ctypes.c_size_t
        lib.ZSTD_freeDStream.argtypes=(ctypes.c_void_p,)
        lib.ZSTD_isError.argtypes=(ctypes.c_size_t,)
        lib.ZSTD_isError.restype=ctypes.c_uint
        compressed=ctypes.create_string_buffer(data)
        incoming=In(ctypes.cast(compressed,ctypes.c_void_p),len(data),0)
        stream=lib.ZSTD_createDStream();assert stream
        expanded=io.BytesIO()
        try:
            assert not lib.ZSTD_isError(lib.ZSTD_initDStream(stream))
            while True:
                block=ctypes.create_string_buffer(1048576)
                outgoing=Out(ctypes.cast(block,ctypes.c_void_p),len(block),0)
                previous=incoming.pos
                remaining=lib.ZSTD_decompressStream(stream,ctypes.byref(outgoing),ctypes.byref(incoming))
                assert not lib.ZSTD_isError(remaining)
                assert expanded.tell()+outgoing.pos<=1073741824
                available=int(next(line.split()[1] for line in pathlib.Path('/proc/meminfo').read_text().splitlines()
                                   if line.startswith('MemAvailable:')))*1024
                assert available>=17179869184+2*expanded.tell()+outgoing.pos
                expanded.write(ctypes.string_at(block,outgoing.pos))
                if incoming.pos==incoming.size and remaining==0:break
                assert incoming.pos>previous or outgoing.pos>0
                assert incoming.pos<incoming.size or outgoing.pos>0
            data=expanded.getvalue()
            assert data
        finally:lib.ZSTD_freeDStream(stream)
    t=tarfile.open(fileobj=io.BytesIO(data),mode='r:xz' if name.endswith('.xz') else
                   'r:gz' if name.endswith('.gz') else 'r:')
else: assert format in ('RAW','GENERATED')
seen=set();aliases={}
for row in plan['files']:
    assert set(row)=={'archiveFormat','archiveMember','sourcePath','installedBytes','installedSha256','installedMode','generatedText'}
    relative=row['sourcePath'];parts=relative.split('/')
    assert len(parts)>=3 and all(p not in ('','.', '..') for p in parts) and relative not in seen
    seen.add(relative)
    expected=row['installedBytes'];assert type(expected) is int and 0<expected<=17179869184
    signed=relative.startswith('assets/qualified-tools/seafile-v9.0.15/')
    executable=relative in ('assets/qualified-tools/seafile-v9.0.15/app/seaf-cli',
                            'assets/qualified-tools/seafile-v9.0.15/bin/seaf-daemon')
    assert row['installedMode']==(448 if executable else 384) if signed else row['installedMode'] in (420,493)
    member=row['archiveMember']
    def safe_target(current,link):
        assert link and not link.startswith('/') and '\x00' not in link
        assert all(p not in ('','.', '..') for p in current.removeprefix('./').split('/'))
        root=current.removeprefix('./').split('/')[0]
        target=posixpath.normpath(posixpath.join(posixpath.dirname(current),link))
        assert target.startswith(root+'/') and '..' not in target.split('/')
        return ('./' if current.startswith('./') else '')+target.removeprefix('./')
    if z is not None:
        follow=member;visited=set()
        for depth in range(9):
            assert follow not in visited;visited.add(follow)
            selected=[entry for entry in z.infolist() if entry.filename==follow]
            assert len(selected)==1 and not selected[0].is_dir()
            info=selected[0];kind=(info.external_attr>>16)&0o170000
            if kind==stat.S_IFLNK:
                assert info.file_size in range(1,513)
                follow=safe_target(follow,z.read(info).decode('utf-8','strict'))
                aliases[relative]=follow;assert len(aliases)<=256;continue
            assert kind in (0,stat.S_IFREG) and info.file_size==expected
            if row['installedMode']==493:
                # Only genuine executable headers from the selected official ZIP.
                # The single measured emulator glslangValidator has PT_INTERP but
                # vendor archive mode0644: require its exact reviewed copy path.
                mode=(info.external_attr>>16)&0o777
                exception=relative=='assets/android-sdk/emulator/lib64/vulkan/glslangValidator'
                assert mode&0o111 or exception and mode==0o644
                with z.open(info) as probe:head=probe.read(8192)
                runnable=head.startswith(b'#!')
                if head[:4]==b'\x7fELF' and len(head)>=64 and head[4]==2 and head[5]==1:
                    off=struct.unpack_from('<Q',head,32)[0]
                    width=struct.unpack_from('<H',head,54)[0]
                    count=struct.unpack_from('<H',head,56)[0]
                    runnable=runnable or width>=56 and count>0 and off+width*count<=len(head) and any(
                        struct.unpack_from('<I',head,off+width*i)[0]==3 for i in range(count))
                assert runnable
            stream=z.open(info);break
        else:raise AssertionError('Archive symlink depth exceeded')
    elif t is not None:
        follow=member;visited=set()
        for depth in range(9):
            assert follow not in visited;visited.add(follow)
            # dpkg data.tar conventionally stores ./usr/... while the reviewed
            # first-party member path is usr/...; allow only that exact alias for
            # DEB, never general normalization, traversal or duplicate matches.
            selected=[entry for entry in t.getmembers() if entry.name==follow or
                format=='DEB' and follow.startswith('usr/') and entry.name=='./'+follow]
            assert len(selected)==1
            info=selected[0]
            if info.issym():
                follow=safe_target(follow,info.linkname)
                aliases[relative]=follow;assert len(aliases)<=256;continue
            if info.islnk():
                target=info.linkname.removeprefix('./')
                assert target and not target.startswith('/') and '..' not in target.split('/')
                assert target.split('/')[0]==follow.removeprefix('./').split('/')[0]
                follow=('./' if follow.startswith('./') else '')+target
                aliases[relative]=follow;assert len(aliases)<=256;continue
            assert info.isfile() and info.size==expected
            stream=t.extractfile(info);assert stream is not None;break
        else:raise AssertionError('Archive symlink depth exceeded')
    elif format=='RAW':
        assert member=='' and archive.stat().st_size==expected
        stream=archive.open('rb');length=expected
    else:
        assert member=='' and row['generatedText']
        data=row['generatedText'].encode('utf-8');assert len(data)==expected
        stream=io.BytesIO(data)
    length=expected
    dest=root
    for index,part in enumerate(parts[:-1]):
        dest=dest/part
        private='/'.join(parts[:index+1])=='assets/qualified-tools/seafile-v9.0.15'
        if dest.exists() or dest.is_symlink():
            info=dest.lstat();assert stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            assert stat.S_IMODE(info.st_mode)==(0o700 if private else 0o755)
        else:
            dest.mkdir(mode=0o700 if private else 0o755)
            os.chmod(dest,0o700 if private else 0o755,follow_symlinks=False)
            assert stat.S_ISDIR(dest.lstat().st_mode) and not dest.is_symlink()
    path=dest/parts[-1];assert not path.exists() and not path.is_symlink()
    assert shutil.disk_usage(root).free>=10737418240+expected
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    digest=hashlib.sha256();count=0
    with stream,os.fdopen(fd,'wb') as output:
        while True:
            chunk=stream.read(min(1048576,length-count+1))
            if not chunk:break
            count+=len(chunk);assert count<=length
            assert shutil.disk_usage(root).free>=10737418240+len(chunk)
            digest.update(chunk);output.write(chunk)
        assert count==length and digest.hexdigest()==row['installedSha256']
        os.fchmod(output.fileno(),row['installedMode']);output.flush();os.fsync(output.fileno())
assert len(seen)==len(plan['files'])
if z is not None:z.close()
if t is not None:t.close()
print(json.dumps({'status':'SELECTED_REGULAR_BYTES_VERIFIED','resolvedLinks':aliases},sort_keys=True))
""".trimIndent()
        private val selectionRoot=Path.of("/mnt/media/p0-v3/release-trust/qualification-client-selections")
        internal fun selectionPath(sha:String):Path {
            require(sha.matches(Regex("[a-f0-9]{64}")))
            return selectionRoot.resolve("$sha.json")
        }
        /** Only the independently reviewed Chromium-1187 CDN redirect, never an
         * arbitrary same-host ZIP path or opaque query-bearing replacement. */
        internal fun approvedChromiumRedirect(original:URI,next:URI):Boolean =
            original.host in setOf("cdn.playwright.dev","playwright.azureedge.net") &&
            original.path=="/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip" &&
            next.scheme=="https" && next.host=="playwright.download.prss.microsoft.com" &&
            next.path==original.path && next.rawQuery==null && next.userInfo==null &&
            next.port==-1 && next.fragment==null
        private fun openOfficial(uri:URI):Pair<Int,java.io.InputStream> {
            val client=HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(20)).build()
            var selected=uri
            repeat(3) { hop ->
                val response=client.send(HttpRequest.newBuilder(selected).timeout(Duration.ofMinutes(20))
                    .header("Accept-Encoding","identity").GET().build(),HttpResponse.BodyHandlers.ofInputStream())
                if(response.statusCode() !in setOf(301,302,307,308))
                    return response.statusCode() to response.body()
                response.body().close()
                // GitHub release assets use expiring HTTPS redirect URLs. Never retain
                // their signed query as a credential or accept a caller-supplied host.
                require(hop<2 && uri.host in setOf("github.com","snapshot.debian.org",
                    "cdn.playwright.dev","playwright.azureedge.net")) {
                    "Unexpected official source redirect"
                }
                val next=selected.resolve(response.headers().firstValue("location").orElseThrow())
                val permitted=when(uri.host) {
                    "github.com" -> setOf("github.com","release-assets.githubusercontent.com",
                        "objects.githubusercontent.com")
                    "snapshot.debian.org" -> setOf("snapshot.debian.org")
                    else -> setOf("cdn.playwright.dev","playwright.azureedge.net",
                        "playwright.download.prss.microsoft.com")
                }
                require(next.scheme=="https" && next.host in permitted &&
                    next.port==-1 && next.userInfo==null && next.fragment==null &&
                    next.path.startsWith("/") && (uri.host!="snapshot.debian.org" ||
                    next.path.startsWith("/archive/debian/") || next.path.startsWith("/file/")) &&
                    (uri.host !in setOf("cdn.playwright.dev","playwright.azureedge.net") ||
                        approvedChromiumRedirect(uri,next)))
                selected=next
            }
            error("Official source redirect depth exceeded")
        }
        fun real(floors:()->Unit,
            stageReviewedDerived:((QualificationReviewedDerivedCopyRequest)->ActivationInput)?=null)=
            QualificationClientOfficialAssetAcquisition(
                QualificationOfficialTransport(::openOfficial),floors,stageReviewedDerived)
    }
    private val json=Json { encodeDefaults=true; ignoreUnknownKeys=false }
    private val hash=Regex("[a-f0-9]{64}")
    private val sha1=Regex("[a-f0-9]{40}")
    private val metadataKinds=setOf("ANDROID_REPOSITORY_METADATA","ANDROID_SYSTEM_IMAGE_METADATA",
        "JDK_UPSTREAM_METADATA","CHROMIUM_UPSTREAM_METADATA","DONETICK_RELEASE_METADATA",
        "SEAFILE_DEBIAN_INRELEASE","SEAFILE_DEBIAN_SOURCES","SEAFILE_DEBIAN_PACKAGES")
    private val metadataUrls=mapOf(
        "ANDROID_REPOSITORY_METADATA" to "https://dl.google.com/android/repository/repository2-3.xml",
        "ANDROID_SYSTEM_IMAGE_METADATA" to "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml",
        "JDK_UPSTREAM_METADATA" to "https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&jvm_impl=hotspot&os=linux",
        "DONETICK_RELEASE_METADATA" to "https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74",
        "SEAFILE_DEBIAN_INRELEASE" to "https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/InRelease",
        "SEAFILE_DEBIAN_SOURCES" to "https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/source/Sources.gz",
        "SEAFILE_DEBIAN_PACKAGES" to "https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/binary-amd64/Packages.gz")
    private val chromiumIndex=Regex("https://raw\\.githubusercontent\\.com/microsoft/playwright/[a-f0-9]{40}/packages/playwright-core/browsers\\.json")
    private val chromiumArchive=Regex("https://(?:cdn\\.playwright\\.dev/dbazure/download/playwright|playwright\\.azureedge\\.net)/builds/chromium/1187/chromium-linux\\.zip")
    private val jdkArchive=Regex("https://github\\.com/adoptium/temurin21-binaries/releases/download/jdk-21\\.[0-9]+\\.[0-9]+(?:\\+|%2[Bb])[0-9]+/OpenJDK21U-jdk_x64_linux_hotspot_21\\.[0-9]+\\.[0-9]+_[0-9]+\\.tar\\.gz")
    private val mode=PosixFilePermissions.fromString("rwx------")
    private val localClosureAssetId="first-party-local-seafile-closure"
    private val signerFiles=setOf("signed-producer-closure.json","signed-producer-key.pem",
        "signed-producer-closure.sig")
    private val localRoot="/opt/qualified-tools/seafile-v9.0.15/"
    private fun selection(rawExpected:String):QualificationOfficialSelection {
        require(hash.matches(rawExpected))
        val selected=selectionPath(rawExpected)
        val parent=selected.parent
        require(parent.parent.toRealPath()==parent.parent &&
            (Files.getAttribute(parent.parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(parent.parent,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwxr-xr-x") &&
            parent.toRealPath()==parent &&
            (Files.getAttribute(parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(parent,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rwxr-xr-x") &&
            selected.toRealPath()==selected && Files.isRegularFile(selected,NOFOLLOW_LINKS) &&
            (Files.getAttribute(selected,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            (Files.getAttribute(selected,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(selected,NOFOLLOW_LINKS)==PosixFilePermissions.fromString("rw-r--r--") &&
            Files.size(selected) in 1..4194304)
        val bytes=Files.readAllBytes(selected)
        require(ReleaseLocks.sha256(bytes)==rawExpected)
        return json.decodeFromString<QualificationOfficialSelection>(bytes.decodeToString(throwOnInvalidSequence=true))
            .also(::validate)
    }
    internal fun validate(value:QualificationOfficialSelection) {
        require(value.schemaVersion==1 && value.purpose=="OFFICIAL_QCLIENT_INPUTS" &&
            value.mode in setOf("METADATA_OBSERVATION","DONETICK_APK_VERIFICATION",
                "VERIFIED_ORIGINALS","SIGNED_PROVIDER_ORIGINALS","SIGNED_QT_XCB_ORIGINALS") &&
            value.assets.size in 1..256 && value.assets.map { it.id }.distinct().size==value.assets.size)
        if(value.mode=="METADATA_OBSERVATION") {
            require(value.contextFiles.isEmpty() && value.preliminaryDebMembers.isEmpty() &&
                value.reviewedLicenseText=="" &&
                !value.sdkLicenseReviewed && value.sdkLicenseSha256=="" &&
                value.derivedClosureSha256=="" && value.jdkParentPinnedImage=="" &&
                value.jdkParentReference=="" &&
                value.assets.all { it.category in metadataKinds }) {
                "Observation cannot accept SDK licence or download unreviewed archives"
            }
        } else if(value.mode=="DONETICK_APK_VERIFICATION") {
            require(!value.sdkLicenseReviewed && value.sdkLicenseSha256=="" &&
                value.contextFiles.isEmpty() && value.preliminaryDebMembers.isEmpty() &&
                value.reviewedLicenseText=="" && value.derivedClosureSha256=="" &&
                value.jdkParentPinnedImage=="" && value.jdkParentReference=="" &&
                value.assets.map { it.id to it.category }.toSet()==setOf(
                    "donetick-release" to "DONETICK_RELEASE_METADATA",
                    "donetick-apk" to "DONETICK_APK") &&
                value.assets.size==2 && value.assets.all { hash.matches(it.expectedSha256) &&
                    it.expectedBytes in 1..(64L*1024*1024) } &&
                value.assets.single { it.category=="DONETICK_RELEASE_METADATA" }.let { source ->
                    source.expectedSha256=="ee943de3142027aa76e472ddf8b9c74fc71f9d687e71af1ef10ca64ec66a31a5" &&
                    source.expectedBytes==15399L } &&
                value.assets.single { it.category=="DONETICK_APK" }.let { apk ->
                    apk.expectedBytes==38951580L && apk.url==
                        "https://github.com/donetick/donetick/releases/download/v0.1.74/app-release.apk" }) {
                "APK-only verification requires exact reviewed metadata and APK, never SDK licence consent"
            }
        } else if(value.mode in setOf("SIGNED_PROVIDER_ORIGINALS","SIGNED_QT_XCB_ORIGINALS")) {
            // Each review is a disjoint, exact signed sid original scope; no SDK
            // licence, re-download of prior originals or materialized build context.
            val expected=if(value.mode=="SIGNED_PROVIDER_ORIGINALS")
                setOf("libxtst6","libxkbfile1","x11-common","lsb-base","sysvinit-utils")
                else setOf("libice6","libsm6")
            require(!value.sdkLicenseReviewed && value.sdkLicenseSha256=="" &&
                value.reviewedLicenseText=="" && value.contextFiles.isEmpty() &&
                value.preliminaryDebMembers.isEmpty() && value.derivedClosureSha256=="" &&
                value.jdkParentPinnedImage=="" && value.jdkParentReference=="" &&
                value.assets.map { it.packageName }.toSet()==expected &&
                value.assets.size==expected.size && value.assets.all {
                    it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" &&
                        it.id=="deb-${it.packageName}" }) {
                "Signed X11 originals must match their disjoint reviewed package scope"
            }
        } else {
            require(value.sdkLicenseReviewed && hash.matches(value.sdkLicenseSha256) &&
                value.assets.any { it.category=="ANDROID_REPOSITORY_METADATA" } &&
                (value.contextFiles.isEmpty() && value.assets.none { it.category=="ANDROID_SDK_ARCHIVE" } ||
                    value.reviewedLicenseText.encodeToByteArray().let {
                        it.size in 1..4194304 && ReleaseLocks.sha256(it)==value.sdkLicenseSha256 })) {
                "Reviewed explicit Android SDK licence and official sources required"
            }
        }
        require(value.contextFiles.size<=200000 &&
            (value.contextFiles.isEmpty() || value.preliminaryDebMembers.isEmpty()) &&
            (value.preliminaryDebMembers.isEmpty() || value.mode=="VERIFIED_ORIGINALS" &&
                value.contextFiles.isEmpty() && value.derivedClosureSha256.isEmpty()) &&
            value.contextFiles.map { it.imagePath }.distinct().size==value.contextFiles.size &&
            value.contextFiles.map { contextSourcePath(it.imagePath) }.distinct().size==value.contextFiles.size)
        if(value.contextFiles.isNotEmpty()) {
            val paths=value.contextFiles.map { it.imagePath }.toSet()
            val required=QualificationClientImageBuild.toolPaths.values.toSet() +
                setOf("/usr/bin/python3", "/usr/lib/x86_64-linux-gnu/libnss3.so",
                    "/usr/lib/x86_64-linux-gnu/libnspr4.so",
                    "/opt/qualified-tools/jmods/jdk.compiler.jmod") +
                listOf(34,36).flatMap { api -> listOf("", "-reader").flatMap { role ->
                    listOf("/opt/android-avd/p0v3-api$api$role.ini",
                        "/opt/android-avd/p0v3-api$api$role.avd/config.ini") } }
            val sdkPackages=setOf("platform-tools","build-tools;36.0.0","emulator",
                "cmdline-tools;latest",
                "platforms;android-34","platforms;android-36",
                "system-images;android-34;google_apis;x86_64",
                "system-images;android-36;google_apis;x86_64")
            require(paths.containsAll(required) &&
                value.assets.filter { it.category=="ANDROID_SDK_ARCHIVE" }
                    .map { it.androidPackagePath }.toSet()==sdkPackages &&
                value.assets.count { it.category=="ANDROID_SDK_ARCHIVE" }==sdkPackages.size &&
                value.assets.count { it.category=="ANDROID_REPOSITORY_METADATA" }==1 &&
                value.assets.count { it.category=="ANDROID_SYSTEM_IMAGE_METADATA" }==1 &&
                setOf("SEAFILE_DEBIAN_INRELEASE","SEAFILE_DEBIAN_SOURCES",
                    "SEAFILE_ORIGINAL_TAR","SEAFILE_DEBIAN_PACKAGES").all { kind ->
                    value.assets.count { it.category==kind }==1 } &&
                hash.matches(value.derivedClosureSha256) &&
                // Historical field names are retained for existing callers. These
                // now designate the real Debian trixie OCI parent, not an imagined
                // Temurin trixie JDK image. The full JDK21 is separately acquired
                // and installed from the authenticated Adoptium archive below.
                value.jdkParentPinnedImage.matches(Regex(
                    "docker\\.io/library/debian@sha256:[a-f0-9]{64}")) &&
                value.jdkParentReference=="docker.io/library/debian:trixie" &&
                value.assets.count { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" } in 4..240 &&
                listOf("CHROMIUM_UPSTREAM_METADATA","CHROMIUM_ARCHIVE",
                    "JDK_UPSTREAM_METADATA","JDK21_ARCHIVE").all { kind ->
                    value.assets.count { it.category==kind }==1 } &&
                value.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
                    .map { it.packageName }.distinct().size==
                    value.assets.count { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" } &&
                value.contextFiles.any { it.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/") }) {
                "Incomplete reviewed source-to-installed-file context; no partial context staging"
            }
        }
        if(value.contextFiles.isNotEmpty()) require(value.contextFiles.count {
            it.imagePath.startsWith(localRoot) } in 9..515 &&
            value.contextFiles.filter { it.assetId==localClosureAssetId }.map {
                it.imagePath.removePrefix(localRoot) }.toSet()==signerFiles &&
            value.contextFiles.count { it.assetId==localClosureAssetId }==3)
        if(value.preliminaryDebMembers.isNotEmpty()) {
            val rows=value.preliminaryDebMembers
            val selected=value.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
            require(rows.size in 6..512 && selected.size in 5..240 &&
                selected.map { it.packageName }.toSet().containsAll(setOf(
                    "seafile-cli","seafile-daemon","python3-seafile","libseafile0t64",
                    "python3-searpc")) &&
                setOf("SEAFILE_DEBIAN_INRELEASE","SEAFILE_DEBIAN_SOURCES",
                    "SEAFILE_ORIGINAL_TAR","SEAFILE_DEBIAN_PACKAGES").all { kind ->
                    value.assets.count { it.category==kind }==1 } &&
                rows.map { it.relativeFile }.toSet().size==rows.size &&
                rows.map { it.packageName to it.archiveMember }.toSet().size==rows.size &&
                selected.map { it.packageName }.toSet().containsAll(rows.map { it.packageName }) &&
                rows.map { it.relativeFile }.toSet().containsAll(setOf("app/seaf-cli","bin/seaf-daemon",
                    "python/seafile/__init__.py","python/seafile/rpcclient.py",
                    "python/pysearpc/__init__.py")) &&
                rows.any { it.relativeFile.startsWith("lib/") &&
                    (it.relativeFile.endsWith(".so") || it.relativeFile.contains(Regex("\\.so\\.[0-9]"))) } &&
                rows.all { row -> row.relativeFile.matches(Regex(
                    "(?:app|bin|lib|python)/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*")) &&
                    row.archiveMember.startsWith("usr/") &&
                    row.archiveMember.split('/').none { it=="" || it=="." || it==".." } &&
                    hash.matches(row.installedSha256) && row.installedBytes in 1..268435456 &&
                    row.installedMode==(if(row.relativeFile in setOf("app/seaf-cli","bin/seaf-daemon")) 448 else 384)
                }) { "Preliminary Debian member selection is not an exact first-party local prefix" }
        }
        for(file in value.contextFiles) {
            require((file.assetId in value.assets.map { it.id } ||
                file.assetId==localClosureAssetId && file.imagePath.startsWith(localRoot) &&
                file.archiveMember in signerFiles) &&
                file.archiveFormat in setOf("ZIP","TAR_GZ","TAR_XZ","DEB","RAW","LOCAL_VERIFIED",
                    "AVD_GENERATED") &&
                (if(file.archiveFormat=="AVD_GENERATED") file.installedSha256=="" &&
                    file.installedBytes==0L else file.installedSha256.matches(hash) &&
                    file.installedBytes in 1..(16L*1024*1024*1024)) &&
                file.installedMode in setOf(384,448,420,493) && file.origin in setOf(
                    "vendor-source","distribution-package","first-party-derived"))
            val prefix=listOf("/usr/" to "assets/native/usr/",
                "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/" to
                    "assets/chromium-1187/chrome-linux/",
                "/opt/qualified-tools/" to "assets/qualified-tools/",
                "/opt/android-sdk/" to "assets/android-sdk/",
                "/opt/android-avd/" to "assets/android-avd/")
            val selected=prefix.singleOrNull { file.imagePath.startsWith(it.first) }
            val source=value.assets.singleOrNull { it.id==file.assetId }
            require(when {
                file.imagePath.startsWith("/usr/") -> source?.category=="SEAFILE_DEBIAN_BINARY_PACKAGE"
                file.imagePath.startsWith("/mnt/media/p0-v3/cache/ms-playwright/") ->
                    source?.category=="CHROMIUM_ARCHIVE"
                file.imagePath=="/opt/qualified-tools/bin/certutil" ->
                    source?.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" &&
                        source.packageName=="libnss3-tools"
                file.imagePath.startsWith("/opt/qualified-tools/") &&
                    !file.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/") ->
                    source?.category=="JDK21_ARCHIVE"
                file.imagePath.startsWith("/opt/android-sdk/") -> source?.category=="ANDROID_SDK_ARCHIVE"
                file.imagePath.startsWith("/opt/android-avd/") ->
                    source?.category=="ANDROID_SDK_ARCHIVE" &&
                        source.androidPackagePath=="cmdline-tools;latest"
                file.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/") ->
                    file.archiveFormat=="LOCAL_VERIFIED" &&
                        file.origin=="first-party-derived" &&
                        file.archiveMember==file.imagePath.removePrefix(localRoot) &&
                        (file.assetId==localClosureAssetId && file.archiveMember in signerFiles &&
                            source==null || source?.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" &&
                            file.archiveMember !in signerFiles)
                else -> false
            }) { "Installed destination cannot be attributed to an unrelated original" }
            val signed=file.imagePath.startsWith("/opt/qualified-tools/seafile-v9.0.15/")
            require(file.origin==when(source?.category) {
                "SEAFILE_DEBIAN_BINARY_PACKAGE" -> if(signed) "first-party-derived" else "distribution-package"
                null -> if(file.assetId==localClosureAssetId && signed &&
                    file.archiveMember in signerFiles) "first-party-derived" else error("Foreign local signer")
                "ANDROID_SDK_ARCHIVE" -> if(file.archiveFormat=="AVD_GENERATED")
                    "first-party-derived" else "vendor-source"
                "CHROMIUM_ARCHIVE","JDK21_ARCHIVE" -> "vendor-source"
                else -> error("Foreign installed source origin")
            })
            val member=file.archiveMember.removePrefix("./")
            require(when(source?.category) {
                "SEAFILE_DEBIAN_BINARY_PACKAGE" -> if(signed) file.archiveFormat=="LOCAL_VERIFIED" &&
                    file.archiveMember !in signerFiles else file.archiveFormat=="DEB" &&
                    (member==(if(file.imagePath=="/opt/qualified-tools/bin/certutil")
                        "usr/bin/certutil" else file.imagePath.removePrefix("/")) ||
                        file.imagePath=="/usr/bin/python3" &&
                        member.matches(Regex("usr/bin/python3\\.[0-9]+")) &&
                        source.packageName.matches(Regex("python3\\.[0-9]+-minimal")))
                "CHROMIUM_ARCHIVE" -> file.archiveFormat=="ZIP" &&
                    member=="chrome-linux/"+file.imagePath.substringAfter("/chrome-linux/")
                "JDK21_ARCHIVE" -> file.archiveFormat=="TAR_GZ" &&
                    member.matches(Regex("jdk-21\\.[0-9]+\\.[0-9]+\\+[0-9]+/"+
                        Regex.escape(file.imagePath.removePrefix("/opt/qualified-tools/"))))
                "ANDROID_SDK_ARCHIVE" -> (file.archiveFormat=="ZIP" &&
                    source.androidPackagePath.let { pkg ->
                        val installedRoot=when {
                            pkg=="platform-tools" -> "/opt/android-sdk/platform-tools/"
                            pkg=="emulator" -> "/opt/android-sdk/emulator/"
                            pkg=="cmdline-tools;latest" -> "/opt/android-sdk/cmdline-tools/latest/"
                            pkg=="build-tools;36.0.0" -> "/opt/android-sdk/build-tools/36.0.0/"
                            pkg.startsWith("platforms;") -> "/opt/android-sdk/platforms/${pkg.substringAfter(';')}/"
                            pkg.startsWith("system-images;") ->
                                "/opt/android-sdk/system-images/${pkg.substringAfter(';').replace(';','/')}/"
                            else -> error("Unreviewed SDK package path")
                        }
                        file.imagePath.startsWith(installedRoot) &&
                            member==source.androidArchiveRoot+file.imagePath.removePrefix(installedRoot)
                    } || file.archiveFormat=="AVD_GENERATED" &&
                    file.imagePath.startsWith("/opt/android-avd/") && member=="")
                "ANDROID_REPOSITORY_METADATA","ANDROID_SYSTEM_IMAGE_METADATA" -> false
                null -> file.assetId==localClosureAssetId && signed &&
                    file.archiveFormat=="LOCAL_VERIFIED" && file.archiveMember in signerFiles
                else -> false
            }) { "Installed bytes must name an exact member of their selected original: ${file.imagePath} (${file.assetId}, ${file.archiveMember})" }
            require(selected!=null && file.imagePath.removePrefix(selected.first).split('/').none {
                it.isEmpty() || it=="." || it==".." } &&
                file.installedMode==(if(signed) {
                    if(file.imagePath in setOf(
                            "/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli",
                            "/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon")) 448 else 384
                } else if(file.imagePath in QualificationClientImageBuild.toolPaths.values &&
                    file.imagePath !in setOf(
                        "/opt/android-sdk/system-images/android-34/google_apis/x86_64/system.img",
                        "/opt/android-sdk/system-images/android-36/google_apis/x86_64/system.img",
                        "/opt/qualified-tools/seafile-v9.0.15/python/seafile/__init__.py",
                        "/opt/qualified-tools/seafile-v9.0.15/python/seafile/rpcclient.py",
                        "/opt/qualified-tools/seafile-v9.0.15/python/pysearpc/__init__.py",
                        "/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.json",
                        "/opt/qualified-tools/seafile-v9.0.15/signed-producer-key.pem",
                        "/opt/qualified-tools/seafile-v9.0.15/signed-producer-closure.sig") ||
                    file.imagePath=="/usr/bin/python3" ||
                    file.imagePath in QualificationClientExecutablePaths.additional ||
                    file.imagePath.startsWith("/opt/qualified-tools/bin/") ||
                    file.imagePath in setOf("/opt/qualified-tools/lib/jspawnhelper",
                        "/opt/qualified-tools/lib/jexec",
                        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64",
                        "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome_crashpad_handler") ||
                    file.imagePath.startsWith("/opt/android-sdk/cmdline-tools/latest/bin/") ||
                    file.imagePath.matches(Regex("/usr/bin/python3\\.[0-9]+")) ||
                    file.imagePath.matches(Regex(
                        "/opt/android-sdk/emulator/bin64/(?:crashpad_handler|emulator-check)"))) 493 else 420) &&
                file.generatedText.isEmpty() &&
                (file.archiveFormat!="LOCAL_VERIFIED" || signed) &&
                file.archiveMember.length<=512 &&
                (file.archiveFormat=="RAW" || file.archiveFormat=="AVD_GENERATED" ||
                    file.archiveMember.isNotBlank() && file.archiveMember.split('/').none {
                        it==".." || it.isEmpty() }) &&
                (!file.imagePath.startsWith("/usr/") || file.origin=="distribution-package") &&
                (!file.imagePath.startsWith("/opt/android-avd/") ||
                    file.origin=="first-party-derived" && file.installedMode==420) &&
                (file.archiveFormat!="AVD_GENERATED" || file.origin=="first-party-derived")) {
                "Invalid installed context row: ${file.imagePath} (${file.assetId}, ${file.archiveMember}, mode=${file.installedMode})"
            }
        }
        for(asset in value.assets) {
            require(asset.id.matches(Regex("(?:deb-[a-z][a-z0-9+.-]{1,79}|[a-z][a-z0-9-]{1,63})")))
            if(value.mode=="METADATA_OBSERVATION") {
                require(asset.expectedSha256=="" && asset.expectedBytes==0L &&
                    asset.publishedSha1=="" && asset.reviewedMetadataSha256=="" &&
                    asset.androidPackagePath=="" && asset.packageName=="" &&
                    asset.androidArchiveRoot=="" &&
                    (asset.url==metadataUrls[asset.category] ||
                        asset.category=="CHROMIUM_UPSTREAM_METADATA" && chromiumIndex.matches(asset.url)))
            } else {
                require(asset.expectedBytes in 1..(8L*1024*1024*1024) &&
                    (hash.matches(asset.expectedSha256) || (asset.category=="ANDROID_SDK_ARCHIVE" &&
                        asset.expectedSha256=="" && sha1.matches(asset.publishedSha1) &&
                        hash.matches(asset.reviewedMetadataSha256))))
                if(asset.category !in setOf("ANDROID_SDK_ARCHIVE","CHROMIUM_ARCHIVE","JDK21_ARCHIVE"))
                    require(asset.publishedSha1=="" && asset.reviewedMetadataSha256=="" &&
                        asset.androidPackagePath=="")
                else if(asset.category=="ANDROID_SDK_ARCHIVE") require(asset.androidPackagePath.matches(Regex(
                    "(?:platform-tools|build-tools;36\\.0\\.0|emulator|cmdline-tools;latest|platforms;android-(?:34|36)|system-images;android-(?:34|36);google_apis;x86_64)")) &&
                    (value.contextFiles.isEmpty() && asset.androidArchiveRoot=="" ||
                        asset.androidArchiveRoot.matches(Regex(
                            "[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/"))) &&
                    asset.androidArchiveRoot.split('/').filter { it.isNotEmpty() }.none {
                        it=="." || it==".." })
                else require(asset.publishedSha1=="" && hash.matches(asset.reviewedMetadataSha256) &&
                    asset.androidPackagePath=="")
                require(asset.category=="ANDROID_SDK_ARCHIVE" || asset.androidArchiveRoot=="")
                require(if(asset.category=="SEAFILE_DEBIAN_BINARY_PACKAGE")
                    asset.packageName.matches(Regex("[a-z][a-z0-9+.-]{1,79}")) &&
                        asset.id=="deb-${asset.packageName}" else asset.packageName=="")
            }
            val uri=URI(asset.url)
            require(uri.scheme=="https" && uri.userInfo==null && uri.port==-1 &&
                (uri.rawQuery==null || (asset.category=="JDK_UPSTREAM_METADATA" &&
                    uri.host=="api.adoptium.net" && uri.rawQuery==
                    "architecture=x64&image_type=jdk&jvm_impl=hotspot&os=linux")) &&
                uri.fragment==null && uri.path.startsWith("/") &&
                uri.host in when(asset.category) {
                    "ANDROID_REPOSITORY_METADATA","ANDROID_SYSTEM_IMAGE_METADATA",
                    "ANDROID_SDK_LICENSE_METADATA","ANDROID_SDK_ARCHIVE" -> setOf("dl.google.com")
                    "CHROMIUM_UPSTREAM_METADATA" -> setOf("raw.githubusercontent.com")
                    "CHROMIUM_ARCHIVE" -> setOf("cdn.playwright.dev","playwright.azureedge.net")
                    "JDK21_ARCHIVE" -> setOf("github.com")
                    "JDK_UPSTREAM_METADATA" -> setOf("api.adoptium.net")
                    "DONETICK_RELEASE_METADATA" -> setOf("api.github.com")
                    "DONETICK_APK" -> setOf("github.com")
                    "SEAFILE_DEBIAN_INRELEASE","SEAFILE_DEBIAN_SOURCES",
                    "SEAFILE_DEBIAN_PACKAGES","SEAFILE_ORIGINAL_TAR",
                    "SEAFILE_DEBIAN_BINARY_PACKAGE" -> setOf("snapshot.debian.org")
                    else -> error("Unreviewed official source category")
                })
            if(asset.category in metadataUrls.keys) require(asset.url==metadataUrls.getValue(asset.category))
            if(asset.category=="SEAFILE_ORIGINAL_TAR") require(
                uri.toString().matches(Regex(
                    "https://snapshot\\.debian\\.org/archive/debian/20250813T120000Z/pool/main/s/seafile/seafile_9\\.0\\.15\\.orig\\.tar\\.(?:gz|xz)")))
            if(asset.category=="CHROMIUM_UPSTREAM_METADATA") require(chromiumIndex.matches(asset.url))
            if(asset.category=="CHROMIUM_ARCHIVE") require(chromiumArchive.matches(asset.url))
            if(asset.category=="JDK21_ARCHIVE") require(jdkArchive.matches(asset.url))
            if(asset.category=="SEAFILE_DEBIAN_BINARY_PACKAGE") require(
                asset.expectedBytes<=268435456 &&
                    uri.toString().startsWith("https://snapshot.debian.org/archive/debian/20250813T120000Z/pool/") &&
                    uri.path.endsWith(".deb"))
            if(asset.category=="DONETICK_APK") require(asset.expectedSha256==
                "05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920" &&
                uri.path.contains("/donetick/donetick/releases/download/v0.1.74/") &&
                uri.path.endsWith("/app-release.apk"))
        }
    }
    /** Bounded, XXE-disabled metadata binding. Google's published SHA-1 remains
     * labeled SHA-1; separately recorded SHA-256 is of our actual downloaded bytes. */
    internal fun androidArchiveBinding(metadata:ByteArray,indexUrl:String,
        asset:QualificationOfficialAsset) {
        require(metadata.size in 1..64*1024*1024 && asset.category=="ANDROID_SDK_ARCHIVE" &&
            sha1.matches(asset.publishedSha1) && hash.matches(asset.reviewedMetadataSha256) &&
            ReleaseLocks.sha256(metadata)==asset.reviewedMetadataSha256)
        val factory=DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware=true
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true)
        factory.setFeature("http://xml.org/sax/features/external-general-entities",false)
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities",false)
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd",false)
        factory.isXIncludeAware=false;factory.isExpandEntityReferences=false
        val doc=factory.newDocumentBuilder().parse(java.io.ByteArrayInputStream(metadata))
        val selected=doc.getElementsByTagNameNS("*","remotePackage")
        require(selected.length in 1..8192)
        val matched=(0 until selected.length).map { selected.item(it) as Element }
            .filter { it.getAttribute("path")==asset.androidPackagePath }
        require(matched.size in 1..8)
        fun children(root:Element,name:String):List<Element> = root.getElementsByTagNameNS("*",name)
            .let { nodes -> (0 until nodes.length).map { nodes.item(it) as Element } }
        // The official index contains distinct stable/preview packages with the
        // SAME path. Bind the one exact reviewed Linux URL/size/SHA-1 and the
        // accepted stable licence; never let path alone select a preview build.
        val binding=matched.filter { pkg ->
            val licenses=children(pkg,"uses-license")
            val channels=children(pkg,"channelRef")
            val linux=children(pkg,"archive").filter { entry -> children(entry,"host-os")
                .singleOrNull()?.textContent?.trim() in setOf(null,"linux") }
            if(licenses.size!=1 || licenses.single().getAttribute("ref")!="android-sdk-license" ||
                channels.isNotEmpty() && (channels.size!=1 ||
                    channels.single().getAttribute("ref")!="channel-0") || linux.size!=1) false
            else {
                val entry=linux.single()
                fun value(name:String):String?=children(entry,name).singleOrNull()?.textContent?.trim()
                value("size")==asset.expectedBytes.toString() &&
                    children(entry,"checksum").singleOrNull()?.getAttribute("type")=="sha1" &&
                    value("checksum")==asset.publishedSha1 &&
                    value("url")?.let { URI(indexUrl).resolve(it).toString()==asset.url }==true
            }
        }
        require(binding.size==1) { "Ambiguous or foreign reviewed Android SDK Linux archive" }
    }
    /** A LOCAL, ephemeral package-discovery descriptor, never vendor archive bytes,
     * an installed SDK receipt or a selected COPY row. Bind its fields to the unique
     * reviewed stable Linux entry AND the acknowledged archive's source.properties. */
    internal fun reviewedLocalEmulatorPackageXml(selection:QualificationOfficialSelection,
        metadata:ByteArray,sourceProperties:ByteArray):ByteArray {
        val asset=selection.assets.single { it.id=="sdk-emulator" &&
            it.category=="ANDROID_SDK_ARCHIVE" && it.androidPackagePath=="emulator" }
        val index=selection.assets.single { it.category=="ANDROID_REPOSITORY_METADATA" }
        require(selection.mode=="VERIFIED_ORIGINALS" && selection.sdkLicenseReviewed &&
            ReleaseLocks.sha256(selection.reviewedLicenseText.encodeToByteArray())==
                "1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16" &&
            index.expectedSha256==ReleaseLocks.sha256(metadata) &&
            asset.reviewedMetadataSha256==index.expectedSha256 &&
            sourceProperties.size in 16..4096)
        androidArchiveBinding(metadata,index.url,asset)
        val factory=DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware=true
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true)
        factory.setFeature("http://xml.org/sax/features/external-general-entities",false)
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities",false)
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd",false)
        factory.isXIncludeAware=false;factory.isExpandEntityReferences=false
        val doc=factory.newDocumentBuilder().parse(java.io.ByteArrayInputStream(metadata))
        fun nodes(element:Element,name:String):List<Element> = element.getElementsByTagNameNS("*",name)
            .let { (0 until it.length).map { n -> it.item(n) as Element } }
        val root=doc.documentElement
        val licence=nodes(root,"license").single { it.getAttribute("id")=="android-sdk-license" }
        require(licence.textContent==selection.reviewedLicenseText &&
            licence.getAttribute("type")=="text")
        val entries=nodes(root,"remotePackage").filter { it.getAttribute("path")=="emulator" }
        val selected=entries.filter { entry ->
            nodes(entry,"uses-license").singleOrNull()?.getAttribute("ref")=="android-sdk-license" &&
                nodes(entry,"channelRef").singleOrNull()?.getAttribute("ref")=="channel-0" &&
                nodes(entry,"archive").count { archive ->
                    fun value(name:String)=nodes(archive,name).singleOrNull()?.textContent?.trim()
                    value("host-os")=="linux" && value("host-arch")=="x64" &&
                        value("size")==asset.expectedBytes.toString() &&
                        nodes(archive,"checksum").singleOrNull()?.getAttribute("type")=="sha1" &&
                        value("checksum")==asset.publishedSha1 &&
                        value("url")?.let { URI(index.url).resolve(it).toString()==asset.url }==true
                }==1
        }.single()
        fun field(name:String)=nodes(selected,name).single().textContent.trim()
        val revision=listOf(field("major"),field("minor"),field("micro"))
        require(revision.all { it.matches(Regex("[0-9]{1,4}")) } &&
            field("display-name")=="Android Emulator")
        val properties=java.util.Properties().apply {
            load(java.io.ByteArrayInputStream(sourceProperties)) }
        require(properties.getProperty("Pkg.Path")=="emulator" &&
            properties.getProperty("Pkg.Desc")=="Android Emulator" &&
            properties.getProperty("Pkg.Revision")==revision.joinToString(".") &&
            asset.url.endsWith("-${properties.getProperty("Pkg.BuildId")}.zip"))
        fun escaped(text:String)=text.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
        val result=("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"+
            "<!-- FIRST_PARTY_LOCAL_GENERATED: reviewed Google repository entry and acknowledged emulator archive; not publisher-supplied package.xml or install evidence. -->\n"+
            "<r:repository xmlns:r=\"http://schemas.android.com/repository/android/common/02\" xmlns:g=\"http://schemas.android.com/repository/android/generic/02\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n"+
            "<license id=\"android-sdk-license\" type=\"text\">${escaped(licence.textContent)}</license>\n"+
            "<localPackage path=\"emulator\" obsolete=\"false\"><type-details xsi:type=\"g:genericDetailsType\"/><revision><major>${revision[0]}</major><minor>${revision[1]}</minor><micro>${revision[2]}</micro></revision><display-name>Android Emulator</display-name><uses-license ref=\"android-sdk-license\"/></localPackage>\n"+
            "</r:repository>\n").encodeToByteArray()
        require(result.size in 1024..65536 && ReleaseLocks.sha256(result)==
            "324318ab40f11a0a1dc294d613ed5f7b199f511d2fba431f16fd139e536f7f8d")
        return result
    }
    /** Metadata is retained as an independently reviewed original, not a substitute
     * for the archive SHA-256. Refuse a release metadata entry that points at any
     * different binary, version, platform or length before downloading that binary. */
    private fun vendorArchiveBinding(metadata:ByteArray,source:QualificationOfficialAsset,
        archive:QualificationOfficialAsset) {
        require(metadata.size in 1..64*1024*1024 && hash.matches(archive.expectedSha256) &&
            ReleaseLocks.sha256(metadata)==archive.reviewedMetadataSha256 &&
            hash.matches(source.expectedSha256) && source.expectedSha256==archive.reviewedMetadataSha256)
        when(archive.category) {
            "CHROMIUM_ARCHIVE" -> {
                require(source.category=="CHROMIUM_UPSTREAM_METADATA" &&
                    chromiumIndex.matches(source.url) && chromiumArchive.matches(archive.url))
                val browsers=json.parseToJsonElement(metadata.decodeToString(throwOnInvalidSequence=true))
                    .jsonObject.getValue("browsers").jsonArray
                require(browsers.size in 1..64 && browsers.filter { entry ->
                    entry.jsonObject["name"]?.jsonPrimitive?.content=="chromium" }.single()
                    .jsonObject.getValue("revision").jsonPrimitive.content=="1187")
            }
            "JDK21_ARCHIVE" -> {
                require(source.category=="JDK_UPSTREAM_METADATA" && jdkArchive.matches(archive.url))
                val releases=json.parseToJsonElement(metadata.decodeToString(throwOnInvalidSequence=true))
                    .jsonArray
                require(releases.size in 1..32)
                val matched=releases.filter { row ->
                    val entry=row.jsonObject
                    entry["binary"]?.jsonObject?.get("package")?.jsonObject?.get("link")
                        ?.jsonPrimitive?.content==archive.url
                }
                require(matched.size==1)
                val entry=matched.single().jsonObject
                val binary=entry.getValue("binary").jsonObject
                val pkg=binary.getValue("package").jsonObject
                require(binary.getValue("architecture").jsonPrimitive.content=="x64" &&
                    binary.getValue("image_type").jsonPrimitive.content=="jdk" &&
                    binary.getValue("os").jsonPrimitive.content=="linux" &&
                    binary.getValue("jvm_impl").jsonPrimitive.content=="hotspot" &&
                    entry.getValue("version").jsonObject.getValue("major").jsonPrimitive.int==21 &&
                    pkg.getValue("checksum").jsonPrimitive.content==archive.expectedSha256 &&
                    pkg.getValue("size").jsonPrimitive.long==archive.expectedBytes)
            }
            else -> error("Unreviewed upstream metadata binding")
        }
    }
    /** API metadata binds selected APK bytes, not an independent signer approval. */
    internal fun donetickApkBinding(metadata:ByteArray,release:QualificationOfficialAsset,
        apk:QualificationOfficialAsset) {
        require(metadata.size in 1..64*1024*1024 && release.category=="DONETICK_RELEASE_METADATA" &&
            release.url==metadataUrls.getValue("DONETICK_RELEASE_METADATA") &&
            release.expectedSha256==ReleaseLocks.sha256(metadata) &&
            apk.category=="DONETICK_APK" && apk.expectedBytes==38951580L &&
            apk.expectedSha256=="05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920")
        val releaseJson=json.parseToJsonElement(metadata.decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(releaseJson.getValue("tag_name").jsonPrimitive.content=="v0.1.74")
        val matches=releaseJson.getValue("assets").jsonArray.filter { entry ->
            entry.jsonObject["name"]?.jsonPrimitive?.content=="app-release.apk" }
        require(matches.size==1)
        val asset=matches.single().jsonObject
        require(asset.getValue("browser_download_url").jsonPrimitive.content==apk.url &&
            asset.getValue("size").jsonPrimitive.long==apk.expectedBytes &&
            asset.getValue("digest").jsonPrimitive.content=="sha256:${apk.expectedSha256}")
    }
    /** Reuse an ACKNOWLEDGED source observation; never re-GET mutable API metadata
     * merely to inspect immutable release APK bytes. This is not signer approval. */
    internal fun retainedDonetickMetadata(base:Path,release:QualificationOfficialAsset):ByteArray {
        val source=base.resolve("qca-819a7f5e9f6a")
        ReleasePrivateFiles.directory(source)
        val selected=ReleasePrivateFiles.read(source.resolve("selection.json"),16384)
        val selectedSha="28fce5d0679a7c3dcfec83c134e6d6d2f2a4667b4432cbade964092ff674748d"
        require(ReleaseLocks.sha256(selected)==selectedSha &&
            json.decodeFromString<QualificationOfficialSelection>(
                selected.decodeToString(throwOnInvalidSequence=true)).let {
                it.mode=="METADATA_OBSERVATION" && !it.sdkLicenseReviewed &&
                    it.assets.size==1 && it.assets.single().id==release.id &&
                    it.assets.single().category==release.category &&
                    it.assets.single().expectedSha256=="" && it.assets.single().expectedBytes==0L &&
                    it.assets.single().url==release.url })
        val originalIntent=json.decodeFromString<QualificationOfficialAsset>(
            ReleasePrivateFiles.read(source.resolve("${release.id}.intent.json"),8192)
                .decodeToString(throwOnInvalidSequence=true))
        require(originalIntent.id==release.id && originalIntent.category==release.category &&
            originalIntent.url==release.url && originalIntent.expectedSha256=="" &&
            originalIntent.expectedBytes==0L)
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            ReleasePrivateFiles.read(source.resolve("acquisition.result.json"),65536)
                .decodeToString(throwOnInvalidSequence=true))
        val ackBytes=ReleasePrivateFiles.read(source.resolve("${release.id}.ack.json"),8192)
        val ack=json.decodeFromString<QualificationOfficialTransferAck>(
            ackBytes.decodeToString(throwOnInvalidSequence=true))
        require(ReleasePrivateFiles.read(source.resolve("${release.id}.verified.json"),8192)
            .contentEquals(ackBytes) && result.id=="qca-819a7f5e9f6a" &&
            result.selectedSha256==selectedSha && result.metadataObservationOnly &&
            !result.materializedContextReady && !result.sdkLicenseReviewed &&
            result.artifacts==mapOf(release.id to release.expectedSha256) &&
            result.stagedContextPath==null &&
            ack.id==release.id && ack.httpStatus==200 && ack.metadataObservationOnly &&
            ack.bytes==release.expectedBytes && ack.actualSha256==release.expectedSha256 &&
            listOf("context","${release.id}.transport-failure.json",
                "${release.id}.transfer-uncertain.json","${release.id}.verification.failed.json")
                .none { Files.exists(source.resolve(it),NOFOLLOW_LINKS) })
        val raw=ReleasePrivateFiles.read(source.resolve("${release.id}.original"),64*1024*1024)
        require(raw.size.toLong()==ack.bytes && ReleaseLocks.sha256(raw)==ack.actualSha256)
        return raw
    }
    /** The Adoptium 'latest' API has mutable download_count fields. Reopen only
     * the retained acknowledged metadata observation; never re-GET it or invent
     * a transfer ACK for this later immutable JDK archive acquisition. */
    internal fun retainedAdoptiumMetadata(base:Path,index:QualificationOfficialAsset):ByteArray {
        val source=base.resolve("qca-a1f38c9e06c5")
        ReleasePrivateFiles.directory(source)
        require(index.id=="temurin-jdk" && index.category=="JDK_UPSTREAM_METADATA" &&
            index.url==metadataUrls.getValue("JDK_UPSTREAM_METADATA") &&
            index.expectedSha256=="4fb56b4449f965f47f443fd498a8f07c2a450140358d4aa2499787aa1d6fa564" &&
            index.expectedBytes==1769L)
        val selected=ReleasePrivateFiles.read(source.resolve("selection.json"),16384)
        val selectedSha="f5f06e926d30910c047ba78e4c975a300372ab113e54f680fa9644559d431852"
        val previous=json.decodeFromString<QualificationOfficialSelection>(
            selected.decodeToString(throwOnInvalidSequence=true))
        require(ReleaseLocks.sha256(selected)==selectedSha && previous.mode=="METADATA_OBSERVATION" &&
            !previous.sdkLicenseReviewed && previous.assets.single { it.id==index.id }.let {
                it.category==index.category && it.url==index.url && it.expectedSha256=="" &&
                    it.expectedBytes==0L })
        val intent=json.decodeFromString<QualificationOfficialAsset>(ReleasePrivateFiles.read(
            source.resolve("${index.id}.intent.json"),8192).decodeToString(throwOnInvalidSequence=true))
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(ReleasePrivateFiles.read(
            source.resolve("acquisition.result.json"),65536).decodeToString(throwOnInvalidSequence=true))
        val ackBytes=ReleasePrivateFiles.read(source.resolve("${index.id}.ack.json"),8192)
        val ack=json.decodeFromString<QualificationOfficialTransferAck>(
            ackBytes.decodeToString(throwOnInvalidSequence=true))
        require(intent.id==index.id && intent.url==index.url && intent.category==index.category &&
            intent.expectedSha256=="" && intent.expectedBytes==0L &&
            result.id=="qca-a1f38c9e06c5" && result.selectedSha256==selectedSha &&
            result.metadataObservationOnly && !result.sdkLicenseReviewed &&
            !result.materializedContextReady && result.stagedContextPath==null &&
            result.artifacts==mapOf(index.id to index.expectedSha256) &&
            ReleasePrivateFiles.read(source.resolve("${index.id}.verified.json"),8192).contentEquals(ackBytes) &&
            ack.schemaVersion==1 && ack.id==index.id && ack.httpStatus==200 &&
            ack.metadataObservationOnly && ack.bytes==index.expectedBytes &&
            ack.actualSha256==index.expectedSha256 &&
            listOf("context","${index.id}.transport-failure.json",
                "${index.id}.transfer-uncertain.json","${index.id}.verification.failed.json")
                .none { Files.exists(source.resolve(it),NOFOLLOW_LINKS) })
        val original=ReleasePrivateFiles.read(source.resolve("${index.id}.original"),65536)
        require(original.size.toLong()==ack.bytes && ReleaseLocks.sha256(original)==ack.actualSha256)
        return original
    }
    private fun child(parent:Path,name:String):Path {
        ReleasePrivateFiles.directory(parent)
        val path=parent.resolve(name)
        require(!Files.exists(path,NOFOLLOW_LINKS)) { "Previous acquisition ID or source attempt retained; never replay" }
        Files.createDirectory(path,PosixFilePermissions.asFileAttribute(mode))
        ReleasePrivateFiles.sync(parent)
        return path.also(ReleasePrivateFiles::directory)
    }
    internal fun transfer(directory:Path,asset:QualificationOfficialAsset):QualificationOfficialTransferAck {
        ReleasePrivateFiles.directory(directory)
        require(asset.id.matches(Regex("(?:deb-[a-z][a-z0-9+.-]{1,79}|[a-z][a-z0-9-]{1,63})")) &&
            (hash.matches(asset.expectedSha256) && asset.expectedBytes in 1..(8L*1024*1024*1024) ||
            asset.expectedSha256=="" && asset.expectedBytes==0L && asset.category in metadataKinds ||
            asset.expectedSha256=="" && asset.expectedBytes in 1..(8L*1024*1024*1024) &&
            asset.category=="ANDROID_SDK_ARCHIVE" && sha1.matches(asset.publishedSha1) &&
            hash.matches(asset.reviewedMetadataSha256)))
        val intent=directory.resolve("${asset.id}.intent.json")
        floors()
        ReleasePrivateFiles.save(intent,json.encodeToString(asset).encodeToByteArray())
        val destination=directory.resolve("${asset.id}.original")
        val (status,input)=try { transport.open(URI(asset.url)) } catch(failure:Exception) {
            ReleasePrivateFiles.save(directory.resolve("${asset.id}.transport-failure.json"),
                json.encodeToString(mapOf("kind" to failure.javaClass.simpleName)).encodeToByteArray())
            throw failure
        }
        val digest=MessageDigest.getInstance("SHA-256")
        val shaOne=MessageDigest.getInstance("SHA-1")
        val cap=if(asset.expectedBytes==0L) 64L*1024*1024 else asset.expectedBytes
        var total=0L
        try {
            input.use { source ->
                FileChannel.open(destination,setOf(CREATE_NEW,WRITE,NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { output ->
                    val buffer=ByteArray(1024*1024)
                    while(true) {
                        val count=source.read(buffer)
                        if(count<0) break
                        require(count>0 && total+count<=cap &&
                            Files.getFileStore(directory).usableSpace>=10240L*1048576+count) {
                            "Official source length or protected disk floor changed"
                        }
                        total+=count;digest.update(buffer,0,count);shaOne.update(buffer,0,count)
                        val bytes=ByteBuffer.wrap(buffer,0,count)
                        while(bytes.hasRemaining()) output.write(bytes)
                    }
                    output.force(true)
                }
            }
            ReleasePrivateFiles.sync(directory)
        } catch(failure:Exception) {
            ReleasePrivateFiles.save(directory.resolve("${asset.id}.transfer-uncertain.json"),
                json.encodeToString(mapOf("kind" to failure.javaClass.simpleName,
                    "bytesObserved" to total.toString())).encodeToByteArray())
            throw failure
        }
        val observed=digest.digest().joinToString("") { "%02x".format(it) }
        val actualSha1=shaOne.digest().joinToString("") { "%02x".format(it) }
        val ack=QualificationOfficialTransferAck(id=asset.id,httpStatus=status,bytes=total,
            actualSha256=observed,actualSha1=actualSha1,
            metadataObservationOnly=asset.expectedBytes==0L)
        ReleasePrivateFiles.save(directory.resolve("${asset.id}.ack.json"),json.encodeToString(ack).encodeToByteArray())
        if(status!=200 || total<1L || (asset.expectedBytes!=0L && total!=asset.expectedBytes) ||
            (asset.expectedSha256!="" && observed!=asset.expectedSha256) ||
            (asset.publishedSha1!="" && actualSha1!=asset.publishedSha1)) {
            ReleasePrivateFiles.save(directory.resolve("${asset.id}.verification.failed.json"),
                json.encodeToString(mapOf("expectedSha256" to asset.expectedSha256,
                    "observedSha256" to observed,"status" to status.toString(),
                    "expectedBytes" to asset.expectedBytes.toString(),
                    "observedBytes" to total.toString())).encodeToByteArray())
            error("Completed HTTP transfer differs from independently reviewed original source")
        }
        ReleasePrivateFiles.save(directory.resolve("${asset.id}.verified.json"),
            json.encodeToString(ack).encodeToByteArray())
        return ack
    }
    private fun contextSourcePath(image:String):String {
        val prefix=mapOf("/usr/" to "assets/native/usr/",
            "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/" to
                "assets/chromium-1187/chrome-linux/",
            "/opt/qualified-tools/" to "assets/qualified-tools/",
            "/opt/android-sdk/" to "assets/android-sdk/",
            "/opt/android-avd/" to "assets/android-avd/")
        val selected=requireNotNull(prefix.entries.singleOrNull { image.startsWith(it.key) })
        return selected.value+image.removePrefix(selected.key)
    }
    private fun originalFileSha(path:Path):String {
        require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
            Files.size(path) in 1..(16L*1024*1024*1024))
        val digest=MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path,NOFOLLOW_LINKS).use { input ->
            val chunk=ByteArray(1048576)
            while(true) { val n=input.read(chunk);if(n<0) break;digest.update(chunk,0,n) }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
    /** Three fixed, COMPLETE predecessor acquisitions cover every selected original
     * except mutable JDK metadata, which already has its own acknowledged predecessor.
     * This cannot resolve a caller-supplied acquisition ID or search a cache. */
    private fun namedOriginalSource(asset:QualificationOfficialAsset):Triple<String,String,String> =
        when(asset.category) {
            "ANDROID_SDK_ARCHIVE","ANDROID_SYSTEM_IMAGE_METADATA","JDK21_ARCHIVE" ->
                Triple("qca-45aa6b3dcb65",
                    "6bfb8f0e2124de515513a87387cdc301d49b9fcd4be8772f0d0c74c00403c25f",
                    "0adbeb7d83d073a47fe0818c89f9dcfdd68b278b4835255f6621f408129022d3")
            "CHROMIUM_ARCHIVE","CHROMIUM_UPSTREAM_METADATA" ->
                Triple("qca-63783ad6723d",
                    "d516459078fe03dd224982517af9386000b9bd99d78381ffd29ba641c228a65b",
                    "7fcf8bc7b344c97cde8032e044974c1a52964aaa90fec1741ee97cbf7c4d68f5")
            "ANDROID_REPOSITORY_METADATA","SEAFILE_DEBIAN_INRELEASE",
            "SEAFILE_DEBIAN_SOURCES","SEAFILE_ORIGINAL_TAR","SEAFILE_DEBIAN_PACKAGES",
            "SEAFILE_DEBIAN_BINARY_PACKAGE" -> Triple("qca-9c042b37d7ba",
                "1c661f7867d7cba894d6ab226b532b718491ee09c8ef50e87c6668756c597a59",
                "dc4788f5f7f88ed1a81793983ea603fbe9bfa9b5aa25399d715fd078f80a4ca3")
            else -> error("No named successful predecessor for selected original category")
        }

    /** Read-only boundary: immutable original, successful wrapper/result, exact old
     * reviewed selection and real HTTP ACK are all checked before a NEW copy intent. */
    internal fun reviewedSuccessfulPredecessor(asset:QualificationOfficialAsset,
        selectedSha:String):Pair<Path,QualificationOfficialOriginalCopyEvidence> {
        require(selectedSha=="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4" &&
            asset.category!="JDK_UPSTREAM_METADATA")
        val (id,sourceSelectionSha,sourceResultSha)=namedOriginalSource(asset)
        val base=GenerationRuntime.BASE.resolve("qualification-client-acquisitions")
        val old=base.resolve(id)
        val previous=ReleasePrivateFiles.read(old.resolve("selection.json"),4*1024*1024)
        require(ReleaseLocks.sha256(previous)==sourceSelectionSha &&
            previous.contentEquals(Files.readAllBytes(selectionPath(sourceSelectionSha))))
        val reviewed=json.decodeFromString<QualificationOfficialSelection>(previous.decodeToString())
        val sourceAsset=reviewed.assets.singleOrNull { it.id==asset.id }
        // Eight reviewed SDK archive roots were specified only for the final
        // image layout; they do not alter the original category/URL/byte pins.
        val layoutOnly=mapOf("sdk-build-tools-36" to "android-16/",
            "sdk-cmdline-tools" to "cmdline-tools/","sdk-emulator" to "emulator/",
            "sdk-platform-tools" to "platform-tools/","sdk-platform-34" to "android-34/",
            "sdk-platform-36" to "android-36/","sdk-image-34" to "x86_64/",
            "sdk-image-36" to "x86_64/")
        require(sourceAsset!=null && sourceAsset.copy(
            androidArchiveRoot=layoutOnly[asset.id] ?: sourceAsset.androidArchiveRoot)==asset &&
            (asset.id !in layoutOnly || sourceAsset.androidArchiveRoot=="" &&
                asset.androidArchiveRoot==layoutOnly.getValue(asset.id)))
        val resultBytes=ReleasePrivateFiles.read(old.resolve("acquisition.result.json"),65536)
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(resultBytes.decodeToString())
        require(ReleaseLocks.sha256(resultBytes)==sourceResultSha && result.schemaVersion==1 &&
            result.id==id && result.selectedSha256==sourceSelectionSha &&
            !result.metadataObservationOnly)
        val wrapper=ReleasePrivateFiles.read(GenerationRuntime.BASE.parent.resolve(
            "image-acquisition-receipts/official-run-$id/ack.json"),8192)
        val wrapperJson=json.parseToJsonElement(wrapper.decodeToString()).jsonObject
        require(wrapperJson.keys==setOf("schemaVersion","actualExit","argvSha256") &&
            wrapperJson.getValue("actualExit").jsonPrimitive.int==0 &&
            wrapperJson.getValue("schemaVersion").jsonPrimitive.int==1)
        val ackBytes=ReleasePrivateFiles.read(old.resolve("${asset.id}.ack.json"),8192)
        val transfer=json.decodeFromString<QualificationOfficialTransferAck>(ackBytes.decodeToString())
        require(ackBytes.contentEquals(ReleasePrivateFiles.read(
                old.resolve("${asset.id}.verified.json"),8192)) &&
            json.decodeFromString<QualificationOfficialAsset>(ReleasePrivateFiles.read(
                old.resolve("${asset.id}.intent.json"),8192).decodeToString())==sourceAsset &&
            transfer.schemaVersion==1 && transfer.id==asset.id && transfer.httpStatus==200 &&
            transfer.bytes==asset.expectedBytes && transfer.bytes>0 &&
            (asset.expectedSha256=="" || transfer.actualSha256==asset.expectedSha256) &&
            (asset.publishedSha1=="" || transfer.actualSha1==asset.publishedSha1) &&
            result.artifacts[asset.id]==transfer.actualSha256)
        val original=old.resolve("${asset.id}.original")
        require(Files.getPosixFilePermissions(original,NOFOLLOW_LINKS)==
            PosixFilePermissions.fromString("rw-------") &&
            (Files.getAttribute(original,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.size(original)==transfer.bytes && originalFileSha(original)==transfer.actualSha256)
        return original to QualificationOfficialOriginalCopyEvidence(assetId=asset.id,
            category=asset.category,url=asset.url,selectedSha256=selectedSha,
            sourceAcquisitionId=id,sourceSelectionSha256=sourceSelectionSha,
            sourceResultSha256=sourceResultSha,
            sourceTransferAckSha256=ReleaseLocks.sha256(ackBytes),
            sourceWrapperAckSha256=ReleaseLocks.sha256(wrapper),
            originalSha256=transfer.actualSha256,bytes=transfer.bytes)
    }
    internal fun copySuccessfulOriginal(directory:Path,asset:QualificationOfficialAsset,
        selectedSha:String):String {
        ReleasePrivateFiles.directory(directory)
        val (old,proof)=reviewedSuccessfulPredecessor(asset,selectedSha)
        floors()
        ReleasePrivateFiles.save(directory.resolve("${asset.id}.copy-intent.json"),
            json.encodeToString(mapOf("sourceAcquisitionId" to proof.sourceAcquisitionId,
                "sourceTransferAckSha256" to proof.sourceTransferAckSha256,
                "assetId" to asset.id,"newHttpAttempt" to "false")).encodeToByteArray())
        val destination=directory.resolve("${asset.id}.original")
        Files.copy(old,destination,NOFOLLOW_LINKS)
        ReleasePrivateFiles.sync(directory)
        require(Files.getPosixFilePermissions(destination,NOFOLLOW_LINKS)==
            PosixFilePermissions.fromString("rw-------") &&
            (Files.getAttribute(destination,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.size(destination)==proof.bytes && originalFileSha(destination)==proof.originalSha256)
        ReleasePrivateFiles.save(directory.resolve("${asset.id}.copy-predecessor.json"),
            json.encodeToString(proof).encodeToByteArray())
        return proof.originalSha256
    }
    /** HTTP evidence is always read from its actual predecessor when a new original
     * was copied. The new operation has NO HTTP ACK or verified-HTTP file. */
    internal fun originalAckEvidence(operation:Path,asset:QualificationOfficialAsset,
        actual:String):ByteArray {
        val copied=operation.resolve("${asset.id}.copy-predecessor.json")
        val bytes=if(asset.category=="JDK_UPSTREAM_METADATA") {
            val old=operation.parent.resolve("qca-a1f38c9e06c5")
            val retained=retainedAdoptiumMetadata(operation.parent,asset)
            val priorAck=ReleasePrivateFiles.read(old.resolve("${asset.id}.ack.json"),8192)
            val predecessor=mapOf("sourceAcquisitionId" to "qca-a1f38c9e06c5",
                "sourceSelectionSha256" to "f5f06e926d30910c047ba78e4c975a300372ab113e54f680fa9644559d431852",
                "sourceMetadataSha256" to asset.expectedSha256,
                "sourceTransferAckSha256" to ReleaseLocks.sha256(priorAck),
                "sourceResultSha256" to ReleaseLocks.sha256(ReleasePrivateFiles.read(
                    old.resolve("acquisition.result.json"),65536)),
                "newHttpAttempt" to "false")
            require(json.decodeFromString<Map<String,String>>(ReleasePrivateFiles.read(
                operation.resolve("jdk-metadata-predecessor.json"),8192).decodeToString())==predecessor &&
                ReleasePrivateFiles.read(operation.resolve("${asset.id}.original"),65536)
                    .contentEquals(retained) && !Files.exists(copied,NOFOLLOW_LINKS) &&
                !Files.exists(operation.resolve("${asset.id}.ack.json"),NOFOLLOW_LINKS) &&
                !Files.exists(operation.resolve("${asset.id}.verified.json"),NOFOLLOW_LINKS))
            priorAck
        } else if(Files.exists(copied,NOFOLLOW_LINKS)) {
            require(!Files.exists(operation.resolve("${asset.id}.ack.json"),NOFOLLOW_LINKS) &&
                !Files.exists(operation.resolve("${asset.id}.verified.json"),NOFOLLOW_LINKS))
            val proof=json.decodeFromString<QualificationOfficialOriginalCopyEvidence>(
                ReleasePrivateFiles.read(copied,8192).decodeToString())
            val (old,expected)=reviewedSuccessfulPredecessor(asset,proof.selectedSha256)
            require(proof==expected && proof.copyComplete && !proof.newHttpAttempt &&
                ReleaseLocks.sha256(ReleasePrivateFiles.read(
                    operation.resolve("selection.json"),4*1024*1024))==proof.selectedSha256 &&
                ReleasePrivateFiles.read(operation.resolve("${asset.id}.copy-intent.json"),8192)
                    .decodeToString().contains(proof.sourceTransferAckSha256) &&
                Files.getPosixFilePermissions(operation.resolve("${asset.id}.original"),NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rw-------") &&
                (Files.getAttribute(operation.resolve("${asset.id}.original"),"unix:nlink",
                    NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.size(old)==Files.size(operation.resolve("${asset.id}.original")))
            ReleasePrivateFiles.read(old.parent.resolve("${asset.id}.ack.json"),8192)
        } else {
            val local=ReleasePrivateFiles.read(operation.resolve("${asset.id}.verified.json"),8192)
            require(local.contentEquals(ReleasePrivateFiles.read(
                operation.resolve("${asset.id}.ack.json"),8192)))
            local
        }
        val ack=json.decodeFromString<QualificationOfficialTransferAck>(bytes.decodeToString())
        require(ack.schemaVersion==1 && ack.id==asset.id && ack.httpStatus==200 &&
            ack.actualSha256==actual && ack.bytes==asset.expectedBytes &&
            Files.size(operation.resolve("${asset.id}.original"))==ack.bytes &&
            originalFileSha(operation.resolve("${asset.id}.original"))==ack.actualSha256)
        return bytes
    }

    private fun writeContextFile(path:Path,bytes:ByteArray,maximum:Int=4*1024*1024) {
        require(maximum in 1..64*1024*1024 && bytes.size in 1..maximum &&
            !Files.exists(path,NOFOLLOW_LINKS))
        FileChannel.open(path,setOf(CREATE_NEW,WRITE,NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--"))).use { output ->
            val buffer=ByteBuffer.wrap(bytes)
            while(buffer.hasRemaining()) output.write(buffer)
            output.force(true)
        }
        ReleasePrivateFiles.sync(path.parent)
    }
    /** Only the two NEW descriptor COPY inputs, never an archive original or
     * signed-derived file, become non-root readable under the owner's umask. */
    internal fun writeReadableContextDescriptor(context:Path,path:Path,bytes:ByteArray,
        maximum:Int) {
        require(context.isAbsolute && context.normalize()==context &&
            path in setOf(context.resolve("assets/source-manifest.json"),
                context.resolve("qualified-client-base.Containerfile")) &&
            Files.isDirectory(path.parent,NOFOLLOW_LINKS) && path.parent.toRealPath()==path.parent)
        writeContextFile(path,bytes,maximum)
        Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-r--r--"))
        require(Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
            PosixFilePermissions.fromString("rw-r--r--") &&
            Files.size(path)==bytes.size.toLong() && originalFileSha(path)==ReleaseLocks.sha256(bytes))
    }
    /** The source-to-derived mapping is a separately root-reviewed first-party
     * signature over *actual local files*. Never describe these bytes as members
     * of the Debian source tar or re-sign them inside this acquisition. */
    private fun reviewedDerived(operation:Path,context:Path,
        selection:QualificationOfficialSelection,verified:Map<String,String>) {
        val callback=requireNotNull(stageReviewedDerived) {
            "Scoped pinned root-owned reviewed-source publisher is required"
        }
        fun original(kind:String):ActivationInput {
            val asset=selection.assets.single { it.category==kind }
            val path=operation.resolve("${asset.id}.original")
            require(originalFileSha(path)==verified.getValue(asset.id))
            return ActivationInput(path.toString(),verified.getValue(asset.id))
        }
        val upstream=QualificationSeafileUpstreamSelection(original("SEAFILE_DEBIAN_INRELEASE"),
            original("SEAFILE_DEBIAN_SOURCES"),original("SEAFILE_ORIGINAL_TAR"))
        val proof=QualificationSeafileUpstreamSource.verify(upstream)
        val debAssets=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        require(debAssets.size in 4..240 && debAssets.map { it.packageName }.toSet().size==debAssets.size)
        val reviewed=QualificationSeafileReviewedSource(upstream.inRelease,upstream.sources,
            upstream.originalTar,"/mnt/media/p0-v3/release-trust/seafile-derived-closures/"+
                selection.derivedClosureSha256,
            original("SEAFILE_DEBIAN_PACKAGES"),debAssets.map { asset ->
                ActivationInput(operation.resolve("${asset.id}.original").toString(),
                    verified.getValue(asset.id)) },debAssets.map { it.packageName })
        val root=context.resolve("assets/qualified-tools/seafile-v9.0.15")
        require(!Files.exists(root,NOFOLLOW_LINKS))
        Files.createDirectories(root,PosixFilePermissions.asFileAttribute(mode))
        // Parents are non-root COPY inputs; only the signed staged directory is 0700.
        for(parent in listOf(context.resolve("assets"),context.resolve("assets/qualified-tools"))) {
            require(parent.toRealPath()==parent && Files.isDirectory(parent,NOFOLLOW_LINKS) &&
                (Files.getAttribute(parent,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                    (Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong())
            Files.setPosixFilePermissions(parent,PosixFilePermissions.fromString("rwxr-xr-x"))
        }
        val rows=selection.contextFiles.filter { it.archiveFormat=="LOCAL_VERIFIED" }
        for(file in rows) {
            val target=root.resolve(file.archiveMember)
            require(target.normalize()==target && target.startsWith(root) &&
                !Files.exists(target,NOFOLLOW_LINKS))
            var parent=root
            for(part in file.archiveMember.split('/').dropLast(1)) {
                parent=parent.resolve(part)
                if(!Files.exists(parent,NOFOLLOW_LINKS)) {
                    Files.createDirectory(parent,PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwxr-xr-x")))
                    require(Files.isDirectory(parent,NOFOLLOW_LINKS) && parent.toRealPath()==parent)
                    Files.setPosixFilePermissions(parent,PosixFilePermissions.fromString("rwxr-xr-x"))
                }
                require(parent.toRealPath()==parent && Files.isDirectory(parent,NOFOLLOW_LINKS) &&
                    Files.getPosixFilePermissions(parent,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rwxr-xr-x"))
            }
            val request=QualificationReviewedDerivedCopyRequest(acquisitionId=operation.fileName.toString(),
                source=reviewed,verifiedSource=proof,signedClosureSha256=selection.derivedClosureSha256,
                relativeFile=file.archiveMember)
            floors()
            val copied=callback(request)
            val id=ReleaseLocks.sha256(file.archiveMember.encodeToByteArray())
            val intent=ReleasePrivateFiles.read(operation.resolve("reviewed-derived-$id.intent.json"),65536)
            val ack=ReleasePrivateFiles.read(operation.resolve("reviewed-derived-$id.ack.json"),65536)
            val observed=json.parseToJsonElement(ack.decodeToString(throwOnInvalidSequence=true)).jsonObject
            require(json.decodeFromString<QualificationReviewedDerivedCopyRequest>(
                intent.decodeToString(throwOnInvalidSequence=true))==request &&
                observed.getValue("relativeFile").jsonPrimitive.content==file.archiveMember &&
                observed.getValue("sourceClosureSha256").jsonPrimitive.content==
                    selection.derivedClosureSha256 && copied.path==target.toString() &&
                copied.sha256==file.installedSha256 &&
                observed.getValue("sha256").jsonPrimitive.content==copied.sha256 &&
                observed.getValue("bytes").jsonPrimitive.content.toLong()==file.installedBytes &&
                originalFileSha(target)==copied.sha256 && Files.size(target)==file.installedBytes)
        }
        fun part(name:String):ByteArray {
            val path=root.resolve(name)
            require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
                (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                    (Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong() &&
                Files.size(path) in 1..1048576)
            return Files.readAllBytes(path)
        }
        val closure=part("signed-producer-closure.json")
        require(ReleaseLocks.sha256(closure)==selection.derivedClosureSha256)
        val binarySelection=QualificationSeafileBinarySelection(upstream,
            original("SEAFILE_DEBIAN_PACKAGES"),debAssets.map { asset ->
                ActivationInput(operation.resolve("${asset.id}.original").toString(),
                    verified.getValue(asset.id)) })
        val signed=QualificationLocalProducerTrust.verifyReviewedAsSubsetOfCurrentOriginals(closure,
            part("signed-producer-key.pem"),part("signed-producer-closure.sig"),
            binarySelection,debAssets.map { it.packageName }.toSet(),root)
        val names=signed.files.keys+signerFiles
        require(rows.size==names.size && rows.map { it.archiveMember }.toSet()==names &&
            signed.memberOrigins.keys==signed.files.keys &&
            rows.all { row ->
                originalFileSha(root.resolve(row.archiveMember))==row.installedSha256 &&
                    if(row.archiveMember in signerFiles) row.assetId==localClosureAssetId &&
                        row.archiveFormat=="LOCAL_VERIFIED" && row.origin=="first-party-derived"
                    else {
                        val origin=requireNotNull(signed.memberOrigins[row.archiveMember])
                        val asset=selection.assets.single { it.id==row.assetId &&
                            it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" &&
                            it.packageName==origin.packageName }
                        row.archiveFormat=="LOCAL_VERIFIED" && row.origin=="first-party-derived" &&
                            row.installedSha256==origin.installedSha256 &&
                            row.installedBytes==origin.installedBytes &&
                            asset.expectedSha256==origin.debSha256 &&
                            asset.expectedBytes==origin.debBytes
                    }
            }) { "Derived bytes must bind signed Debian member or local signer, never source tar" }
        for(file in rows) {
            val target=root.resolve(file.archiveMember)
            Files.setPosixFilePermissions(target,PosixFilePermissions.fromString(
                if(file.installedMode==448) "rwx------" else "rw-------"))
            require(originalFileSha(target)==file.installedSha256)
        }
        ReleasePrivateFiles.save(operation.resolve("derived-copy.ack.json"),
            json.encodeToString(mapOf("closureSha256" to selection.derivedClosureSha256,
                "fileCount" to rows.size.toString())).encodeToByteArray())
    }
    /** Genuine official avdmanager output, not caller-authored config.ini. All four
     * separate create invocations have one-use intents and actual exit ACKs. Only
     * the exact two approved regular files per AVD enter the immutable image. */
    /** Android's local-repository cache is writable even for `create avd`.
     * Copy ONLY reviewed SDK rows to a separate operation-local discovery root;
     * no generated cache/package descriptor may enter the image COPY closure. */
    private fun detachedAvdSdk(operation:Path,context:Path,selection:QualificationOfficialSelection,
        verified:Map<String,String>,staging:Path):Path {
        val rows=selection.contextFiles.filter { it.imagePath.startsWith("/opt/android-sdk/") }
        require(rows.size==805 && rows.all { it.archiveFormat=="ZIP" &&
            it.imagePath.removePrefix("/opt/android-sdk/").split('/').none { part ->
                part.isEmpty() || part=="." || part==".." } } &&
            rows.map { it.imagePath }.toSet().size==rows.size)
        val sdk=child(staging,"sdk")
        for((number,row) in rows.withIndex()) {
            if(number%64==0) floors()
            val relative=row.imagePath.removePrefix("/opt/android-sdk/")
            val source=context.resolve(contextSourcePath(row.imagePath))
            val target=sdk.resolve(relative)
            require(target.normalize()==target && target.startsWith(sdk) &&
                Files.isRegularFile(source,NOFOLLOW_LINKS) && source.toRealPath()==source &&
                Files.size(source)==row.installedBytes && originalFileSha(source)==row.installedSha256 &&
                Files.getPosixFilePermissions(source,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString(if(row.installedMode==493) "rwxr-xr-x" else "rw-r--r--") &&
                !Files.exists(target,NOFOLLOW_LINKS))
            var parent=sdk
            for(part in relative.split('/').dropLast(1)) {
                parent=parent.resolve(part)
                if(!Files.exists(parent,NOFOLLOW_LINKS)) {
                    Files.createDirectory(parent,PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwxr-xr-x")))
                    Files.setPosixFilePermissions(parent,PosixFilePermissions.fromString("rwxr-xr-x"))
                }
                require(Files.isDirectory(parent,NOFOLLOW_LINKS) && parent.toRealPath()==parent &&
                    Files.getPosixFilePermissions(parent,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rwxr-xr-x"))
            }
            Files.copy(source,target)
            Files.setPosixFilePermissions(target,PosixFilePermissions.fromString(
                if(row.installedMode==493) "rwxr-xr-x" else "rw-r--r--"))
            require(Files.isRegularFile(target,NOFOLLOW_LINKS) && target.toRealPath()==target &&
                (Files.getAttribute(target,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.size(target)==row.installedBytes && originalFileSha(target)==row.installedSha256)
        }
        val index=selection.assets.single { it.category=="ANDROID_REPOSITORY_METADATA" }
        val original=operation.resolve("${index.id}.original")
        val metadata=ReleasePrivateFiles.read(original,64*1024*1024)
        require(ReleaseLocks.sha256(metadata)==index.expectedSha256)
        val properties=sdk.resolve("emulator/source.properties")
        require(Files.size(properties) in 16..4096)
        val generated=reviewedLocalEmulatorPackageXml(selection,metadata,
            Files.readAllBytes(properties))
        val emulator=sdk.resolve("emulator")
        val packageXml=emulator.resolve("package.xml")
        require(!Files.exists(packageXml,NOFOLLOW_LINKS) && !Files.exists(
            context.resolve("assets/android-sdk/emulator/package.xml"),NOFOLLOW_LINKS))
        ReleasePrivateFiles.save(staging.resolve("local-emulator-package.intent.json"),
            json.encodeToString(mapOf("scope" to "FIRST_PARTY_LOCAL_GENERATED_TEMPORARY_DISCOVERY_ONLY",
                "indexSha256" to index.expectedSha256,
                "archiveSha256" to verified.getValue("sdk-emulator"),
                "sourcePropertiesSha256" to selection.contextFiles.single { it.imagePath==
                    "/opt/android-sdk/emulator/source.properties" }.installedSha256,
                "generatedXmlSha256" to ReleaseLocks.sha256(generated),
                "reviewedSelectionRows" to rows.size.toString())).encodeToByteArray())
        writeContextFile(packageXml,generated,65536)
        require(originalFileSha(packageXml)==ReleaseLocks.sha256(generated))
        ReleasePrivateFiles.save(staging.resolve("local-emulator-package.result.json"),
            json.encodeToString(mapOf("origin" to "FIRST_PARTY_LOCAL_GENERATED_NOT_VENDOR_OR_INSTALL",
                "sha256" to ReleaseLocks.sha256(generated),"bytes" to generated.size.toString(),
                "sdkRoot" to sdk.toString())).encodeToByteArray())
        return sdk
    }
    /** Entire child environment: namespace UID0 must not resolve ancillary JVM,
     * Android or XDG state under /root, nor inherit a host proxy/credential. */
    internal fun isolatedAvdEnvironment(context:Path,sdk:Path,avdHome:Path,
        userHome:Path,tmpHome:Path):Map<String,String> {
        require(listOf(context,sdk,avdHome,userHome,tmpHome).all { path ->
            path.isAbsolute && path.normalize()==path } &&
            avdHome.parent==sdk.parent && userHome.parent==sdk.parent &&
            tmpHome.parent==sdk.parent && context!=sdk.parent)
        return mapOf("HOME" to userHome.toString(),
            "ANDROID_USER_HOME" to userHome.toString(),
            "ANDROID_EMULATOR_HOME" to userHome.toString(),
            // Google's AndroidPathLocator treats deprecated PREFS_ROOT and
            // SDK_HOME as competing paths to USER_HOME; setting all three to
            // one directory made getPrefsLocation throw, leaving sdkHandler's
            // androidFolder null when writing the AVD .ini file.
            "ANDROID_AVD_HOME" to avdHome.toString(),
            "ANDROID_HOME" to sdk.toString(),
            "ANDROID_SDK_ROOT" to sdk.toString(),
            "JAVA_HOME" to context.resolve("assets/qualified-tools").toString(),
            "JAVA_TOOL_OPTIONS" to "-Duser.home=$userHome -Djava.io.tmpdir=$tmpHome",
            "TMPDIR" to tmpHome.toString(),"TMP" to tmpHome.toString(),
            "TEMP" to tmpHome.toString(),
            "XDG_CONFIG_HOME" to userHome.toString(),
            "XDG_CACHE_HOME" to userHome.toString(),
            "XDG_DATA_HOME" to userHome.toString(),
            "PATH" to context.resolve("assets/qualified-tools/bin").toString()+":/usr/bin:/bin")
    }
    /** For the reviewed API34 original `avdmanager` also creates a private
     * transient userdata.img; API36 did not. Observe and exclude ONLY those
     * two genuine files from the approved eight image COPY rows;
     * never synthesize it, admit an arbitrary extra or erase the source evidence. */
    internal fun measuredUnselectedAvdOutputs(avdHome:Path,names:List<String>):JsonArray {
        require(names.size==4 && names.toSet().size==4 && names.all {
            it.matches(Regex("p0v3-api(34|36)(-reader)?")) } &&
            Files.isDirectory(avdHome,NOFOLLOW_LINKS) && avdHome.toRealPath()==avdHome &&
            Files.getPosixFilePermissions(avdHome,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwx------"))
        val selected=names.flatMap { name -> listOf(avdHome.resolve("$name.ini"),
            avdHome.resolve("$name.avd/config.ini")) }.toSet()
        val transient=names.filter { it.startsWith("p0v3-api34") }.map {
            avdHome.resolve("$it.avd/userdata.img") }.toSet()
        require(transient.size==2)
        val directories=names.map { avdHome.resolve("$it.avd") }.toSet()+setOf(avdHome)
        val actual=Files.walk(avdHome).use { it.limit(32).toList().toSet() }
        val expected=selected+transient+directories
        require(actual==expected && actual.all { path ->
            path.toRealPath()==path && !Files.isSymbolicLink(path) &&
                (path in directories && Files.isDirectory(path,NOFOLLOW_LINKS) ||
                    path in selected+transient && Files.isRegularFile(path,NOFOLLOW_LINKS)) }) {
            "Only four genuine AVD index/config pairs plus two API34 transient userdata images allowed"
        }
        for(path in directories) require(
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                com.sun.security.auth.module.UnixSystem().uid &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwx------"))
        for(path in selected+transient) require(
            (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                com.sun.security.auth.module.UnixSystem().uid &&
            (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
            Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString(if(path in transient) "rw-r--r--" else "rw-------") &&
            Files.size(path) in if(path in transient) 1L..67108864L else 1L..65536L)
        return JsonArray(transient.sortedBy { it.toString() }.map { path -> buildJsonObject {
            put("relativeFile",avdHome.relativize(path).toString())
            put("bytes",Files.size(path));put("sha256",originalFileSha(path))
            put("origin","AVDMANAGER_TRANSIENT_UNSELECTED_NOT_IMAGE_COPY")
        } })
    }
    internal fun createAvds(operation:Path,context:Path,
        selection:QualificationOfficialSelection,verified:Map<String,String>):List<QualificationOfficialContextFile> {
        val names=listOf(34,36).flatMap { api -> listOf("", "-reader").map { suffix ->
            "p0v3-api$api$suffix" to api } }
        val selected=selection.contextFiles.filter { it.archiveFormat=="AVD_GENERATED" }
        require(selected.size==8 && selected.map { it.imagePath }.toSet()==names.flatMap { (name,_) ->
            listOf("/opt/android-avd/$name.ini","/opt/android-avd/$name.avd/config.ini") }.toSet())
        val javaExecutable=context.resolve("assets/qualified-tools/bin/java")
        require(Files.isRegularFile(javaExecutable,NOFOLLOW_LINKS) && Files.isExecutable(javaExecutable))
        val staging=child(operation,"avd-generation")
        val sdk=detachedAvdSdk(operation,context,selection,verified,staging)
        val generator=sdk.resolve("cmdline-tools/latest/bin/avdmanager")
        require(Files.isRegularFile(generator,NOFOLLOW_LINKS) && Files.isExecutable(generator))
        val avdHome=child(staging,"avd")
        val userHome=child(staging,"home")
        val tmpHome=child(staging,"tmp")
        require(listOf(avdHome,userHome,tmpHome).all { dir ->
            dir.startsWith(staging) && dir.toRealPath()==dir &&
                (Files.getAttribute(dir,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                    com.sun.security.auth.module.UnixSystem().uid &&
                Files.getPosixFilePermissions(dir,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rwx------") })
        writeContextFile(staging.resolve("stdin.txt"),"no\n".encodeToByteArray())
        val unshare=Path.of("/usr/bin/unshare")
        require(Files.isRegularFile(unshare,NOFOLLOW_LINKS) && unshare.toRealPath()==unshare &&
            (Files.getAttribute(unshare,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
            Files.getPosixFilePermissions(unshare,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rwxr-xr-x") &&
            originalFileSha(unshare)=="e7d3961bd874d5a4fe531efe6feb61b358b8000bd8c5fe91c5f1bdd9af81a002") {
            "Only the measured OS network-namespace tool may run avdmanager"
        }
        for((name,api) in names) {
            val image=context.resolve("assets/android-sdk/system-images/android-$api/google_apis/x86_64")
            require(Files.isRegularFile(image.resolve("system.img"),NOFOLLOW_LINKS) &&
                Files.isRegularFile(image.resolve("source.properties"),NOFOLLOW_LINKS))
            val intent=staging.resolve("$name.intent.json")
            val command=listOf(unshare.toString(),"--user","--map-root-user","--net","--",
                generator.toString(),"create","avd","--force","--name",name,
                "--package","system-images;android-$api;google_apis;x86_64",
                "--path",avdHome.resolve("$name.avd").toString())
            ReleasePrivateFiles.save(intent,json.encodeToString(command).encodeToByteArray())
            floors()
            val stdout=staging.resolve("$name.stdout")
            ReleasePrivateFiles.save(stdout,byteArrayOf(10))
            val builder=ProcessBuilder(command).redirectInput(staging.resolve("stdin.txt").toFile())
                .redirectErrorStream(true).redirectOutput(stdout.toFile())
            val environment=builder.environment()
            environment.clear()
            environment.putAll(isolatedAvdEnvironment(context,sdk,avdHome,userHome,tmpHome))
            val exit=try {
                val process=builder.start()
                if(!process.waitFor(180,java.util.concurrent.TimeUnit.SECONDS)) {
                    process.destroyForcibly().waitFor()
                    error("AVD creation timed out; retain intent; never replay")
                }
                process.exitValue()
            } catch(failure:Exception) {
                ReleasePrivateFiles.save(staging.resolve("$name.uncertain.json"),
                    json.encodeToString(mapOf("kind" to failure.javaClass.simpleName)).encodeToByteArray())
                throw failure
            }
            val outputBytes=Files.size(stdout)
            ReleasePrivateFiles.save(staging.resolve("$name.ack.json"),
                json.encodeToString(mapOf("exit" to exit.toString(),
                    "stdoutBytes" to outputBytes.toString(),
                    "stdoutSha256" to if(outputBytes in 0..65536)
                        ReleaseLocks.sha256(Files.readAllBytes(stdout)) else "OVERSIZED"))
                    .encodeToByteArray())
            require(exit==0 && outputBytes in 0..65536)
        }
        val transient=measuredUnselectedAvdOutputs(avdHome,names.map { it.first })
        ReleasePrivateFiles.save(staging.resolve("unselected-generated-userdata.json"),
            json.encodeToString(buildJsonObject {
                put("schemaVersion",1);put("origin","GENUINE_AVDMANAGER_NOT_SELECTED_COPY")
                put("files",transient)
            }).encodeToByteArray())
        val output=mutableListOf<QualificationOfficialContextFile>()
        for(row in selected) {
            val relative=row.imagePath.removePrefix("/opt/android-avd/")
            val original=avdHome.resolve(relative)
            require(original.toRealPath()==original && Files.size(original) in 1..65536)
            val bytes=Files.readAllBytes(original)
            require(bytes.all { it==10.toByte() || it==13.toByte() || it.toInt() in 32..126 })
            val text=bytes.decodeToString(throwOnInvalidSequence=true)
            // avdmanager writes its actual temporary path to the .ini index;
            // replace exactly that generated line, never synthesize a config.
            val normalized=if(relative.endsWith(".ini") && !relative.endsWith("/config.ini")) {
                val from="path=${avdHome.resolve(relative.removeSuffix(".ini")+".avd")}"
                require(text.lines().count { it==from }==1)
                text.replace(from,"path=/opt/android-avd/${relative.removeSuffix(".ini")}.avd")
            } else text
            require(!normalized.contains(staging.toString()) && !normalized.contains(context.toString()))
            val image=context.resolve(contextSourcePath(row.imagePath))
            var parent=context
            for(part in contextSourcePath(row.imagePath).split('/').dropLast(1)) {
                parent=parent.resolve(part)
                if(!Files.exists(parent,NOFOLLOW_LINKS)) {
                    Files.createDirectory(parent,PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwxr-xr-x")))
                    require(Files.isDirectory(parent,NOFOLLOW_LINKS) && parent.toRealPath()==parent)
                    Files.setPosixFilePermissions(parent,PosixFilePermissions.fromString("rwxr-xr-x"))
                }
                require(parent.toRealPath()==parent && Files.isDirectory(parent,NOFOLLOW_LINKS) &&
                    Files.getPosixFilePermissions(parent,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rwxr-xr-x"))
            }
            require(row.archiveFormat=="AVD_GENERATED" && row.installedMode==420 &&
                row.imagePath in selected.map { it.imagePath })
            writeContextFile(image,normalized.encodeToByteArray(),65536)
            // The owner wrapper's umask is private. Only these eight newly
            // generated, explicitly selected COPY files become non-root readable;
            // never chmod the original avdmanager outputs or SDK archives.
            Files.setPosixFilePermissions(image,PosixFilePermissions.fromString("rw-r--r--"))
            require(Files.getPosixFilePermissions(image,NOFOLLOW_LINKS)==
                PosixFilePermissions.fromString("rw-r--r--"))
            output+=row.copy(installedSha256=originalFileSha(image),installedBytes=Files.size(image))
        }
        ReleasePrivateFiles.save(staging.resolve("result.json"),
            json.encodeToString(buildJsonObject {
                put("schemaVersion",1)
                put("assets",JsonArray(output.sortedBy { it.imagePath }.map { row ->
                    buildJsonObject {
                        put("imagePath",row.imagePath)
                        put("sha256",row.installedSha256)
                        put("size",row.installedBytes)
                        put("mode",row.installedMode)
                        put("generator",selection.assets.single {
                            it.id==row.assetId }.url)
                    }
                }))
                put("invocations",JsonArray(names.map { (name,_) -> buildJsonObject {
                    put("name",name)
                    put("intentSha256",ReleaseLocks.sha256(ReleasePrivateFiles.read(
                        staging.resolve("$name.intent.json"),8192)))
                    put("ackSha256",ReleaseLocks.sha256(ReleasePrivateFiles.read(
                        staging.resolve("$name.ack.json"),8192)))
                } }))
            }).encodeToByteArray())
        return output
    }
    /** The same exact-member extractor and retained exit ACK serve both the preliminary
     * signed Debian binary custody and the later complete client context. No uncertain
     * attempt is replayable; a failed extraction leaves its original intent and ACK. */
    private fun extractSelected(operation:Path,context:Path,selection:QualificationOfficialSelection,
        verified:Map<String,String>,group:List<QualificationOfficialContextFile>,number:Int) {
        require(number in 1..240 && group.isNotEmpty() && group.map { it.assetId }.toSet().size==1 &&
            group.map { it.archiveFormat }.toSet().size==1)
        val asset=selection.assets.single { it.id==group.first().assetId }
        val archive=operation.resolve("${asset.id}.original")
        val transfer=json.decodeFromString<QualificationOfficialTransferAck>(
            originalAckEvidence(operation,asset,verified.getValue(asset.id))
                .decodeToString(throwOnInvalidSequence=true))
        require(transfer.schemaVersion==1 && transfer.id==asset.id && transfer.httpStatus==200 &&
            transfer.actualSha256==verified[asset.id] && transfer.bytes==asset.expectedBytes &&
            Files.isRegularFile(archive,NOFOLLOW_LINKS) && Files.size(archive)==transfer.bytes &&
            originalFileSha(archive)==transfer.actualSha256)
        val rows=group.map { file -> buildJsonObject {
            put("archiveFormat",file.archiveFormat);put("archiveMember",file.archiveMember)
            put("sourcePath",contextSourcePath(file.imagePath))
            put("installedBytes",file.installedBytes);put("installedSha256",file.installedSha256)
            put("installedMode",file.installedMode);put("generatedText",file.generatedText)
        } }
        val plan=json.encodeToString(buildJsonObject { put("files",JsonArray(rows)) }).encodeToByteArray()
        val stage="extract-%04d".format(number)
        ReleasePrivateFiles.save(operation.resolve("$stage.plan.json"),plan)
        ReleasePrivateFiles.save(operation.resolve("$stage.intent.json"),
            json.encodeToString(mapOf("assetId" to asset.id,"originalSha256" to
                verified.getValue(asset.id),"planSha256" to ReleaseLocks.sha256(plan))).encodeToByteArray())
        floors()
        val stdout=operation.resolve("$stage.stdout")
        ReleasePrivateFiles.save(stdout,byteArrayOf(10))
        val returned=try {
            val process=ProcessBuilder("/usr/bin/python3","-I","-c",extractor,
                operation.resolve("$stage.plan.json").toString(),archive.toString(),context.toString())
                .redirectErrorStream(true).redirectOutput(stdout.toFile()).start()
            if(!process.waitFor(900,java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor()
                error("Context extraction timeout; outcome unknown; never replay")
            }
            process.exitValue()
        } catch(failure:Exception) {
            ReleasePrivateFiles.save(operation.resolve("$stage.uncertain.json"),
                json.encodeToString(mapOf("kind" to failure.javaClass.simpleName)).encodeToByteArray())
            throw failure
        }
        val outputBytes=Files.size(stdout)
        ReleasePrivateFiles.save(operation.resolve("$stage.ack.json"),
            json.encodeToString(mapOf("actualExit" to returned.toString(),
                "outputBytes" to outputBytes.toString(),
                "outputSha256" to if(outputBytes in 0..65536)
                    ReleaseLocks.sha256(Files.readAllBytes(stdout)) else "OVERSIZED"))
                .encodeToByteArray())
        require(outputBytes in 1..65536 && returned==0) {
            "Original archive materialization failed; preserve actual exit ACK"
        }
        for(file in group) {
            val path=context.resolve(contextSourcePath(file.imagePath))
            require(Files.isRegularFile(path,NOFOLLOW_LINKS) && path.toRealPath()==path &&
                Files.size(path)==file.installedBytes && originalFileSha(path)==file.installedSha256)
        }
    }
    /** No-context preliminary selection still retains real, exact Debian members
     * for root review. It is NEVER a complete build context or image input. */
    private fun preliminaryMembers(operation:Path,selection:QualificationOfficialSelection,
        verified:Map<String,String>) {
        require(selection.contextFiles.isEmpty() && selection.preliminaryDebMembers.isNotEmpty())
        val context=child(operation,"context")
        val grouped=selection.preliminaryDebMembers.groupBy { it.packageName }.toSortedMap()
        require(grouped.size in 1..240 && selection.assets.filter {
            it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }.map { it.packageName }.toSet().containsAll(grouped.keys))
        for((index,entry) in grouped.entries.withIndex()) {
            val (packageName,members)=entry
            val asset=selection.assets.single { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" &&
                it.packageName==packageName && it.id=="deb-$packageName" }
            val files=members.sortedBy { it.relativeFile }.map { row ->
                QualificationOfficialContextFile(asset.id,"DEB",row.archiveMember,
                    "$localRoot${row.relativeFile}",row.installedSha256,row.installedBytes,
                    row.installedMode,"first-party-derived")
            }
            extractSelected(operation,context,selection,verified,files,index+1)
        }
        val base=context.resolve("assets/qualified-tools/seafile-v9.0.15")
        require(base.toRealPath()==base && Files.isDirectory(base,NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(base,NOFOLLOW_LINKS)==mode)
        for(row in selection.preliminaryDebMembers) {
            val path=base.resolve(row.relativeFile)
            require(path.normalize()==path && path.startsWith(base) &&
                Files.size(path)==row.installedBytes &&
                originalFileSha(path)==row.installedSha256 &&
                Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString(if(row.installedMode==448) "rwx------" else "rw-------"))
        }
    }
    private fun stageContext(operation:Path,selection:QualificationOfficialSelection,
        verified:Map<String,String>):Path {
        require(selection.mode=="VERIFIED_ORIGINALS" && selection.contextFiles.isNotEmpty())
        val context=child(operation,"context")
        // The pinned root publisher copies only reviewed NEW bytes into this
        // operation. It never opens the root-only trust tree as the actor or chmods
        // the original; independently reverify all copied signed bytes here.
        reviewedDerived(operation,context,selection,verified)
        for((number,group) in selection.contextFiles.filter {
                it.archiveFormat !in setOf("LOCAL_VERIFIED","AVD_GENERATED") }
                .groupBy { it.assetId to it.archiveFormat }.values.withIndex()) {
            extractSelected(operation,context,selection,verified,group,number+1)
        }
        val assets=context.resolve("assets")
        require(Files.isDirectory(assets,NOFOLLOW_LINKS) && !Files.isSymbolicLink(assets))
        val installed=selection.contextFiles.filter { it.archiveFormat!="AVD_GENERATED" }+
            createAvds(operation,context,selection,verified)
        val rows=installed.sortedBy { it.imagePath }.map { file ->
            val local=file.assetId==localClosureAssetId
            val source=selection.assets.singleOrNull { it.id==file.assetId }
            require((local && file.archiveMember in signerFiles && source==null &&
                file.archiveFormat=="LOCAL_VERIFIED" && file.origin=="first-party-derived") ||
                (!local && source!=null))
            buildJsonObject {
                put("imagePath",file.imagePath);put("sourcePath",contextSourcePath(file.imagePath))
                put("sha256",file.installedSha256);put("size",file.installedBytes)
                put("sourceUri",if(local) "first-party-local:sha256:${selection.derivedClosureSha256}"
                    else requireNotNull(source).url)
                put("sourceSha256",if(local) file.installedSha256 else verified.getValue(file.assetId))
                put("origin",file.origin)
            }
        }
        writeReadableContextDescriptor(context,assets.resolve("source-manifest.json"),json.encodeToString(buildJsonObject {
            put("schemaVersion",1);put("assets",JsonArray(rows)) }).encodeToByteArray(),4*1024*1024)
        val recipe=requireNotNull(javaClass.classLoader.getResourceAsStream(
            "runtime/qualified-client-base.Containerfile")) { "Pinned base recipe absent" }.use {
            it.readNBytes(65537) }
        require(recipe.size in 1..65536 && ReleaseLocks.sha256(recipe)==
            QualificationClientBaseMaterialization.RECIPE_SHA256)
        writeReadableContextDescriptor(context,context.resolve("qualified-client-base.Containerfile"),recipe,65536)
        val metadata=selection.assets.single { it.category=="ANDROID_REPOSITORY_METADATA" }
        val original=operation.resolve("${metadata.id}.original")
        val raw=ReleasePrivateFiles.read(original,64*1024*1024)
        require(ReleaseLocks.sha256(raw)==verified.getValue(metadata.id))
        val official=context.resolve("official")
        Files.createDirectory(official,PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rwxr-xr-x")))
        writeContextFile(official.resolve("android-repository.xml"),raw,64*1024*1024)
        writeContextFile(official.resolve("android-sdk-license.txt"),
            selection.reviewedLicenseText.encodeToByteArray())
        // The base planner repeats this check under its own build lock. Do not issue
        // a materialized-context receipt for a selected subset or unlisted COPY bytes.
        QualificationClientBaseMaterialization.validateStagedContext(context)
        return context // Upstream signatures and native image identity are separate gates.
    }
    internal fun requestedAssets(selection:QualificationOfficialSelection,
        request:QualificationOfficialAcquisitionRequest):List<QualificationOfficialAsset> {
        require(request.schemaVersion==1 && request.id.matches(Regex("qca-[a-f0-9]{12}")) &&
            hash.matches(request.selectionSha256) &&
            (!request.copyFromNamedSuccessfulPredecessors ||
                request.selectionSha256=="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4" &&
                request.assetId==null && selection.mode=="VERIFIED_ORIGINALS"))
        return if(selection.mode=="METADATA_OBSERVATION") {
            require(request.assetId!=null) { "One GET invocation per selected metadata index" }
            listOf(selection.assets.single { it.id==request.assetId && it.category in metadataKinds })
        } else {
            require(request.assetId==null) { "Binary selection must not impersonate metadata-only scope" }
            if(selection.mode=="DONETICK_APK_VERIFICATION")
                listOf(selection.assets.single { it.category=="DONETICK_APK" })
            else selection.assets.sortedBy { it.id }
        }
    }
    fun acquire(request:QualificationOfficialAcquisitionRequest,base:Path):QualificationOfficialAcquisitionResult {
        require(base==GenerationRuntime.BASE.resolve("qualification-client-acquisitions"))
        val selected=selection(request.selectionSha256)
        val targets=requestedAssets(selected,request)
        ReleasePrivateFiles.directory(base)
        val operation=child(base,request.id)
        val selectionBytes=Files.readAllBytes(selectionPath(request.selectionSha256))
        require(ReleaseLocks.sha256(selectionBytes)==request.selectionSha256 &&
            json.decodeFromString<QualificationOfficialSelection>(
                selectionBytes.decodeToString(throwOnInvalidSequence=true))==selected)
        ReleasePrivateFiles.save(operation.resolve("selection.json"),selectionBytes)
        val results=linkedMapOf<String,String>()
        fun fetch(asset:QualificationOfficialAsset) {
            results[asset.id]=if(request.copyFromNamedSuccessfulPredecessors)
                copySuccessfulOriginal(operation,asset,request.selectionSha256)
            else transfer(operation,asset).actualSha256
        }
        // The selected Adoptium archive is bound to an ACKNOWLEDGED original,
        // not a future mutable `latest` response with changed download counters.
        val jdkIndex=selected.assets.singleOrNull { it.category=="JDK_UPSTREAM_METADATA" }
        if(selected.mode=="VERIFIED_ORIGINALS" && jdkIndex!=null &&
            selected.assets.any { it.category=="JDK21_ARCHIVE" }) {
            val retained=retainedAdoptiumMetadata(base,jdkIndex)
            ReleasePrivateFiles.save(operation.resolve("${jdkIndex.id}.original"),retained)
            val previous=base.resolve("qca-a1f38c9e06c5")
            ReleasePrivateFiles.save(operation.resolve("jdk-metadata-predecessor.json"),
                json.encodeToString(mapOf("sourceAcquisitionId" to "qca-a1f38c9e06c5",
                    "sourceSelectionSha256" to "f5f06e926d30910c047ba78e4c975a300372ab113e54f680fa9644559d431852",
                    "sourceMetadataSha256" to jdkIndex.expectedSha256,
                    "sourceTransferAckSha256" to ReleaseLocks.sha256(ReleasePrivateFiles.read(
                        previous.resolve("${jdkIndex.id}.ack.json"),8192)),
                    "sourceResultSha256" to ReleaseLocks.sha256(ReleasePrivateFiles.read(
                        previous.resolve("acquisition.result.json"),65536)),
                    "newHttpAttempt" to "false")).encodeToByteArray())
            results[jdkIndex.id]=jdkIndex.expectedSha256
        }
        // Verify independently selected Google index bytes and exact package
        // archive URL/SHA-1/length BEFORE any SDK archive GET is attempted.
        for(asset in targets.filter { it.category in setOf("ANDROID_REPOSITORY_METADATA",
                "ANDROID_SYSTEM_IMAGE_METADATA","CHROMIUM_UPSTREAM_METADATA",
                "JDK_UPSTREAM_METADATA","DONETICK_RELEASE_METADATA") && it.id !in results }) fetch(asset)
        if(selected.mode=="DONETICK_APK_VERIFICATION") {
            val release=selected.assets.single { it.category=="DONETICK_RELEASE_METADATA" }
            val apk=selected.assets.single { it.category=="DONETICK_APK" }
            val original=retainedDonetickMetadata(base,release)
            donetickApkBinding(original,release,apk)
            ReleasePrivateFiles.save(operation.resolve("metadata-predecessor.json"),
                json.encodeToString(mapOf("sourceAcquisitionId" to "qca-819a7f5e9f6a",
                    "sourceSelectionSha256" to "28fce5d0679a7c3dcfec83c134e6d6d2f2a4667b4432cbade964092ff674748d",
                    "sourceMetadataSha256" to release.expectedSha256)).encodeToByteArray())
        }
        for(asset in selected.assets.filter { it.category=="ANDROID_SDK_ARCHIVE" }) {
            val indexCategory=if(asset.androidPackagePath.startsWith("system-images;"))
                "ANDROID_SYSTEM_IMAGE_METADATA" else "ANDROID_REPOSITORY_METADATA"
            val source=selected.assets.filter { it.category==indexCategory &&
                results[it.id]==asset.reviewedMetadataSha256 }.single()
            androidArchiveBinding(ReleasePrivateFiles.read(operation.resolve("${source.id}.original"),
                64*1024*1024),source.url,asset)
        }
        for(kind in listOf("CHROMIUM_ARCHIVE","JDK21_ARCHIVE")) {
            val archive=selected.assets.singleOrNull { it.category==kind } ?: continue
            val index=selected.assets.single { it.category==if(kind=="CHROMIUM_ARCHIVE")
                "CHROMIUM_UPSTREAM_METADATA" else "JDK_UPSTREAM_METADATA" }
            require(results[index.id]==archive.reviewedMetadataSha256)
            vendorArchiveBinding(ReleasePrivateFiles.read(operation.resolve("${index.id}.original"),
                64*1024*1024),index,archive)
        }
        val binaryAssets=selected.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
        if(binaryAssets.isNotEmpty()) {
            val previous=if(selected.mode in setOf("SIGNED_PROVIDER_ORIGINALS","SIGNED_QT_XCB_ORIGINALS")) {
                val prior=base.resolve("qca-7348cf25a429")
                val priorSelection=ReleasePrivateFiles.read(prior.resolve("selection.json"),4194304)
                val priorResult=ReleasePrivateFiles.read(prior.resolve("acquisition.result.json"),65536)
                val acknowledged=json.decodeFromString<QualificationOfficialAcquisitionResult>(
                    priorResult.decodeToString(throwOnInvalidSequence=true))
                val manifest=prior.resolve("context/assets/source-manifest.json")
                // This *context descriptor* is deliberately 0644 inside the private
                // acquisition tree. It is NOT a 0600 ReleasePrivateFiles control
                // record; authenticate its owner, no-follow mode, size and bytes.
                require(Files.isRegularFile(manifest,NOFOLLOW_LINKS) &&
                    manifest.toRealPath()==manifest && Files.size(manifest) in 1..4194304 &&
                    (Files.getAttribute(manifest,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                        com.sun.security.auth.module.UnixSystem().uid &&
                    (Files.getAttribute(manifest,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                    Files.getPosixFilePermissions(manifest,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rw-r--r--") &&
                    ReleaseLocks.sha256(Files.newInputStream(manifest,NOFOLLOW_LINKS).use {
                        it.readNBytes(4194305) })==
                        "1bfa535b11ad7ebf2c997f683a61af2eea4204fc2c35ce823256283129a5eea4" &&
                    ReleaseLocks.sha256(priorSelection)==
                        "01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4" &&
                    acknowledged.selectedSha256==ReleaseLocks.sha256(priorSelection) &&
                    acknowledged.id=="qca-7348cf25a429" && acknowledged.materializedContextReady &&
                    acknowledged.stagedContextPath==prior.resolve("context").toString())
                prior
            } else null
            fun original(kind:String)=selected.assets.single { it.category==kind }
            val sourceKinds=listOf("SEAFILE_DEBIAN_INRELEASE","SEAFILE_DEBIAN_SOURCES",
                "SEAFILE_ORIGINAL_TAR","SEAFILE_DEBIAN_PACKAGES")
            if(previous==null) for(kind in sourceKinds) {
                val asset=original(kind)
                if(asset.id !in results) fetch(asset)
            }
            fun pinned(kind:String):ActivationInput {
                if(previous!=null) {
                    val priorSelection=json.decodeFromString<QualificationOfficialSelection>(
                        ReleasePrivateFiles.read(previous.resolve("selection.json"),4194304)
                            .decodeToString(throwOnInvalidSequence=true))
                    val priorResult=json.decodeFromString<QualificationOfficialAcquisitionResult>(
                        ReleasePrivateFiles.read(previous.resolve("acquisition.result.json"),65536)
                            .decodeToString(throwOnInvalidSequence=true))
                    val source=priorSelection.assets.single { it.category==kind }
                    require(priorResult.artifacts[source.id]==source.expectedSha256)
                    return ActivationInput(previous.resolve("${source.id}.original").toString(),
                        source.expectedSha256)
                }
                val asset=original(kind)
                return ActivationInput(operation.resolve("${asset.id}.original").toString(),
                    results.getValue(asset.id))
            }
            // Verify the same retained signed sid index and historical freshness
            // disposition before ANY of these five additional original GETs.
            val packageNames=if(previous!=null) {
                val old=json.decodeFromString<QualificationOfficialSelection>(
                    ReleasePrivateFiles.read(previous.resolve("selection.json"),4194304)
                        .decodeToString(throwOnInvalidSequence=true))
                val priorNames=old.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
                    .map { it.packageName }.toSet()
                if(selected.mode=="SIGNED_QT_XCB_ORIGINALS") {
                    val existing=base.resolve("qca-971aeb533cdc")
                    val selectionBytes=ReleasePrivateFiles.read(existing.resolve("selection.json"),4194304)
                    val prior=json.decodeFromString<QualificationOfficialSelection>(
                        selectionBytes.decodeToString(throwOnInvalidSequence=true))
                    val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
                        ReleasePrivateFiles.read(existing.resolve("acquisition.result.json"),65536)
                            .decodeToString(throwOnInvalidSequence=true))
                    require(ReleaseLocks.sha256(selectionBytes)==
                        "162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3" &&
                        prior.mode=="SIGNED_PROVIDER_ORIGINALS" && prior.assets.size==5 &&
                        result.id=="qca-971aeb533cdc" &&
                        result.selectedSha256==ReleaseLocks.sha256(selectionBytes) &&
                        !result.materializedContextReady && !result.sdkLicenseReviewed &&
                        prior.assets.all { asset ->
                            val ack=json.decodeFromString<QualificationOfficialTransferAck>(
                                ReleasePrivateFiles.read(existing.resolve("${asset.id}.ack.json"),8192)
                                    .decodeToString(throwOnInvalidSequence=true))
                            val original=existing.resolve("${asset.id}.original")
                            ack.id==asset.id && ack.httpStatus==200 &&
                                ack.bytes==asset.expectedBytes &&
                                ack.actualSha256==asset.expectedSha256 &&
                                result.artifacts[asset.id]==asset.expectedSha256 &&
                                Files.isRegularFile(original,NOFOLLOW_LINKS) &&
                                Files.size(original)==asset.expectedBytes &&
                                originalFileSha(original)==asset.expectedSha256
                        })
                    priorNames+prior.assets.map { it.packageName }+binaryAssets.map { it.packageName }
                } else priorNames+binaryAssets.map { it.packageName }
            } else binaryAssets.map { it.packageName }.toSet()
            val proofs=QualificationSeafileUpstreamSource.verifiedBinaryIndex(
                QualificationSeafileUpstreamSelection(pinned("SEAFILE_DEBIAN_INRELEASE"),
                    pinned("SEAFILE_DEBIAN_SOURCES"),pinned("SEAFILE_ORIGINAL_TAR")),
                pinned("SEAFILE_DEBIAN_PACKAGES"),packageNames)
            require(proofs.size==packageNames.size && (binaryAssets.size in 4..240 ||
                selected.mode=="SIGNED_QT_XCB_ORIGINALS" && binaryAssets.size==2))
            val root="https://snapshot.debian.org/archive/debian/20250813T120000Z/"
            for(asset in binaryAssets) {
                val proof=proofs.single { it.packageName==asset.packageName &&
                    asset.url==root+it.filename }
                require(asset.expectedSha256==proof.archiveSha256 &&
                    asset.expectedBytes==proof.archiveBytes) {
                    "Reviewed Debian binary selection differs from authenticated Packages index"
                }
            }
            require(binaryAssets.map { it.url }.distinct().size==binaryAssets.size)
        }
        for(asset in targets.filter { it.id !in results }) fetch(asset)
        if(selected.preliminaryDebMembers.isNotEmpty()) preliminaryMembers(operation,selected,results)
        val staged=if(selected.contextFiles.isEmpty()) null else stageContext(operation,selected,results)
        val recorded=QualificationOfficialAcquisitionResult(id=request.id,
            selectedSha256=request.selectionSha256,artifacts=results,
            sdkLicenseReviewed=selected.mode=="VERIFIED_ORIGINALS" && selected.sdkLicenseReviewed,
            materializedContextReady=staged!=null,
            metadataObservationOnly=selected.mode=="METADATA_OBSERVATION",
            stagedContextPath=staged?.toString())
        ReleasePrivateFiles.save(operation.resolve("acquisition.result.json"),
            json.encodeToString(recorded).encodeToByteArray())
        return recorded // No unchecked SDK install, AVD creation, signer claim or image pin.
    }
}
