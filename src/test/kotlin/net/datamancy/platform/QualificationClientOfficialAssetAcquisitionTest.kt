package net.datamancy.platform

import java.io.ByteArrayInputStream
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Synthetic in-memory transport only: never downloads, accepts an SDK licence or publishes a key. */
class QualificationClientOfficialAssetAcquisitionTest {
    private val bytes="unit-only-original-asset".encodeToByteArray()
    private val sha=ReleaseLocks.sha256(bytes)
    private val asset=QualificationOfficialAsset("google-repository", "https://dl.google.com/android/repository/repository2-3.xml",
        sha,bytes.size.toLong(),"ANDROID_REPOSITORY_METADATA")
    private fun root():Path=Files.createTempDirectory("qclient-source-transfer-").also {
        Files.setPosixFilePermissions(it,PosixFilePermissions.fromString("rwx------"))
    }
    @Test fun `only fresh manifest and recipe descriptors gain selected non-root readable modes`() {
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Pure fresh descriptor mode test cannot GET") },{})
        val context=root()
        val assets=context.resolve("assets")
        Files.createDirectory(assets)
        Files.setPosixFilePermissions(assets,PosixFilePermissions.fromString("rwxr-xr-x"))
        val manifest="new-local-manifest\n".encodeToByteArray()
        val recipe="new-local-recipe\n".encodeToByteArray()
        for((target,bytes) in listOf(assets.resolve("source-manifest.json") to manifest,
                context.resolve("qualified-client-base.Containerfile") to recipe)) {
            actor.writeReadableContextDescriptor(context,target,bytes,65536)
            assertEquals(PosixFilePermissions.fromString("rw-r--r--"),Files.getPosixFilePermissions(target))
            assertEquals(ReleaseLocks.sha256(bytes),ReleaseLocks.sha256(Files.readAllBytes(target)))
            assertFails { actor.writeReadableContextDescriptor(context,target,bytes,65536) }
        }
        assertFails { actor.writeReadableContextDescriptor(context,
            assets.resolve("sdk-emulator.original"),byteArrayOf(1),65536) }
    }
    @Test fun `five signed sid provider originals are only narrow metadata-free original transfers`() {
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Five-only signed original validation must not GET") },{})
        val bytes=requireNotNull(javaClass.getResourceAsStream(
            "/qualification-five-sid-providers.json")).use { it.readAllBytes() }
        val digest="162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3"
        assertEquals(digest,ReleaseLocks.sha256(bytes))
        val selected=kotlinx.serialization.json.Json.decodeFromString<QualificationOfficialSelection>(
            bytes.decodeToString())
        actor.validate(selected)
        assertEquals(listOf("deb-libxkbfile1","deb-libxtst6","deb-lsb-base",
            "deb-sysvinit-utils","deb-x11-common"),actor.requestedAssets(selected,
            QualificationOfficialAcquisitionRequest(id="qca-0123456789ab",selectionSha256=digest))
            .map { it.id })
        assertFails { actor.validate(selected.copy(sdkLicenseReviewed=true)) }
        assertFails { actor.validate(selected.copy(contextFiles=listOf(
            QualificationOfficialContextFile("deb-libxtst6","DEB","x","/usr/lib/x",sha,1,420,
                "distribution-package")))) }
        assertFails { actor.validate(selected.copy(assets=selected.assets.dropLast(1))) }
        assertFails { actor.validate(selected.copy(assets=selected.assets+
            selected.assets.first().copy(id="deb-fake",packageName="fake"))) }
        assertFails { actor.requestedAssets(selected,QualificationOfficialAcquisitionRequest(
            id="qca-0123456789ab",selectionSha256=digest,copyFromNamedSuccessfulPredecessors=true)) }
    }
    @Test fun `two Qt Xcb signed originals never re-acquire five providers or claim build context`() {
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Signed Qt Xcb original validation must not GET") },{})
        val bytes=requireNotNull(javaClass.getResourceAsStream(
            "/qualification-two-qt-xcb-sid-providers.json")).use { it.readAllBytes() }
        val digest="51578b5f5601845e06ca3f4f510e6a22db0681d1c0ab212d0f0eafb0e8c5d911"
        assertEquals(digest,ReleaseLocks.sha256(bytes))
        val selected=kotlinx.serialization.json.Json.decodeFromString<QualificationOfficialSelection>(
            bytes.decodeToString())
        actor.validate(selected)
        assertEquals(listOf("deb-libice6","deb-libsm6"),actor.requestedAssets(selected,
            QualificationOfficialAcquisitionRequest(id="qca-0123456789ab",selectionSha256=digest))
            .map { it.id })
        assertFails { actor.validate(selected.copy(sdkLicenseReviewed=true)) }
        assertFails { actor.validate(selected.copy(assets=selected.assets.dropLast(1))) }
        assertFails { actor.validate(selected.copy(assets=selected.assets+
            selected.assets.first().copy(id="deb-libtiff5",packageName="libtiff5"))) }
        assertFails { actor.requestedAssets(selected,QualificationOfficialAcquisitionRequest(
            id="qca-0123456789ab",selectionSha256=digest,copyFromNamedSuccessfulPredecessors=true)) }
    }
    @Test fun `named successful predecessor copies are opt-in only for the exact reviewed full selection`() {
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Named predecessor request must never call a GET in this source test") },{})
        val selected=QualificationOfficialSelection(sdkLicenseReviewed=true,
            sdkLicenseSha256=sha,assets=listOf(asset))
        val id="qca-0123456789ab"
        val full="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4"
        val request=QualificationOfficialAcquisitionRequest(id=id,selectionSha256=full,
            copyFromNamedSuccessfulPredecessors=true)
        assertEquals(listOf(asset),actor.requestedAssets(selected,request))
        assertFails { actor.requestedAssets(selected,request.copy(selectionSha256="0".repeat(64))) }
        assertFails { actor.requestedAssets(selected,request.copy(assetId=asset.id)) }
        assertFails { actor.requestedAssets(selected.copy(mode="METADATA_OBSERVATION"),request) }
        assertFalse(QualificationOfficialAcquisitionRequest(id=id,selectionSha256=full)
            .copyFromNamedSuccessfulPredecessors)
    }
    @Test fun `actual AVD generated userdata is bounded transient not selected or arbitrary copy`() {
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("AVD output tree test must not GET") },{})
        val avd=root()
        val names=listOf("p0v3-api34","p0v3-api34-reader","p0v3-api36","p0v3-api36-reader")
        for(name in names) {
            val directory=avd.resolve("$name.avd")
            Files.createDirectory(directory)
            Files.setPosixFilePermissions(directory,PosixFilePermissions.fromString("rwx------"))
            for(path in listOf(avd.resolve("$name.ini"),directory.resolve("config.ini"))) {
                Files.write(path,"genuine-test-only\n".encodeToByteArray())
                Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"))
            }
            if(name.startsWith("p0v3-api34")) {
                val userdata=directory.resolve("userdata.img")
                Files.write(userdata,ByteArray(1048576))
                Files.setPosixFilePermissions(userdata,PosixFilePermissions.fromString("rw-r--r--"))
            }
        }
        val transient=actor.measuredUnselectedAvdOutputs(avd,names)
        assertEquals(2,transient.size)
        assertTrue(transient.all { it.toString().contains("AVDMANAGER_TRANSIENT_UNSELECTED_NOT_IMAGE_COPY") })
        val foreign=avd.resolve("p0v3-api36.avd/userdata.img")
        Files.write(foreign,byteArrayOf(1))
        assertFails { actor.measuredUnselectedAvdOutputs(avd,names) }
    }
    @Test fun `networkless avd child has only staged Android JVM and XDG homes`() {
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Pure child-environment test must never GET") },{})
        val staging=Path.of("/tmp/qca-source-test/avd-generation")
        val context=Path.of("/tmp/qca-source-test/context")
        val homes=actor.isolatedAvdEnvironment(context,staging.resolve("sdk"),
            staging.resolve("avd"),staging.resolve("home"),staging.resolve("tmp"))
        assertEquals(15,homes.size)
        for(key in listOf("HOME","ANDROID_USER_HOME","ANDROID_EMULATOR_HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME","XDG_DATA_HOME"))
            assertEquals(staging.resolve("home").toString(),homes.getValue(key))
        assertEquals(staging.resolve("avd").toString(),homes.getValue("ANDROID_AVD_HOME"))
        for(key in listOf("TMP","TEMP","TMPDIR"))
            assertEquals(staging.resolve("tmp").toString(),homes.getValue(key))
        assertEquals("-Duser.home=${staging.resolve("home")} -Djava.io.tmpdir=${staging.resolve("tmp")}",
            homes.getValue("JAVA_TOOL_OPTIONS"))
        assertEquals(staging.resolve("sdk").toString(),homes.getValue("ANDROID_SDK_ROOT"))
        assertEquals(homes.getValue("ANDROID_SDK_ROOT"),homes.getValue("ANDROID_HOME"))
        assertEquals(context.resolve("assets/qualified-tools").toString(),homes.getValue("JAVA_HOME"))
        assertFalse(homes.values.any { it.contains("/root") } ||
            homes.keys.any { it.contains("PROXY") || it.contains("CREDENTIAL") } ||
            listOf("ANDROID_PREFS_ROOT","ANDROID_SDK_HOME").any { it in homes })
        assertFails { actor.isolatedAvdEnvironment(context,Path.of("/root/sdk"),
            staging.resolve("avd"),staging.resolve("home"),staging.resolve("tmp")) }
    }
    @Test fun `approved Chromium CDN redirect is only exact reviewed HTTPS host path without query`() {
        val original=URI.create("https://cdn.playwright.dev/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip")
        val approved=URI.create("https://playwright.download.prss.microsoft.com/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip")
        val binding=QualificationClientOfficialAssetAcquisition
        assertTrue(binding.approvedChromiumRedirect(original,approved))
        for(foreign in listOf(
            URI.create(approved.toString()+"?opaque=1"),
            URI.create("http"+approved.toString().removePrefix("https")),
            URI.create("https://playwright.azureedge.net/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip"),
            URI.create(approved.toString().replace("/dbazure/","/other/")),
            URI.create(approved.toString().replace("/1187/","/1188/")))) {
            assertFalse(binding.approvedChromiumRedirect(original,foreign))
        }
    }
    @Test fun `complete original transfer ACK remains before failed semantic source verification`() {
        val path=root();var calls=0
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            calls++;200 to ByteArrayInputStream(bytes)
        },{ })
        val wrong=asset.copy(expectedSha256="f".repeat(64))
        assertFails { transfer.transfer(path,wrong) }
        assertEquals(1,calls)
        assertTrue(Files.exists(path.resolve("google-repository.intent.json")))
        assertTrue(Files.exists(path.resolve("google-repository.ack.json")))
        assertFalse(Files.exists(path.resolve("google-repository.verified.json")))
        assertTrue(Files.exists(path.resolve("google-repository.verification.failed.json")))
        assertEquals(bytes.toList(),Files.readAllBytes(path.resolve("google-repository.original")).toList())
        assertFails { transfer.transfer(path,wrong) }
        assertEquals(1,calls)
    }
    @Test fun `refused or lost HTTP response never manufactures successful transfer ACK`() {
        val path=root();var calls=0
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            calls++;error("synthetic transport lost")
        },{ })
        assertFails { transfer.transfer(path,asset) }
        assertTrue(Files.exists(path.resolve("google-repository.transport-failure.json")))
        assertFalse(Files.exists(path.resolve("google-repository.ack.json")))
        assertFails { transfer.transfer(path,asset) }
        assertEquals(1,calls)
    }
    @Test fun `official reviewer must explicitly accept selected SDK licence and fixed hosts`() {
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("No HTTP authorized")
        },{ })
        val license=asset.copy(id="google-license",category="ANDROID_SDK_LICENSE_METADATA")
        val accepted=QualificationOfficialSelection(sdkLicenseReviewed=true,sdkLicenseSha256=sha,
            assets=listOf(asset,license))
        transfer.validate(accepted)
        assertFails { transfer.validate(accepted.copy(sdkLicenseReviewed=false)) }
        assertFails { transfer.validate(accepted.copy(assets=listOf(asset,license.copy(
            url="https://example.invalid/android/repository/repository2-3.xml")))) }
        assertFails { transfer.validate(accepted.copy(assets=listOf(asset,license,asset))) }
    }
    @Test fun `reviewed SDK tool original requires exact licence bytes without guessed archive root`() {
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Pure SDK selection test must not GET") },{})
        val archive=QualificationOfficialAsset("google-build-tools-36",
            "https://dl.google.com/android/repository/build-tools_r36_linux.zip",
            "",63737259L,"ANDROID_SDK_ARCHIVE",publishedSha1="b0b6376977657e8ad9b969bacf4093601da2c6fb",
            reviewedMetadataSha256=sha,androidPackagePath="build-tools;36.0.0",androidArchiveRoot="")
        val selection=QualificationOfficialSelection(sdkLicenseReviewed=true,sdkLicenseSha256=sha,
            reviewedLicenseText=bytes.decodeToString(),assets=listOf(asset,archive))
        transfer.validate(selection) // No context; archive member root is not yet observed.
        assertFails { transfer.validate(selection.copy(reviewedLicenseText="")) }
        assertFails { transfer.validate(selection.copy(reviewedLicenseText="changed")) }
        assertFails { transfer.validate(selection.copy(sdkLicenseReviewed=false)) }
        assertFails { transfer.validate(selection.copy(assets=listOf(asset,archive.copy(
            androidArchiveRoot="../invented/")))) }
    }
    @Test fun `metadata and originals use distinct immutable root selection filenames`() {
        val metadata=QualificationClientOfficialAssetAcquisition.selectionPath("a".repeat(64))
        val originals=QualificationClientOfficialAssetAcquisition.selectionPath("b".repeat(64))
        assertTrue(metadata!=originals && metadata.parent==originals.parent &&
            metadata.fileName.toString()=="${"a".repeat(64)}.json")
        assertFails { QualificationClientOfficialAssetAcquisition.selectionPath("../foreign") }
    }
    @Test fun `metadata observation records actual sha256 without invented published sha256 or licence`() {
        val path=root();var calls=0
        val observed=asset.copy(expectedSha256="",expectedBytes=0L)
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            calls++;200 to ByteArrayInputStream(bytes)
        },{ })
        transfer.validate(QualificationOfficialSelection(sdkLicenseReviewed=false,
            sdkLicenseSha256="",assets=listOf(observed),mode="METADATA_OBSERVATION"))
        assertFails { transfer.validate(QualificationOfficialSelection(sdkLicenseReviewed=true,
            sdkLicenseSha256=sha,assets=listOf(observed),mode="METADATA_OBSERVATION")) }
        assertFails { transfer.validate(QualificationOfficialSelection(sdkLicenseReviewed=false,
            sdkLicenseSha256="",assets=listOf(observed.copy(category="DONETICK_RELEASE_METADATA")),
            mode="METADATA_OBSERVATION")) } // Category cannot conceal a binary URL.
        val ack=transfer.transfer(path,observed)
        assertEquals(1,calls)
        assertEquals(sha,ack.actualSha256)
        assertTrue(ack.metadataObservationOnly)
        assertTrue(Files.exists(path.resolve("google-repository.verified.json")))
        val shaOnly=asset.copy(id="sdk-package",category="ANDROID_SDK_ARCHIVE",
            expectedSha256="",publishedSha1="0".repeat(40),reviewedMetadataSha256=sha)
        assertFails { transfer.transfer(path,shaOnly) }
    }
    @Test fun `standalone Donetick APK requires independently pinned release metadata not SDK consent`() {
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Pure APK selection test must not GET") },{})
        val apkSha="05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920"
        val url="https://github.com/donetick/donetick/releases/download/v0.1.74/app-release.apk"
        val releaseJson="""{"tag_name":"v0.1.74","assets":[{"name":"app-release.apk","size":38951580,
            "digest":"sha256:$apkSha","browser_download_url":"$url"}]}""".encodeToByteArray()
        val release=QualificationOfficialAsset("donetick-release",
            "https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74",
            ReleaseLocks.sha256(releaseJson),releaseJson.size.toLong(),"DONETICK_RELEASE_METADATA")
        val apk=QualificationOfficialAsset("donetick-apk",url,apkSha,38951580,"DONETICK_APK")
        val selected=QualificationOfficialSelection(sdkLicenseReviewed=false,sdkLicenseSha256="",
            assets=listOf(release.copy(expectedSha256=
                "ee943de3142027aa76e472ddf8b9c74fc71f9d687e71af1ef10ca64ec66a31a5",
                expectedBytes=15399),apk),mode="DONETICK_APK_VERIFICATION")
        transfer.validate(selected)
        val request=QualificationOfficialAcquisitionRequest(id="qca-123456789abc",
            selectionSha256="a".repeat(64))
        assertEquals(listOf(apk),transfer.requestedAssets(selected,request)) // no second API GET
        transfer.donetickApkBinding(releaseJson,release,apk)
        assertFails { transfer.donetickApkBinding(releaseJson,release.copy(expectedSha256="f".repeat(64)),apk) }
        assertFails { transfer.donetickApkBinding(releaseJson,release,apk.copy(expectedBytes=38951581)) }
        assertFails { transfer.donetickApkBinding(releaseJson,release,apk.copy(url="https://foreign.example/app-release.apk")) }
        assertFails { transfer.validate(selected.copy(assets=listOf(apk))) }
        assertFails { transfer.validate(selected.copy(sdkLicenseReviewed=true,sdkLicenseSha256="a".repeat(64))) }
        assertFails { transfer.validate(selected.copy(assets=listOf(release,apk))) }
        assertFails { transfer.validate(selected.copy(assets=listOf(selected.assets.first(),apk.copy(expectedSha256="b".repeat(64))))) }
        assertFails { transfer.requestedAssets(selected,request.copy(assetId="donetick-apk")) }
        assertFails { transfer.validate(selected.copy(mode="METADATA_OBSERVATION")) }
    }
    @Test fun `six official metadata endpoints each require one separately scoped GET request`() {
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("No HTTP in request-scope fixture") },{})
        val sources=listOf(
            asset.copy(expectedSha256="",expectedBytes=0),
            asset.copy(id="google-images",category="ANDROID_SYSTEM_IMAGE_METADATA",
                url="https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml",
                expectedSha256="",expectedBytes=0),
            asset.copy(id="temurin-jdk",category="JDK_UPSTREAM_METADATA",
                url="https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&jvm_impl=hotspot&os=linux",
                expectedSha256="",expectedBytes=0),
            asset.copy(id="donetick-release",category="DONETICK_RELEASE_METADATA",
                url="https://api.github.com/repos/donetick/donetick/releases/tags/v0.1.74",
                expectedSha256="",expectedBytes=0),
            asset.copy(id="seafile-inrelease",category="SEAFILE_DEBIAN_INRELEASE",
                url="https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/InRelease",
                expectedSha256="",expectedBytes=0),
            asset.copy(id="seafile-sources",category="SEAFILE_DEBIAN_SOURCES",
                url="https://snapshot.debian.org/archive/debian/20250813T120000Z/dists/sid/main/source/Sources.gz",
                expectedSha256="",expectedBytes=0))
        val selected=QualificationOfficialSelection(sdkLicenseReviewed=false,sdkLicenseSha256="",
            assets=sources,mode="METADATA_OBSERVATION")
        transfer.validate(selected)
        val id="c".repeat(64)
        sources.forEachIndexed { index, source ->
            val request=QualificationOfficialAcquisitionRequest(id="qca-%012x".format(index),
                selectionSha256=id,assetId=source.id)
            assertEquals(listOf(source),transfer.requestedAssets(selected,request))
            assertFails { transfer.validate(selected.copy(assets=sources.map {
                if(it.id==source.id) it.copy(url="https://dl.google.com/android/repository/platform-tools_r37.0.1-linux.zip")
                else it })) }
        }
        assertFails { transfer.requestedAssets(selected,QualificationOfficialAcquisitionRequest(
            id="qca-000000000000",selectionSha256=id)) }
        assertFails { transfer.requestedAssets(selected,QualificationOfficialAcquisitionRequest(
            id="qca-000000000000",selectionSha256=id,assetId="unreviewed")) }
        assertFails { transfer.requestedAssets(selected.copy(mode="VERIFIED_ORIGINALS"),
            QualificationOfficialAcquisitionRequest(id="qca-000000000000",selectionSha256=id,
                assetId="google-repository")) }
    }
    @Test fun `Google archive binds published SHA1 size URL package and observed metadata SHA256`() {
        val xml="""<?xml version="1.0"?><sdk-repository xmlns="http://schemas.android.com/repository/android/generic/02">
<remotePackage path="platform-tools"><uses-license ref="android-sdk-license"/>
<archives><archive><host-os>linux</host-os><complete>
<size>42</size><checksum type="sha1">${"a".repeat(40)}</checksum>
<url>platform-tools_linux.zip</url></complete></archive></archives></remotePackage></sdk-repository>"""
            .encodeToByteArray()
        val metadataSha=ReleaseLocks.sha256(xml)
        val selected=QualificationOfficialAsset("sdk-platform-tools",
            "https://dl.google.com/android/repository/platform-tools_linux.zip", "",42,
            "ANDROID_SDK_ARCHIVE", "a".repeat(40),metadataSha,"platform-tools")
        val verifier=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("No HTTP in XML fixture") },{})
        verifier.androidArchiveBinding(xml,"https://dl.google.com/android/repository/repository2-3.xml",selected)
        val preview="""<remotePackage path="platform-tools"><uses-license ref="android-sdk-preview-license"/>
<channelRef ref="channel-2"/><archives><archive><host-os>linux</host-os><complete>
<size>43</size><checksum type="sha1">${"b".repeat(40)}</checksum>
<url>preview-platform-tools.zip</url></complete></archive></archives></remotePackage>"""
        val withPreview=xml.decodeToString().replace("</sdk-repository>","$preview</sdk-repository>")
            .encodeToByteArray()
        verifier.androidArchiveBinding(withPreview,"https://dl.google.com/android/repository/repository2-3.xml",
            selected.copy(reviewedMetadataSha256=ReleaseLocks.sha256(withPreview)))
        val duplicate=xml.decodeToString().replace("</sdk-repository>",
            xml.decodeToString().substringAfter("<sdk-repository xmlns=\"http://schemas.android.com/repository/android/generic/02\">")
                .substringBefore("</sdk-repository>")+"</sdk-repository>").encodeToByteArray()
        assertFails { verifier.androidArchiveBinding(duplicate,
            "https://dl.google.com/android/repository/repository2-3.xml",
            selected.copy(reviewedMetadataSha256=ReleaseLocks.sha256(duplicate))) }
        assertFails { verifier.androidArchiveBinding(xml,"https://dl.google.com/android/repository/repository2-3.xml",
            selected.copy(expectedBytes=43)) }
        assertFails { verifier.androidArchiveBinding(xml,"https://dl.google.com/android/repository/repository2-3.xml",
            selected.copy(publishedSha1="b".repeat(40))) }
        assertFails { verifier.androidArchiveBinding(xml,"https://dl.google.com/android/repository/repository2-3.xml",
            selected.copy(reviewedMetadataSha256="b".repeat(64))) }
        assertFails { verifier.androidArchiveBinding(xml,"https://dl.google.com/android/repository/repository2-3.xml",
            selected.copy(androidPackagePath="emulator")) }
        assertFails { verifier.androidArchiveBinding("<!DOCTYPE a [<!ENTITY bad SYSTEM 'file:///etc/passwd'>]><a>&bad;</a>".encodeToByteArray(),
            "https://dl.google.com/android/repository/repository2-3.xml",selected) }
    }
    @Test fun `reviewed context rows reject traversal cross-root duplicate and fabricated installed hash`() {
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("No HTTP") },{})
        val meta=asset.copy(id="repository",expectedSha256=sha)
        val license=asset.copy(id="license",category="ANDROID_SDK_LICENSE_METADATA")
        val one=QualificationOfficialContextFile(assetId="repository",archiveFormat="RAW",
            archiveMember="",imagePath="/opt/android-sdk/platform-tools/adb",
            installedSha256=sha,installedBytes=bytes.size.toLong(),installedMode=493,
            origin="vendor-source")
        val selection=QualificationOfficialSelection(sdkLicenseReviewed=true,
            sdkLicenseSha256=sha,assets=listOf(meta,license),
            contextFiles=listOf(one),reviewedLicenseText=bytes.decodeToString())
        // A single plausible installed SDK file is NOT a complete, reviewed context:
        // the source gate now demands eight packages, full JDK, browser, Debian closure
        // and four generated AVDs together, before accepting any staged context.
        assertFails { transfer.validate(selection) }
        transfer.validate(selection.copy(contextFiles=emptyList()))
        assertFails { transfer.validate(selection.copy(contextFiles=listOf(one,
            one.copy(assetId="license")))) }
        assertFails { transfer.validate(selection.copy(contextFiles=listOf(one.copy(
            imagePath="/opt/android-sdk/../escape")))) }
        assertFails { transfer.validate(selection.copy(contextFiles=listOf(one.copy(
            origin="distribution-package",imagePath="/opt/android-sdk/../escape")))) }
        assertFails { transfer.validate(selection.copy(reviewedLicenseText="changed")) }
    }
    @Test fun `preliminary verified originals select only exact Debian members without claiming a build context`() {
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Pure selection test must not GET") },{})
        val prefix="https://snapshot.debian.org/archive/debian/20250813T120000Z/"
        val roots=listOf("seafile-cli","seafile-daemon","python3-seafile","python3-searpc","libseafile0t64")
        val sourceKinds=listOf("SEAFILE_DEBIAN_INRELEASE" to "dists/sid/InRelease",
            "SEAFILE_DEBIAN_SOURCES" to "dists/sid/main/source/Sources.gz",
            "SEAFILE_DEBIAN_PACKAGES" to "dists/sid/main/binary-amd64/Packages.gz",
            "SEAFILE_ORIGINAL_TAR" to "pool/main/s/seafile/seafile_9.0.15.orig.tar.gz")
        val originals=sourceKinds.mapIndexed { index,(kind,url) ->
            QualificationOfficialAsset("source-$index",prefix+url,sha,bytes.size.toLong(),kind)
        } + roots.map { name -> QualificationOfficialAsset("deb-$name",
            prefix+"pool/main/s/seafile/${name}_9.0.15-1_amd64.deb",sha,bytes.size.toLong(),
            "SEAFILE_DEBIAN_BINARY_PACKAGE",packageName=name) }
        val paths=listOf("app/seaf-cli" to "seafile-cli",
            "bin/seaf-daemon" to "seafile-daemon",
            "python/seafile/__init__.py" to "python3-seafile",
            "python/seafile/rpcclient.py" to "python3-seafile",
            "python/pysearpc/__init__.py" to "python3-searpc",
            "lib/libseafile.so.0" to "libseafile0t64")
        val selected=QualificationOfficialSelection(sdkLicenseReviewed=true,sdkLicenseSha256=sha,
            assets=listOf(asset)+originals,
            preliminaryDebMembers=paths.map { (path,packageName) ->
                QualificationOfficialPreliminaryDebMember(packageName,"usr/lib/$path",path,sha,
                    bytes.size.toLong(),if(path in setOf("app/seaf-cli","bin/seaf-daemon")) 448 else 384)
            })
        transfer.validate(selected)
        assertTrue(selected.contextFiles.isEmpty() && selected.derivedClosureSha256.isEmpty())
        assertFails { transfer.validate(selected.copy(preliminaryDebMembers=
            selected.preliminaryDebMembers.dropLast(1))) }
        assertFails { transfer.validate(selected.copy(preliminaryDebMembers=
            selected.preliminaryDebMembers+selected.preliminaryDebMembers.first())) }
        assertFails { transfer.validate(selected.copy(preliminaryDebMembers=
            selected.preliminaryDebMembers.map { if(it.relativeFile=="app/seaf-cli")
                it.copy(installedMode=384) else it })) }
        assertFails { transfer.validate(selected.copy(preliminaryDebMembers=
            selected.preliminaryDebMembers.map { if(it.relativeFile=="bin/seaf-daemon")
                it.copy(archiveMember="usr/../foreign") else it })) }
        assertFails { transfer.validate(selected.copy(preliminaryDebMembers=
            selected.preliminaryDebMembers.map { if(it.packageName=="python3-searpc")
                it.copy(packageName="unselected") else it })) }
        assertFails { transfer.requestedAssets(selected,
            QualificationOfficialAcquisitionRequest(id="qca-0123456789ab",
                selectionSha256="a".repeat(64),assetId="deb-seafile-cli")) }
    }
    @Test fun `capacity refusal occurs before any transfer intent or HTTP`() {
        val path=root()
        val transfer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("No HTTP authorized")
        },{ error("Below protected floor") })
        assertFails { transfer.transfer(path,asset) }
        assertFalse(Files.exists(path.resolve("google-repository.intent.json")))
    }
}
