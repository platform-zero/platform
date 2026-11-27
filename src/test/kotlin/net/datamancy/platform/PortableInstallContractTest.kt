package net.datamancy.platform

import java.nio.file.Path
import kotlin.test.*
import kotlinx.serialization.json.encodeToJsonElement

class PortableInstallContractTest {
    private val profile = PortableInstallContract.PROFILE
    private val release = "a".repeat(64)
    private val fixture = Path.of("/detached/portable")
    private val cedar = PortableSitePolicy(siteId = "cedar",profile = profile,privateDomain = "cedar.example.test")
    private fun bootstrap(policy: PortableSitePolicy = cedar, releasePin: String = release) = PortableHostBootstrap(
        siteId = policy.siteId, sitePolicySha256 = PortableInstallContract.policySha256(policy),
        releaseManifestSha256 = releasePin, ownerUid = 17231, ownerGid = 17232,
        dataRoot = fixture.resolve("${policy.siteId}-data").toString(),
        runtimeRoot = fixture.resolve("${policy.siteId}-run").toString(),
        releaseRoot = fixture.resolve("release").toString(), tools = emptyMap())
    private fun open(policy: PortableSitePolicy = cedar, host: PortableHostBootstrap = bootstrap(policy), g: String = "q-0123456789ab") =
        PortableInstallContract.detached(PortableInstallContract.policyBytes(policy),
            PortableInstallContract.canonical(PortableInstallContract.json.encodeToJsonElement(host)),g,fixture)

    @Test fun digestMatchesSharedVectorsAndRunIsNotCandidateIdentity() {
        val one = open()
        val next = open(g = "q-abcdef012345")
        val birch = open(PortableSitePolicy(siteId = "birch",profile = profile,privateDomain = "birch.example.test"))
        assertEquals("7eaaaf331c32d64f53b443d83364c49ca4bf8ed3b5af4d5ae62d7951476471b4",one.binding.sitePolicySha256)
        assertEquals("263641ff133f0246c217dc8e818e2e5c318600c56a2253a623a5189bc8c666ca",one.candidateSha256)
        assertEquals("8e8697bd3724a0a523c891e3f26d48fa187e0c78f86a523e7ea69367e31368dc",birch.candidateSha256)
        assertEquals(one.candidateSha256,next.candidateSha256)
        assertNotEquals(one.binding,next.binding)
        assertNotEquals(one.generationRoot,next.generationRoot)
        assertNotEquals(one.generationRoot,birch.generationRoot)
    }
    @Test fun refusesForeignOrAmbiguousAuthority() {
        val host = bootstrap()
        assertFailsWith<IllegalArgumentException> { open(host=host.copy(sitePolicySha256 = "b".repeat(64))) }
        assertFailsWith<IllegalArgumentException> { open(host=host.copy(runtimeRoot = host.dataRoot + "/run")) }
        assertFailsWith<IllegalArgumentException> { open(host=host.copy(dataRoot = "/mnt/media/old")) }
        assertFailsWith<IllegalArgumentException> { open(host=host.copy(ownerUid = 0)) }
        assertFailsWith<IllegalArgumentException> { open(host=host.copy(tools = mapOf("podman" to PortablePathDigest(host.runtimeRoot+"/fake",release)))) }
        assertFailsWith<IllegalArgumentException> { open(g="../escape") }
        assertFailsWith<IllegalArgumentException> { open(policy=cedar.copy(rssPublication = true),host=host) }
        assertFailsWith<IllegalArgumentException> { open(policy=cedar.copy(publicActivation = true),host=host) }
        for (domain in listOf("https://a.test","a.test:443","a.test.","*.test","127.0.0.1","A.test"))
            assertFailsWith<IllegalArgumentException> { PortableInstallContract.validate(cedar.copy(privateDomain = domain)) }
        val duplicate = PortableInstallContract.policyBytes(cedar).decodeToString().dropLast(1) + ",\"schemaVersion\":1}"
        assertFailsWith<IllegalArgumentException> { PortableInstallContract.decodeCanonical<PortableSitePolicy>(duplicate.encodeToByteArray()) }
    }
    @Test fun socketsAreBoundByUtf8Size() {
        assertEquals(107,PortableInstallContract.socket("/" + "a".repeat(106)).toString().encodeToByteArray().size)
        assertFailsWith<IllegalArgumentException> { PortableInstallContract.socket("/" + "æ".repeat(54)) }
        assertFailsWith<IllegalArgumentException> { PortableInstallContract.socket("/data/../other/owner.sock") }
    }
}
