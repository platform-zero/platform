package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Pure detached cases: no trusted host open, native executable or key issuance. */
class PortableGraphMaterializersTest {
    private val pin = "a".repeat(64)
    private fun routes(site: String): PortablePrivateRoutes = PortablePrivateRoutes.from(PortableInstallContext(
        PortableSitePolicy(siteId = site, profile = NativeBaoPrincipalCandidate.RECIPE, privateDomain = "$site.example.test"),
        PortableHostBootstrap(siteId = site, sitePolicySha256 = pin, releaseManifestSha256 = pin,
            ownerUid = 17231, ownerGid = 17232, dataRoot = "/fixture/$site/data", runtimeRoot = "/fixture/$site/run",
            releaseRoot = "/fixture/dist", tools = emptyMap()), pin, "q-0123456789ab"))

    @Test fun `SANs come from the selected route map and internal aliases`() {
        for (site in listOf("cedar", "birch")) {
            val selected = routes(site)
            assertEquals(listOf("keycloak", "auth.$site.example.test"),
                PortableGraphMaterializers.dnsNames(selected, "keycloak", "auth"))
            assertEquals(listOf("seafile-files", "files.$site.example.test"),
                PortableGraphMaterializers.dnsNames(selected, "seafile-files", "files"))
            assertFailsWith<IllegalArgumentException> {
                PortableGraphMaterializers.dnsNames(selected, "keycloak", "auth", "auth")
            }
            assertFailsWith<IllegalArgumentException> {
                PortableGraphMaterializers.dnsNames(selected, "https://keycloak", "auth")
            }
        }
    }

    @Test fun `selected scratch invokes only supplied callback and removes its failed workspace`() {
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val parent = Files.createTempDirectory("selected-pki-test-", mode).toRealPath()
        var scratch: Path? = null
        try {
            val rejected = assertFailsWith<IllegalStateException> {
                PrivateWebPki.generateSelected("keycloak", listOf("keycloak", "auth.1.example.test"), parent) { cwd, args ->
                    scratch = cwd
                    assertEquals(parent, cwd.parent)
                    assertEquals(mode.value(), Files.getPosixFilePermissions(cwd))
                    assertEquals("req", args.first())
                    error("deliberately stop before key issuance")
                }
            }
            assertEquals("deliberately stop before key issuance", rejected.message)
            assertFalse(Files.exists(checkNotNull(scratch)))
            assertTrue(Files.list(parent).use { it.findAny().isEmpty })
        } finally {
            Files.delete(parent)
        }
    }

    @Test fun `search and Kafka workspace commands cannot select external files or extension directives`() {
        val args = listOf("x509", "-req", "-sha256", "-days", "365", "-in", "node.csr", "-CA", "ca.pem",
            "-CAkey", "ca-key.pem", "-CAcreateserial", "-extfile", "node.ext", "-out", "node.pem")
        PortableGraphMaterializers.requirePkiCommand(args)
        assertFailsWith<IllegalArgumentException> {
            PortableGraphMaterializers.requirePkiCommand(args.dropLast(1) + "../node.pem")
        }
        assertFailsWith<IllegalArgumentException> {
            PortableGraphMaterializers.requirePkiCommand(args + listOf("-config", "openssl.cnf"))
        }
        val profile = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n" +
            "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:huly-elastic\n"
        PortableGraphMaterializers.requirePkiExtensions("node.ext", profile)
        assertFailsWith<IllegalArgumentException> {
            PortableGraphMaterializers.requirePkiExtensions("node.ext", profile + ".include /etc/ssl/openssl.cnf\n")
        }
        assertFailsWith<IllegalArgumentException> {
            PortableGraphMaterializers.requirePkiExtensions("node.ext", profile.replace("DNS:huly-elastic", "DNS:*.example.test"))
        }
    }

    @Test fun `selected paired sources without the materializer refuse before reaching legacy suppliers`() {
        val selected = routes("cedar")
        assertFailsWith<IllegalArgumentException> {
            OfficeRuntime.canonicalInputs("1".repeat(64), "2".repeat(64), "3".repeat(64), "unused",
                pki = { error("historical PKI must not run") }, routes = selected)
        }
        assertFailsWith<IllegalArgumentException> {
            MatrixRtcRuntime.canonicalInputs(emptyMap(), pin, password = { error("source generation must not run") },
                pki = { error("historical PKI must not run") }, routes = selected)
        }
        assertFailsWith<IllegalArgumentException> {
            CanonicalFreshMastodonSource.inputs(selected.context.generation, pin, "b".repeat(64), selected,
                password = { error("historical source generation must not run") })
        }
    }
}
