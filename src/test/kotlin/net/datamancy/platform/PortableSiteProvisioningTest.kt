package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class PortableSiteProvisioningTest {
    private val digest = "a".repeat(64)
    private val roles = PortableHostRuntime.provisionedToolRoles
    private fun request(site: String): PortableSiteProvisionRequest = PortableSiteProvisionRequest(siteId = site,
        privateDomain = "$site.example.test",ownerUid = 4721,ownerGid = 4207,
        dataRoot = "/srv/$site/data", runtimeRoot = "/run/p0v3/$site", releaseRoot = "/opt/$site/r1",
        stagedRelease = "/nonexistent/review/release",releaseManifestSha256 = digest,
        stagedTools = "/nonexistent/review/tools",tools = roles.associateWith {
            PortableProvisionTool(if (it == "java") "/opt/jdk/bin/java" else "/usr/bin/$it",it,digest)
        },ciAccount = PortableCiAccountDescriptor(siteId = site,name = "p0-ci-$site",uid = 612,gid = 613,
            home = "/srv/$site/forgejo-ci",runtimeDir = "/run/user/612",backendSocket = "/run/user/612/podman/podman.sock"))

    @Test fun `staged metadata parses exactly as runtime authority but cannot create an authority or ready marker`() {
        val scratch = Files.createTempDirectory("p0-site-stage-", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        try {
            val staged = scratch.resolve("staged")
            val context = PortableSiteProvisioning.project(request("cedar"),digest)
            val plan = PortableSiteProvisioning.emit(context,staged)
            assertEquals(context.bootstrap,PortableInstallContract.decodeCanonical<PortableHostBootstrap>(Files.readAllBytes(staged.resolve("bootstrap.json"))))
            assertEquals(context.policy,PortableInstallContract.decodeCanonical<PortableSitePolicy>(Files.readAllBytes(staged.resolve("policy.json"))))
            assertEquals(plan,PortableInstallContract.decodeCanonical<PortableSiteProvisionPlan>(Files.readAllBytes(staged.resolve("install-plan.json"))))
            assertEquals("/etc/p0-v3/sites/cedar",plan.authorityDirectory)
            assertEquals("/srv/cedar/p0v3-cedar-store/canonical-v2/containers.conf",plan.storeConfigurationPath)
            assertEquals(plan.storeConfigurationSha256,ReleaseLocks.sha256(Files.readAllBytes(staged.resolve("containers.conf"))))
            assertEquals("/run/user/4721",plan.userRuntime)
            assertTrue(plan.directories.any { it.path == "/srv/cedar/data" && it.uid == 4721L && it.gid == 4207L && it.mode == "0700" })
            assertEquals(context.ciAccount,PortableInstallContract.decodeCanonical<PortableCiAccountDescriptor>(Files.readAllBytes(staged.resolve("ci-account.json"))))
            assertFalse(Files.exists(staged.resolve("ready")))
            assertFails { PortableSiteProvisioning.emit(context,staged) }
            val birch = PortableSiteProvisioning.project(request("birch"),digest).layout.context
            assertNotEquals(context.layout.context.candidateSha256,birch.candidateSha256)
        } finally { Files.walk(scratch).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `selection rejects missing pins collisions reserved paths and overlong sockets without I O`() {
        val item = request("cedar")
        for (bad in listOf(item.copy(tools = item.tools - "openssl"),item.copy(ownerUid = 0),
            item.copy(releaseRoot = "/etc/p0-v3"),item.copy(runtimeRoot = "/run/${"q".repeat(90)}"),
            item.copy(tools = item.tools + ("openssl" to PortableProvisionTool("/srv/cedar/data/openssl","openssl",digest))),
            item.copy(tools = item.tools + ("openssl" to PortableProvisionTool("/usr/bin/openssl","../openssl",digest))))) {
            assertFails { PortableSiteProvisioning.project(bad,digest) }
        }
    }
}
