package net.datamancy.platform

import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/** Source literals and refusal tests only. The receipt-shaped test bytes below are
 * never written to a custody path and do not attest to OAuth authority. */
class PortableManagedSourceTest {
    private fun context(site: String = "cedar", generation: String = "q-123456789abc"): PortableInstallContext {
        val policy = PortableSitePolicy(siteId = site, profile = PortableInstallContract.PROFILE,
            privateDomain = "$site.private.test")
        val manifest = "a".repeat(64)
        return PortableInstallContext(policy, PortableHostBootstrap(siteId = site,
            sitePolicySha256 = PortableInstallContract.policySha256(policy), releaseManifestSha256 = manifest,
            ownerUid = 1234, ownerGid = 1235, dataRoot = "/tmp/managed/$site/data", runtimeRoot = "/tmp/managed/$site/run",
            releaseRoot = "/tmp/managed/$site/release", tools = emptyMap()),
            PortableInstallContract.candidateSha256(policy, manifest), generation, detachedFixture = true)
    }
    private val lane = ManagedLaneSpec(ManagedLaneKind.WORKLANE, "6bb8b30a-b2a2-42d4-9bf7-491e7ee84c12",
        "58dbcc29-a8de-42fb-a094-4879550ecb29", "p0v3-managed", "home", "home/workspace", 4096, 16384)
    private val imageId = "sha256:" + "6".repeat(64)
    private val digest = "sha256:" + "7".repeat(64)
    private val image = ManagedLaneImageBinding(ActivationInput("/tmp/managed-fixture/image.oci.tar", "b".repeat(64)),
        1024, 2048, imageId, "fixture/worklane@$digest", digest, listOf(imageId))

    @Test fun `render selects exact OCI id rootless paths and private issuer at each site`() {
        val time = Instant.parse("2026-11-25T03:30:00Z")
        for (site in listOf("cedar", "birch")) {
            val context = context(site)
            val managed = context.generationRoot.resolve("managed/control")
            val (manifest, storage, broker) = PortableManagedSource.sourceBytes(context, time, lane, image)
                .map { it.decodeToString() }
            assertContains(manifest, "image = \"$imageId\"\n")
            assertContains(manifest, "image_digest = \"$imageId\"\n")
            assertContains(manifest, "source = \"${managed.resolve("run/broker.sock")}\"\n")
            assertContains(manifest, "network = \"none\"\n")
            assertFalse(image.sourceImageReference in manifest)
            assertEquals("[storage]\ndriver = \"vfs\"\n" +
                "graphroot = \"${managed.resolve("data/containers/storage")}\"\n" +
                "runroot = \"${managed.resolve("run/containers")}\"\n" +
                "rootless_storage_path = \"${managed.resolve("data/containers/storage")}\"\n", storage)
            val config = PortableInstallContract.json.decodeFromString<ManagedBrokerConfiguration>(broker)
            assertEquals(ManagedBrokerConfiguration(context.generation, lane.laneId, lane.session, lane.subject,
                "https://auth.$site.private.test/realms/p0v3"), config)
        }
    }

    @Test fun `old or foreign receipt cannot enter selected portable custody`() {
        val selected = context()
        val record = PortablePiOAuthReceipt(1, selected.policy.siteId, selected.bootstrap.sitePolicySha256,
            selected.bootstrap.releaseManifestSha256, selected.bootstrap.ownerUid, selected.bootstrap.ownerGid,
            OWNER_LOCAL_OAUTH_MODE, "openai", true, "a".repeat(64))
        fun encode(input: PortablePiOAuthReceipt) = PortableInstallContract.canonical(
            PortableInstallContract.json.encodeToJsonElement(PortablePiOAuthReceipt.serializer(), input))
        assertFails { ManagedPiSubscriptionCustody.verifyPortableReceipt(context("birch"), encode(record)) }
        assertFails { ManagedPiSubscriptionCustody.verifyPortableReceipt(selected, encode(record.copy(ownerUid = 55))) }
        assertFails { ManagedPiSubscriptionCustody.verifyPortableReceipt(selected, encode(record.copy(releaseManifestSha256 = "f".repeat(64)))) }
        assertFails { ManagedPiSubscriptionCustody.verifyPortableReceipt(selected, encode(record.copy(provider = "foreign"))) }
        assertFails { ManagedPiSubscriptionCustody.verifyPortableReceipt(selected, encode(record) + byteArrayOf(10)) }
        assertFails { ManagedPiSubscriptionCustody.verifyPortableReceipt(selected, "{\"precedingCustodySha256\":\"old\"}".encodeToByteArray()) }
        assertFailsWith<IllegalArgumentException> { ManagedPiSubscriptionCustody.verifyPortable(selected) }
    }

    @Test fun `portable scope refuses historical source and native admission before observation`() {
        val selected = context()
        val pin = ActivationInput("/not-an-input", "b".repeat(64))
        val binding = ManagedBrokerHostBinding(pin, pin, pin, portable = selected.binding)
        val plan = ManagedLanePlan(selected.generation, listOf(lane),
            ManagedLaneHostBinding(pin, pin, pin, pin, brokerHost = binding))
        assertFailsWith<IllegalArgumentException> { FreshManagedNativeSelection.requireProspectiveSelectedPlan(plan) }
        assertFailsWith<IllegalArgumentException> { ManagedGenerationLifecycle.requireNativeAdmission(plan) }
    }
}
