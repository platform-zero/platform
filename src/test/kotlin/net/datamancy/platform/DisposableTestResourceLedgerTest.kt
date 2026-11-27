package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.*

class DisposableTestResourceLedgerTest {
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val generation = "q-aabbccddeeff"
    private val member = "$generation-forgejo"
    private val a = "a".repeat(64)
    private val b = "b".repeat(64)
    private val c = "c".repeat(64)
    private val network = DisposableTestResourceLedger.Resource(DisposableTestResourceLedger.Kind.NETWORK, member,
        "forgejo-net", "p0v3-live-$member-forgejo-net", DisposableTestResourceLedger.Disposition.DISPOSABLE, a)
    private val image = DisposableTestResourceLedger.Resource(DisposableTestResourceLedger.Kind.IMAGE, member,
        "forgejo-image", "example.test/forgejo@sha256:$a", DisposableTestResourceLedger.Disposition.BORROWED, b)
    private val volume = DisposableTestResourceLedger.Resource(DisposableTestResourceLedger.Kind.VOLUME, member,
        "forgejo-data", "p0v3-live-$member-volume-data", DisposableTestResourceLedger.Disposition.RETAINED_DATA, c)
    private val plan = DisposableTestResourceLedger.Plan(generation = generation, store = RuntimeStore.LEGACY,
        enrollmentSha256 = a, bundleSha256 = b, resources = listOf(network, image, volume))

    @Test fun `effect without original ACK remains uncertain and cannot be replayed`() {
        val parent = Files.createTempDirectory("disposable-resource-ledger-", mode)
        try {
            val root = Files.createDirectory(parent.resolve(generation), mode)
            val ledger = DisposableTestResourceLedger.declare(root, plan)
            val reserved = ledger.reserve(network)
            assertFailsWith<IllegalArgumentException> { ledger.acknowledge(network, reserved, "aabbcc", c) }
            assertFailsWith<IllegalArgumentException> { ledger.reserve(network) }
            val original = Files.readAllBytes(root.resolve("resource-0.intent.json"))
            val restarted = DisposableTestResourceLedger.open(root, a)
            assertEquals(listOf(DisposableTestResourceLedger.State.UNCERTAIN, DisposableTestResourceLedger.State.NOT_ATTEMPTED,
                DisposableTestResourceLedger.State.NOT_ATTEMPTED), restarted.read().map { it.state })
            assertContentEquals(original, Files.readAllBytes(root.resolve("resource-0.intent.json")))
            assertFailsWith<IllegalArgumentException> { DisposableTestResourceLedger.open(root, c) }
        } finally { FragmentAssemblyFixture.remove(parent) }
    }

    @Test fun `retained data and borrowed image identities never acquire disposable disposition`() {
        val parent = Files.createTempDirectory("disposable-resource-classification-", mode)
        try {
            val root = Files.createDirectory(parent.resolve(generation), mode)
            for (row in listOf(volume, image)) assertFailsWith<IllegalArgumentException> {
                DisposableTestResourceLedger.declare(root, plan.copy(resources = listOf(row.copy(
                    disposition = DisposableTestResourceLedger.Disposition.DISPOSABLE))))
            }
            val ledger = DisposableTestResourceLedger.declare(root, plan)
            val intents = plan.resources.map(ledger::reserve)
            val accepted = ledger.acknowledge(network, intents[0], c, a)
            ledger.acknowledge(image, intents[1], a, b)
            ledger.acknowledge(volume, intents[2], volume.selector, c)
            val read = DisposableTestResourceLedger.open(root, a).read()
            assertEquals(listOf(network), read.filter { it.resource.disposition == DisposableTestResourceLedger.Disposition.DISPOSABLE }.map { it.resource })
            assertEquals(accepted, read.first().ack)
            assertEquals(plan.resources, read.map { it.resource })
        } finally { FragmentAssemblyFixture.remove(parent) }
    }
}
