package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableOwnerMailboxTest {
    private val generation = "q-0123456789ab"
    private val one = "e-000000000001"
    private val two = "e-000000000002"
    private val nonce = "h-0000000000000001"
    private val pin = "b".repeat(64)
    private val binding = PortableRunBinding("cedar",generation,"a".repeat(64),"b".repeat(64),"c".repeat(64))
    private val privateDir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private fun fixture(work: (PortableOwnerMailbox, (Boolean) -> Unit) -> Unit) {
        val root = Files.createTempDirectory("portable-mailbox-",privateDir)
        try {
            var alive = true
            val box = PortableOwnerMailbox.checkedFixture(Files.createDirectory(root.resolve(generation),privateDir),binding,pin) { pid,ticks ->
                require(pid == 321L && ticks == 83L && alive)
            }
            work(box) { alive = it }
        } finally {
            Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    @Test fun `only a retained verified owner satisfies a fresh READY query and explicit STOP`() = fixture { box, alive ->
        val owner = box.begin(one,null,321,83)
        assertFails { box.requestHealth(one,nonce) }
        owner.markReady(pin)
        val request = box.requestHealth(one,nonce)
        assertNull(box.health(one,nonce,request))
        assertFails { box.requestHealth(one,nonce) }
        var checks = 0
        owner.answerHealth { checks++; "d".repeat(64) }
        assertEquals("d".repeat(64),assertNotNull(box.health(one,nonce,request)).proofSha256)
        owner.answerHealth { error("No repeat health effect") }
        assertEquals(1,checks)
        alive(false)
        assertFails { box.health(one,nonce,request) }
        assertFails { box.requestStop(one) }
        alive(true)
        assertFalse(owner.stopRequested())
        assertFails { owner.stop { error("Must not stop without a request") } }
        box.requestStop(one)
        assertTrue(owner.stopRequested())
        assertFails { box.requestStop(one) }
        val result = owner.stop { "e".repeat(64) }
        assertEquals(result,box.terminal(one))
        assertFails { owner.stop { error("Must not replay STOP") } }
        assertFails { box.begin(two,null,321,83) }
        assertEquals(one,box.begin(two,one,321,83).episode.predecessor)
    }

    @Test fun `failed live status is a refusal and does not eject the STOP owner`() = fixture { box, _ ->
        val owner = box.begin(one,null,321,83)
        owner.markReady(pin)
        val request = box.requestHealth(one,nonce)
        owner.answerHealth { error("Original service is not ready") }
        assertFails { box.health(one,nonce,request) }
        owner.answerHealth { error("A refused nonce must not be replayed") }
        box.requestStop(one)
        assertEquals(owner.stop { pin },box.terminal(one))
    }

    @Test fun `retained driver answers status after native readiness and acks stop only after terminal readback`() = fixture { box, _ ->
        val observed = mutableListOf<String>()
        val proof = PortableOwnerTerminal(episode = PortableOwnerEpisode(episodeId = one,ordinal = 1,
            binding = binding,bundleSha256 = pin,ownerPid = 321,ownerStartTicks = 83,recovered = true),
            readySha256 = pin,fenceId = "fence-fixture",stoppedCids = mapOf("bao" to pin),terminalEvidence = mapOf("bao" to pin))
        lateinit var health: PortableEpisodeRequest
        val result = box.drive(one,null,321,83,PortableServingScope.ISOLATED_RESTORE_CI_NONPOLLING,
            serve = { serving, stopped ->
                observed += "native-start"
                serving()
                assertFails { box.terminal(one) }
                observed += "native-stop"
                stopped(proof)
            },verifyReady = { observed += "readiness-readback"; pin },onReady = { ready ->
                assertEquals(PortableServingScope.ISOLATED_RESTORE_CI_NONPOLLING,ready.scope)
                observed += "ready-published"
                health = box.requestHealth(one,nonce)
                assertNull(box.health(one,nonce,health))
            },verifyTerminal = { terminal ->
                observed += "terminal-readback"
                assertEquals(proof,terminal)
                assertFails { box.terminal(one) }
            },pause = {
                val status = assertNotNull(box.health(one,nonce,health))
                assertEquals(PortableServingScope.ISOLATED_RESTORE_CI_NONPOLLING,status.scope)
                observed += "request-stop"
                box.requestStop(one)
            })
        assertEquals(result,box.terminal(one))
        assertEquals(listOf("native-start","readiness-readback","ready-published","readiness-readback",
            "request-stop","native-stop","terminal-readback"),observed)
    }

    @Test fun `joined retained driver refuses STOP when the final boundary is uncertain`() = fixture { box, _ ->
        assertFails { box.drive(one,null,321,83,PortableServingScope.PRIVATE_INSTALL,
            serve = { serving, _ -> serving(); error("original native STOP result lost") },
            verifyReady = { pin },onReady = { box.requestStop(one) },verifyTerminal = { error("no original result") }) }
        assertFails { box.terminal(one) }
        assertFails { box.begin(two,one,321,83) }
    }

    @Test fun `unknown STOP and lost owner cannot create a clean restart predecessor`() = fixture { box, alive ->
        val owner = box.begin(one,null,321,83)
        owner.markReady(pin)
        box.requestStop(one)
        assertFails { owner.stop { throw IllegalStateException("readback lost") } }
        assertFails { box.terminal(one) }
        assertFails { box.begin(two,one,321,83) }
        assertFails { owner.stop { error("Unknown original may not be replayed") } }
        alive(false)
        assertFails { box.begin(two,null,321,83) }
    }

    @Test fun `foreign episode and malformed ids cannot produce request files`() = fixture { box, _ ->
        assertFails { box.begin("../wrong",null,321,83) }
        assertFails { box.begin(one,two,321,83) }
        val owner = box.begin(one,null,321,83)
        owner.markReady(pin)
        assertFails { box.requestStop(two) }
        assertFails { box.requestHealth(one,"wrong") }
        assertFalse(owner.stopRequested())
    }
}
