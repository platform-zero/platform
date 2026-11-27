package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortableForgejoCiTest {
    private val cid = "a".repeat(64)
    private val uuid = "f601c4ef-9bea-45cc-8f8a-13c0c0e4bc7c"

    @Test fun `census is confined to a read-only transaction and pinned identities`() {
        val argv = PortableForgejoCi.recoveryCensusArgv(cid, "CI/Local", 7, uuid)
        assertEquals(listOf("exec", "--user", "postgres", cid, "psql"), argv.take(5))
        assertTrue("-w" in argv)
        val sql = argv.last()
        for (clause in listOf("READ ONLY", "ROLLBACK;", "a.id = 7", "a.uuid = '$uuid'", "a.owner_id = 0",
            "u.lower_name = 'ci'", "r.lower_name = 'local'", "r.is_private IS TRUE")) {
            assertTrue(clause in sql, clause)
        }
        for (table in listOf("action_run", "action_run_job", "action_task")) {
            assertTrue("FROM public.$table WHERE status IS NULL OR status NOT IN (1,2,3,4)" in sql, table)
        }
        assertFailsWith<IllegalArgumentException> { PortableForgejoCi.recoveryCensusArgv(cid, "CI/it's", 7, uuid) }
        assertFailsWith<IllegalArgumentException> { PortableForgejoCi.recoveryCensusArgv("postgres-latest", "CI/Local", 7, uuid) }
    }

    @Test fun `only a single original private repository runner with an empty queue is accepted`() {
        fun requireCensus(exit: Int, output: String) = PortableForgejoCi.requireRecoveryCensus(RuntimeCommandResult(exit, output), 7, uuid)
        val empty = "21|7|$uuid|0|0|0|0\n"
        val observed = requireCensus(0, empty)
        assertEquals(21L, observed.repositoryId)
        assertEquals(7L, observed.runnerId)
        assertEquals(uuid, observed.runnerUuid)
        for (counts in listOf("1|0|0|0", "0|1|0|0", "0|0|1|0", "0|0|0|1", "|0|0|0")) {
            assertFailsWith<IllegalArgumentException> { requireCensus(0, "21|7|$uuid|$counts\n") }
        }
        assertFailsWith<IllegalArgumentException> { requireCensus(0, "21|8|$uuid|0|0|0|0\n") }
        assertFailsWith<IllegalArgumentException> { requireCensus(0, empty + empty) }
        assertFailsWith<IllegalArgumentException> { requireCensus(0, "") }
        assertFailsWith<IllegalArgumentException> { requireCensus(1, empty) }
    }
}
