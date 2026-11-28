package net.datamancy.appliance.runtime

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class P0PostgresR1Test {
    private val actors = P0PostgresR1.Actor.entries
    private fun b64(size: Int, seed: Int): String = Base64.getEncoder().encodeToString(ByteArray(size) { (seed + it).toByte() })
    private fun fakeVerifier(seed: Int) = "SCRAM-SHA-256\$4096:${b64(16, seed)}\$${b64(32, seed + 16)}:${b64(32, seed + 32)}"

    @Test
    fun closedHbaAndHostnameVerification() {
        assertEquals(listOf("local all postgres peer", "local all all reject",
            "hostssl p0_ts_fixture p0_ts_writer,p0_ts_other all scram-sha-256", "host all all all reject"),
            P0PostgresR1.hba.trimEnd().lines())
        for (actor in actors) {
            assertContains(P0PostgresR1.libpq(actor), "sslmode=verify-full")
            assertContains(P0PostgresR1.libpq(actor), "host=postgres-timescale")
        }
        assertContains(P0PostgresR1.settings, "timescaledb.telemetry_level = 'off'")
    }

    @Test
    fun bootstrapAcceptsOnlyDistinctTypedVerifiersWithNarrowGrants() {
        val verifiers = actors.associateWith { fakeVerifier(it.ordinal) }
        val sql = P0PostgresR1.bootstrap(verifiers)
        assertContains(sql, "CREATE EXTENSION timescaledb WITH SCHEMA public VERSION '2.31.0'")
        assertContains(sql, "GRANT SELECT, INSERT ON TABLE fixture.sample TO p0_ts_writer;")
        assertFalse(sql.contains("TO p0_ts_other;"))
        assertFailsWith<IllegalArgumentException> { P0PostgresR1.bootstrap(emptyMap()) }
        assertFailsWith<IllegalArgumentException> { P0PostgresR1.bootstrap(actors.associateWith { fakeVerifier(0) }) }
        assertFailsWith<IllegalArgumentException> { P0PostgresR1.bootstrap(verifiers + (actors.first() to "'; SELECT 1; --")) }
    }
}
