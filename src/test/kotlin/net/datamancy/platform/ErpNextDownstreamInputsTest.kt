package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class ErpNextDownstreamInputsTest {
    private fun guestInputs() = ErpNextRuntime.guestInputs("https://erp.example.invalid", "a".repeat(64),
        "b".repeat(64), "c".repeat(64))
    @Test fun `parameterized ALTER USER escapes the literal wildcard host for PyMySQL`() {
        val guest = guestInputs().getValue("erp-maria-cutover.py")
        val release = ErpNextRuntime.releaseMariaCutoverInputs(
            CanonicalMariaCredentialPair("a".repeat(64), "b".repeat(64)), "c".repeat(64),
            "q-111111111111").getValue("erp-maria-cutover.py")
        for (script in listOf(guest, release)) {
            assertContains(script, "ALTER USER 'p0_erp'@'%%' IDENTIFIED BY %s\", (runtime,)")
            assertFalse("ALTER USER 'p0_erp'@'%' IDENTIFIED BY" in script)
            assertContains(script, "DROP USER 'erp_cutover'@'%'\")")
        }
    }

    @Test fun `serving clients use the provider CA and native bench dispatcher without a second graph`() {
        val erp = requireNotNull(javaClass.getResourceAsStream("/fragments/v3/erpnext/r1/fragment.yaml"))
            .use { GraphFragment.lint(it.readBytes()) }
        val wired = GuestErpWiring.project(erp)
        val readers = listOf("backend", "scheduler", "worker"); val ca = erp.inputs.single { it.name == "mariadb-ca.pem" }
        assertEquals((ca.consumers + readers).toSet(), wired.inputs.single { it.name == ca.name }.consumers.toSet())
        for (p in wired.processes.filter { it.id in readers }) assertContains(p.files, RuntimeFile(ca.name, "/run/secrets/mariadb-ca.pem"))
        assertEquals(ErpNextRuntime.frappeCommand("worker", "--queue", "short,default,long"), wired.processes.single { it.id == "worker" }.command)
        assertEquals(ErpNextRuntime.frappeCommand("schedule"), wired.processes.single { it.id == "scheduler" }.command)
        assertEquals(erp.install, wired.install); assertEquals(erp.restore, wired.restore)
    }

    @Test fun `empty bench cache initialization has the ERP prefix but no SQL credentials`() {
        val common = Json.parseToJsonElement(guestInputs().getValue("erp-common-site.json")).jsonObject
        assertEquals("p0_erp", common.getValue("db_name").jsonPrimitive.content)
        for (key in listOf("db_user", "db_password", "db_ssl_ca")) assertFalse(key in common)
    }
}
