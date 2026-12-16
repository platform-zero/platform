package net.datamancy.platform

import kotlin.test.*
import kotlinx.serialization.json.*

class GuestOperatorSiteReviewTest {
    @Test fun matrixRequiresOriginalSubjectNotRecycledLogin() {
        val base = "template: '{{ user.preferred_username }}'\non_conflict: fail\n" +
            "registration:\n      allowed_usernames:\n        literals: []\n"
        val projected = GuestMasRoster.operatorTemplate(base)
        assertContains(projected, "\"{{p0:policy:owner-login}}\" if user.sub == \"{{p0:uuid:site-owner-sub}}\" else \"mas_not_enrolled\"")
        assertContains(projected, "literals: ['{{p0:policy:owner-login}}']")
        assertFalse("preferred_username" in projected)
        for (bad in listOf(projected, base + base, base.replace("fail", "add"))) {
            assertFailsWith<IllegalArgumentException> { GuestMasRoster.operatorTemplate(bad) }
        }
    }

    @Test fun projectsPrivateDraftsWithoutUsingTheVerificationMailbox() {
        val seed = """[{"method":"x:Account/set","arguments":{"create":{"mailbox":{"name":"mailbox"},"sender":{"name":"sender"}}}}]"""
        val privateUsers = """{"mailbox":"{{p0:hex:verifier-mailbox}}","sender":"{{p0:hex:service-sender}}"}"""
        val sql = "GRANT SELECT ON users TO sogo;\n"
        val output = GuestSogoRoster.operatorTemplates(mapOf("sogo-setup.sql" to sql, "sogo.conf" to "SOGoSuperUsernames = ();"),
            mapOf("mail-seed.json" to seed, "mail-users.json" to privateUsers))
        assertContains(output.getValue("sogo.conf"), "SOGoMailAutoMarkAsReadDelay = -1;")
        val original = Json.parseToJsonElement(seed).jsonArray.single().jsonObject.getValue("arguments").jsonObject.getValue("create").jsonObject
        val rows = Json.parseToJsonElement(output.getValue("mail-seed.json")).jsonArray.single().jsonObject
            .getValue("arguments").jsonObject.getValue("create").jsonObject
        assertEquals(original, JsonObject(rows - "groupoperator"))
        val operator = rows.getValue("groupoperator").jsonObject
        val permission = operator.getValue("permissions").jsonObject.getValue("enabledPermissions").jsonObject
        assertTrue(permission.getValue("imapAppend").jsonPrimitive.boolean)
        assertFalse("emailSend" in permission || "emailReceive" in permission)
        assertContains(output.getValue("sogo-setup.sql"),"{{p0:bcrypt:sogo-site-operator}}")
        val scope = output.getValue("sogo-session.env")
        assertContains(scope,"P0_SOGO_OWNER_SUB=" + GuestIdentitySiteInputs.OWNER_SUBJECT)
        assertContains(scope,"P0_SOGO_PROFILE=operator-private-drafts-v1")
        assertContains(scope,"P0_SOGO_OWNER_PASS={{p0:hex:sogo-site-operator}}")
        assertFalse("verifier-mailbox" in scope || "service-sender" in scope || "GROUP_GUEST" in scope)
    }

}
