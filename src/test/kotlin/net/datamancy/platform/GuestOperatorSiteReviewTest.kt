package net.datamancy.platform

import kotlin.test.*
import kotlinx.serialization.json.*

class GuestOperatorSiteReviewTest {
    @Test fun freshOwnerAddsOnlyDeveloperAndEditor() {
        val owner = Json.parseToJsonElement("""{"id":"original","groups":["/operators","/users"]}""").jsonObject
        val names = listOf("operators", "users", "developers", "grafana-editors", "admins", "grafana-viewers")
        fun groups(values: List<String>) = JsonArray(values.map { buildJsonObject { put("name", it) } })
        val granted = GuestOperatorSiteInputs.applicationGrants(owner, groups(names))
        assertEquals(listOf("/operators", "/users", "/developers", "/grafana-editors"),
            granted.getValue("groups").jsonArray.map { it.jsonPrimitive.content })
        assertEquals(owner - "groups", granted - "groups")
        assertEquals(2, owner.getValue("groups").jsonArray.size)
        for (bad in listOf(names - "developers", names - "grafana-editors", names + "developers")) {
            assertFailsWith<IllegalArgumentException> { GuestOperatorSiteInputs.applicationGrants(owner, groups(bad)) }
        }
        assertFailsWith<IllegalArgumentException> { GuestOperatorSiteInputs.applicationGrants(granted, groups(names)) }
    }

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
