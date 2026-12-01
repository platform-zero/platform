package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.*

class GuestSogoRosterTest {
    @Test fun `private drafts are not a verification mailbox or send authority`() {
        val base = SogoRuntime.siteInputs("{{p0:hex:postgres-admin}}","{{p0:hex:postgres-sogo}}","p0.home.arpa","groupware.p0.home.arpa") +
            mapOf("mail-users.json" to "{}", "mail-seed.json" to MailRuntime.siteSeed("p0.home.arpa","{{p0:json-pem:mail-cert}}","{{p0:json-pem:mail-key}}"))
        val out = GuestSogoRoster.templates(base)
        assertEquals(setOf("mail-seed.json","mail-users.json","sogo-setup.sql","sogo.conf"),out.keys)
        assertContains(out.getValue("sogo.conf"),"SOGoMailAutoMarkAsReadDelay = -1;")
        assertContains(out.getValue("sogo.conf"),"SOGoMailComposeMessageType = text;")
        val native = Json.parseToJsonElement(out.getValue("mail-seed.json")).jsonArray
        assertEquals(Json.parseToJsonElement(base.getValue("mail-seed.json")).jsonArray.toList(),native.dropLast(1))
        val people = native.last().jsonObject.getValue("arguments").jsonObject.getValue("create").jsonObject
        assertEquals(setOf("groupwriter","groupvisitor"),people.keys)
        val slots = Json.parseToJsonElement(out.getValue("mail-users.json")).jsonObject
        val sql = out.getValue("sogo-setup.sql").removePrefix(base.getValue("sogo-setup.sql"))
        assertTrue("GRANT" !in sql && "SELECT" !in sql)
        for ((user,slot) in mapOf("groupwriter" to "sogo-owner","groupvisitor" to "sogo-outsider")) {
            val account = people.getValue(user).jsonObject
            assertEquals(JsonPrimitive(user),account["name"])
            assertEquals(JsonPrimitive("{{p0:hex:$slot}}"),slots[user])
            assertContains(sql,"'$user','$user','{{p0:bcrypt:$slot}}','$user','$user@p0.home.arpa'")
            assertEquals(JsonPrimitive("@password:$user"),account.getValue("credentials").jsonObject.getValue("0").jsonObject["secret"])
            val perms = account.getValue("permissions").jsonObject
            assertEquals(JsonPrimitive("Replace"),perms["@type"])
            val enabled = perms.getValue("enabledPermissions").jsonObject.keys
            assertTrue(enabled.containsAll(setOf("imapAppend","imapSelect","imapFetch","imapStore")))
            assertTrue(enabled.none { it.startsWith("email") || it.contains("admin",true) || it.contains("Acl",true) })
        }
        assertFails { GuestSogoRoster.templates(base + ("mail-users.json" to "{\"mailbox\":\"other\"}")) }
        assertFails { GuestSogoRoster.templates(base + ("mail-seed.json" to MailRuntime.ownerDeliverySeed(base.getValue("mail-seed.json")))) }
    }
}
