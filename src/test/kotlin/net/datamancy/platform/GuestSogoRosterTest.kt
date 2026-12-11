package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.*

class GuestSogoRosterTest {
    private fun base() = SogoRuntime.siteInputs("{{p0:hex:postgres-admin}}","{{p0:hex:postgres-sogo}}","p0.home.arpa","groupware.p0.home.arpa") +
            mapOf("mail-users.json" to "{}", "mail-seed.json" to MailRuntime.siteSeed("p0.home.arpa","{{p0:json-pem:mail-cert}}","{{p0:json-pem:mail-key}}"))

    @Test fun `only the local delivery selection admits Alice Bob and the outsider`() {
        val base = base()
        val roster = GuestSogoRoster.templates(base, localDelivery = true)
        val native = Json.parseToJsonElement(roster.getValue("mail-seed.json")).jsonArray
        assertEquals(Json.parseToJsonElement(base.getValue("mail-seed.json")).jsonArray.toList(),native.dropLast(1))
        assertContains(native.toString(), "\"allowRelaying\":{\"else\":\"false\"}")
        val users = native.last().jsonObject.getValue("arguments").jsonObject.getValue("create").jsonObject
        val slots = Json.parseToJsonElement(roster.getValue("mail-users.json")).jsonObject
        assertEquals(setOf("alice","bob","outsider"),users.keys)
        for ((id,account) in users) {
            val p = account.jsonObject.getValue("permissions").jsonObject
            assertEquals(JsonPrimitive("Replace"),p["@type"])
            val grants = p.getValue("enabledPermissions").jsonObject.keys
            assertEquals(id == "alice", "emailSend" in grants); assertEquals(id == "bob", "emailReceive" in grants)
            assertTrue(grants.none { it.contains("admin", true) || it.contains("Acl", true) || it.contains("relay",true) })
            assertEquals(JsonPrimitive("{{p0:hex:localmail-$id}}"),slots[id])
            assertContains(roster.getValue("sogo-setup.sql"), "{{p0:bcrypt:localmail-$id}}")
        }
        val set = "{'alice', 'bob', 'outsider'}"
        assertFalse(set in MailRuntime.siteBootstrapScript(true,sogoRosterCapable=true))
        assertContains(MailRuntime.siteBootstrapScript(true,sogoRosterCapable=true,localMailCapable=true),set)
    }

    @Test fun `delivery and draft bootstrap cannot substitute their account sets`() {
        val draft = "{'mailbox', 'sender', 'sogovisitor', 'sogoexcluded', 'groupwriter', 'groupvisitor'}"
        val delivery = "{'mailbox', 'sender', 'sogovisitor', 'sogoexcluded', 'sogoreader', 'alice', 'bob', 'outsider'}"
        val drafts = MailRuntime.siteBootstrapScript(true, sogoRosterCapable = true, sogoSsoRoster = true)
        val sending = MailRuntime.siteBootstrapScript(true, sogoRosterCapable = true, localMailCapable = true, sogoSsoRoster = true)
        assertContains(drafts,draft); assertFalse(delivery in drafts)
        assertContains(sending,delivery); assertFalse(draft in sending)
        assertFalse(GuestGroupwareAuth.inputs().values.single().contains("P0_SOGO_READER_"))
        assertContains(GuestGroupwareAuth.inputs(localDelivery = true).values.single(), "P0_SOGO_READER_SUB={{p0:uuid:sogo-oidc-reader-sub}}")
    }

    @Test fun `private drafts are not a verification mailbox or send authority`() {
        val base = base()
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
