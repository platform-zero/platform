package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class FireflyCommissioningTest {
    private val users = FireflyCanonical.guestDatabaseInputs(
        origin = "https://firefly.example.test",
        importerOrigin = "https://firefly-importer.example.test",
        appKey = "fixture-app-key",
        admin = "fixture-admin",
        runtime = "fixture-runtime",
        migration = "fixture-migration",
        ownerEmail = "owner@example.test",
        ownerSub = "{{p0:uuid:site-owner-sub}}",
        issuer = "https://auth.example.test/realms/p0v3",
        generation = "q-{{p0:hex12:site-generation}}",
        importerClientId = "{{p0:uuid:firefly-passport-client}}",
    ).getValue("firefly-users.php")

    @Test fun `commissioned owner readback uses the exact native membership role backing value`() {
        val executable = users.lineSequence().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")
        assertContains(executable, "\$ownerEmail = \$ownerSub;")
        assertContains(executable, "\$repository->store(['blocked' => false, 'email' => \$ownerEmail, 'role' => 'owner'])")
        assertContains(executable, "\$owner->getAdministrationId() !== \$ownerGroup->id")
        assertContains(executable, "\$owner->groupMemberships()->where('user_group_id', \$ownerGroup->id)->count() !== 1")
        assertContains(executable, """
            if (!${'$'}owner->groupMemberships()->where('user_group_id', ${'$'}ownerGroup->id)
                ->whereHas('userRole', static fn (${'$'}role) => ${'$'}role->where('title', FireflyIII\Enums\UserRoleEnum::OWNER->value))
                ->exists())
                throw new RuntimeException('Native original owner membership role denied');
        """.trimIndent())
        assertFalse("->hasSpecificRoleInGroup(" in executable) // Broken in the pinned image.
        assertFalse("->hasRoleInGroupOrOwner(" in executable) // Not an exact-role predicate.
    }

    @Test fun `checked effects are bracketed by durable intent and receipt with fixed failure stages`() {
        val stageAssignment = Regex("""\Q${'$'}stage\E = '([a-z-]+)';""")
        val stages = stageAssignment.findAll(users).map { it.groupValues[1] }.toList()
        assertEquals(listOf(
            "bootstrap", "identity-binding", "repository-preflight", "intent-preflight", "intent-create", "intent-write",
            "intent-directory", "owner-store", "owner-group-create", "owner-group-bind", "users-readback",
            "owner-group-role", "passport-preflight", "passport-save", "passport-readback",
            "receipt-create", "receipt-write", "receipt-directory",
        ), stages)
        val checkpoints = listOf(
            "file_exists(\$intent) || file_exists(\$receipt)", "fopen(\$intent, 'x')", "fsync(\$fp)", "fsync(\$directory)",
            "\$repository->store(", "\$factory->create(", "->whereHas('userRole'", "\$client->save()",
            "\$client->skipsAuthorization(\$owner, [])", "fopen(\$receipt, 'x')", "fsync(\$fp)", "fsync(\$directory)",
        )
        var offset = 0
        checkpoints.forEach { checkpoint ->
            val index = users.indexOf(checkpoint, offset)
            assertTrue(index >= offset, "Missing or out of order: $checkpoint")
            offset = index + checkpoint.length
        }
        assertEquals(stages.size, Regex("""\Q${'$'}stage\E\s*=""").findAll(users).count())
        assertContains(users, "Monolog\\Handler\\NullHandler::class")
        assertEquals(listOf(
            "fwrite(STDERR, \"P0-FIREFLY users-init failed stage=\$stage\\n\");",
            "exit(1);", "}",
        ), users.substringAfter("} catch (Throwable) {").trim().lines().map(String::trim))
    }
}
