package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals

class SeafileCacheAclTest {
    private val password = "fixture-only"
    private val originalCommands = "-@all +get +set +del +exists +expire +ttl +lpush +rpush +lpop +rpop +llen +ping"

    @Test fun `INCRBY is isolated to native version one login counters`() {
        val rule = CanonicalCachePrincipal("seafile", password).aclRule()
        // The selector is independent of the root ACL's wider key pattern. Do not
        // grant INCRBY at the root or add the unscoped repo_size_task key.
        assertEquals("user seafile on >$password ~app:seafile:* &app:seafile:* $originalCommands " +
            "(+incrby ~app:seafile::1:UserLoginAttempt_*)\n", rule)
    }

    @Test fun `generic cache principals do not inherit the Seafile selector`() {
        assertEquals("user planka on >$password ~app:planka:* &app:planka:* $originalCommands\n",
            CanonicalCachePrincipal("planka", password).aclRule())
    }
}
