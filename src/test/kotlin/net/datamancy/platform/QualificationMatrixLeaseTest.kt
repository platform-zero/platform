package net.datamancy.platform

import java.nio.file.Files
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertFails
import kotlin.test.assertTrue

/** Pure scope predicates and no-lease refusal. Does not acquire a native lock. */
class QualificationMatrixLeaseTest {
    private val generation="q-123456789abc"
    private val source="q-abcdef012345"
    private val hash="a".repeat(64)
    private val name="$generation-v2"
    @Test fun `INSTALL issuer scope is exact and cannot impersonate RESTORE or capture`() {
        val scope=GenerationRuntime.Companion.MatrixLeaseContext("INSTALL",generation,hash,null,setOf(name))
        assertTrue(scope.permitsIssuer(generation,hash,"INSTALL",null))
        assertFalse(scope.permitsIssuer(generation,hash,"RESTORE",source))
        assertFalse(scope.permitsIssuer(generation,hash,"INSTALL",source))
        assertFalse(scope.permitsIssuer(generation,"b".repeat(64),"INSTALL",null))
        assertFalse(scope.permitsCapture(generation,hash))
    }
    @Test fun `RESTORE issuer scope retains distinct imported target and original source`() {
        val scope=GenerationRuntime.Companion.MatrixLeaseContext("RESTORE",generation,hash,source,
            setOf(name,"$source-v2"))
        assertTrue(scope.permitsIssuer(generation,hash,"RESTORE",source))
        assertFalse(scope.permitsIssuer(source,hash,"RESTORE",source))
        assertFalse(scope.permitsIssuer(generation,hash,"INSTALL",null))
        assertFalse(scope.permitsIssuer(generation,hash,"RESTORE",null))
        assertFalse(scope.permitsIssuer(generation,hash,"RESTORE",generation))
        assertFalse(scope.permitsCapture(generation,hash))
    }
    @Test fun `capture scope is not issuer authority and never invents native member locks`() {
        val scope=GenerationRuntime.Companion.MatrixLeaseContext("CAPTURE",generation,hash,null,emptySet())
        assertTrue(scope.permitsCapture(generation,hash))
        assertFalse(scope.permitsCapture(source,hash))
        assertFalse(scope.permitsIssuer(generation,hash,"INSTALL",null))
        val root=Files.createTempDirectory("matrix-no-lease-")
        try {
            assertFails { PrivateDeployment.requireHeldNativeCohort(listOf(name),root) }
            assertFalse(Files.exists(root.resolve(name)))
            assertFails { GenerationRuntime.requireHeldMatrixIssuerLease(generation,hash,"INSTALL") }
            assertFails { GenerationRuntime.requireHeldMatrixCaptureLease(generation,hash) }
            val failure=AtomicReference<Throwable?>()
            val worker=thread(start=true) {
                try {
                    assertFails { PrivateDeployment.requireHeldNativeCohort(listOf(name),root) }
                    assertFails { GenerationRuntime.requireHeldMatrixIssuerLease(generation,hash,"RESTORE",source) }
                } catch (error:Throwable) { failure.set(error) }
            }
            worker.join()
            failure.get()?.let { throw it }
            assertFalse(Files.exists(root.resolve(name)))
        } finally { Files.delete(root) }
    }
}
