package net.datamancy.platform

import kotlin.test.*

class CanonicalDisposableTestOwnerTest {
    private val q = "q-123456abcdef"
    private val enrollment = "a".repeat(64)
    private val image = "sha256:${"b".repeat(64)}"

    /** All inputs are rejected in dispatch, before constructing the real GenerationRuntime. */
    @Test fun `canonical smoke dispatch refuses ambiguous operation and argv before any owner or store access`() {
        val commands = listOf(
            listOf("check", q), listOf("check", "-", enrollment),
            listOf("exercise", q, enrollment), listOf("fail", q, enrollment),
            listOf("open", q, enrollment, "registry.invalid/latest"),
            listOf("open", q, enrollment, image, "--arbitrary"),
            listOf("reuse", q, enrollment, image), listOf("reconcile", q, enrollment, image),
        )
        commands.forEach { command ->
            val err = mutableListOf<String>()
            val result = runCommand((listOf("release", "canonical-disposable-test") + command).toTypedArray(),
                { fail("Unexpected operation $command: $it") }, err::add)
            assertEquals(1, result, command.toString())
            val reason = if (command.size + 2 > 6) "Expected fixed canonical test operation and generation"
                else "Invalid canonical disposable test scope"
            assertEquals(listOf("Rejected: $reason"), err)
        }
    }

    @Test fun `canonical disposable dispatch rejects historical targets and unbound enrollments`() {
        for ((generation, digest) in listOf("q-554881a7efb0" to enrollment, "q-78ad263757f6" to enrollment,
            "../../retained" to enrollment, q to "legacy-record")) {
            val err = mutableListOf<String>()
            val result = runCommand(arrayOf("release", "canonical-disposable-test", "open", generation, digest),
                { fail("Unexpected eligible scope: $generation") }, err::add)
            assertEquals(1, result)
            assertEquals(listOf("Rejected: Invalid canonical disposable test enrollment"), err)
        }
    }
}
