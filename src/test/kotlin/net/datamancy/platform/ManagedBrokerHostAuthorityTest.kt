package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

/** Pure pre-effect source contract. Core alone runs these tests and real effects. */
class ManagedBrokerHostAuthorityTest {
    private val generation = "q-abcdef012345" // deliberately NOT a historical release ID
    private val root = "/mnt/media/p0-v3/release-bootstrap-anchors/managed-lanes/$generation"
    private val receipt = "/home/gerald/.local/share/p0-v3-subscription/openai-only/script-v3.result.json"
    private val digest = "a".repeat(64)
    private fun pin(path: String, hash: String = digest) = ActivationInput(path, hash)
    private fun host(upstream: ActivationInput = pin(receipt),
        mode: String = "pi-openai-oauth-v2", lateTrust: Boolean = true,
        agent: ActivationInput = pin("$root/agent-secret"),
        reader: ActivationInput = pin("$root/reader-secret", "b".repeat(64))) =
        ManagedBrokerHostBinding(agent, reader, upstream, graphOwnedLatePublicTrust = lateTrust,
            authenticationMode = mode)

    @Test fun `a fresh generation uses exact owner local script revision not historical ID`() {
        assertTrue(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation, host(), digest))
        val another = "q-123456abcdef"
        val own = ManagedBrokerHostBinding(
            pin("/mnt/media/p0-v3/release-bootstrap-anchors/managed-lanes/$another/agent-secret"),
            pin("/mnt/media/p0-v3/release-bootstrap-anchors/managed-lanes/$another/reader-secret", "b".repeat(64)),
            pin(receipt), graphOwnedLatePublicTrust = true, authenticationMode = "pi-openai-oauth-v2")
        assertTrue(ManagedBrokerHostSource.selectedOAuthSourceMatches(another, own, digest))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation, own, digest))
    }

    @Test fun `wrong receipt path hash mode or generation refuses before broker effects`() {
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation, host(), "c".repeat(64)))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation,
            host(upstream = pin(receipt, "d".repeat(64))), digest))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation,
            host(upstream = pin("$root/subscription-marker")), digest))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches("foreign", host(), digest))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation, host(), "not-a-hash"))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation,
            host(mode = "legacy-project-key-v1", upstream = pin("$root/project-key")), digest))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation,
            host(lateTrust = false), digest))
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation,
            host(reader = pin("$root/agent-secret")), digest))
    }

    @Test fun `OAuth receipt cannot be used as a native credential or project key`() {
        val binding = host()
        assertFailsWith<IllegalArgumentException> { binding.privateBytes(binding.upstreamKey, generation) }
        assertFalse(ManagedBrokerHostSource.selectedOAuthSourceMatches(generation,
            host(mode = "pi-openai-oauth-v2", upstream = pin("$root/upstream-openai-key")), digest))
    }
}
