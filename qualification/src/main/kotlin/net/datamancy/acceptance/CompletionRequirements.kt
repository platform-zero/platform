package net.datamancy.acceptance

import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable enum class CaseVariant { NATIVE, BROWSER, API34, API36 }
@Serializable data class JourneyKey(val target: String, val journey: String, val surface: Surface, val variant: CaseVariant) {
    val id: String get() = "$target--$journey--${surface.name.lowercase()}--${variant.name.lowercase()}"
}
@Serializable data class JourneyRequirement(val key: JourneyKey, val installAssertions: Set<String>, val restoreAssertions: Set<String>)
@Serializable data class CompletionRequirementSet(val schemaVersion: Int = 2, val products: Set<String>,
    val targets: Set<String>, val journeys: List<JourneyRequirement>, val androidClassificationComplete: Boolean = false)

/** Semantic requirements, not passing evidence. Client review is recorded in cases/official-clients.json. */
object CompletionRequirements {
    private val json = Json { encodeDefaults = true }
    private val productOutcomes = mapOf(
        "alertmanager" to "alert-delivery alert-resolution",
        "alloy" to "owned-log-forwarding foreign-source-denial",
        "bookstack" to "page-history search attachment-readback",
        "caddy" to "http01-per-host trusted-https renewal-per-host foreign-host-denial",
        "crowdsec" to "synthetic-detection decision-expiry decision-revocation",
        "donetick" to "chore-history membership-denial",
        "element" to "encrypted-message attachment-readback recovered-device-keys",
        "forgejo" to "git-commit-readback issue-comment-readback isolated-ci-job",
        "grafana" to "dashboard-query role-denial",
        "homeassistant" to "virtual-automation notification-delivery",
        "jellyfin" to "synthetic-stream media-authorization",
        "jupyter-notebook" to "kernel-execution saved-notebook",
        "jupyterhub" to "principal-provisioning isolated-homes quota-denial retirement",
        "kopia" to "encrypted-snapshot full-file-verification wrong-key-denial",
        "loki" to "owned-log-query historical-log-readback",
        "mailserver" to "smtp-imap-readback attachment-bytes sender-relay-denial",
        "mariadb" to "transaction-commit transaction-rollback cross-schema-denial",
        "memcached" to "native-cache ephemeral-restart-contract",
        "node-exporter" to "synthetic-metrics authenticated-scrape host-collector-denial",
        "ntfy" to "authenticated-delivery historical-message expiry-semantics",
        "onlyoffice" to "two-user-editing callback-authentication callback-replay-denial",
        "opensearch" to "index-query historical-results index-authorization",
        "planka" to "board-card-history moved-list comment-readback",
        "postgres" to "transaction-commit transaction-rollback cross-database-denial",
        "prometheus" to "historical-samples rule-evaluation",
        "qbittorrent" to "private-torrent-transfer session-history public-swarm-disabled",
        "seafile" to "file-bytes sync-conflict sharing-revocation",
        "searxng" to "synthetic-search public-engines-disabled",
        "sogo" to "keyboard-compose draft-readback attachment-download calendar-contact",
        "valkey" to "durable-data acl-denial queue-lifecycle",
        "erpnext" to "business-records posted-synthetic-accounting role-denial scoped-jobs",
        "firefly-iii" to "financial-records calculated-balances synthetic-import",
        "huly" to "collaboration membership-denial fulltext-readback",
        "keycloak" to "onboarding totp-pkce session-revocation",
        "livekit" to "matrixrtc-call encrypted-media wrong-key-denial turn-relay",
        "mastodon" to "oauth-streaming media-readback scoped-access",
        "mastodon-rss-publisher" to "first-poll-silence attribution deduplication uncertain-send-reconciliation publication-gate",
        "matrix-authentication-service" to "oidc-delegation subject-binding token-denial",
        "synapse" to "encrypted-room-history media-authorization recovered-device-keys"
    )
    private val infrastructureOutcomes = mapOf(
        "openbao" to "threshold-unseal scoped-access root-retirement ordinary-boot-sealed recovery-unseal-binding",
        "keykeeper" to "native-cli-workflow native-oidc-mfa distinct-callers scoped-kv-read cas-conflict kv-create-update",
        "worklane" to "lane-lifecycle isolated-workspace retirement rootless-store-binding",
        "tuios" to "explicit-session-target graceful-detach managed-agent-uniqueness stale-pane-reconciliation",
        "pi" to "authenticated-model-request provider-model-binding working-settled-hooks uncertain-tool-no-replay",
        "human-agent-authorization" to "distinct-principals capability-parity sharing-revocation",
        "identity-onboarding" to "closed-enrollment required-actions retirement",
        "rss-jobs" to "scheduled-poll first-poll-silence uncertain-send-reconciliation publication-gate",
        "backup-restore" to "scheduled-capture scheduled-functional-restore retention-protection failure-alert source-resume"
    )
    val products: Set<String> get() = productOutcomes.keys.toSet()
    val androidTargets: Set<String> get() = setOf("ntfy", "mastodon", "jellyfin", "homeassistant", "seafile", "element", "synapse",
        "donetick", "onlyoffice", "livekit", "matrix-authentication-service")
    private val browserTargets = setOf("bookstack", "donetick", "element", "forgejo", "grafana", "homeassistant", "jellyfin",
        "jupyter-notebook", "jupyterhub", "onlyoffice", "planka", "seafile", "searxng", "sogo", "erpnext", "firefly-iii",
        "huly", "keycloak", "livekit", "mastodon", "matrix-authentication-service", "keykeeper", "identity-onboarding",
        "alertmanager", "ntfy", "prometheus", "qbittorrent", "kopia")

    /** Return fresh collections: callers cannot mutate the process-wide required policy. */
    fun current(): CompletionRequirementSet {
        val outcomes = productOutcomes + infrastructureOutcomes + ReleaseGate.rssPacks.associateWith {
            "pack-membership account-binding attribution checkpoint-preservation first-poll-silence"
        }
        val journeys = outcomes.toSortedMap().flatMap { (target, text) ->
            val native = text.split(' ').toSet() + "authorization-denial"
            val variants = listOf(Surface.HEADLESS to CaseVariant.NATIVE) +
                (if (target in browserTargets) listOf(Surface.WEB to CaseVariant.BROWSER) else emptyList()) +
                (if (target in androidTargets) listOf(Surface.ANDROID to CaseVariant.API34, Surface.ANDROID to CaseVariant.API36) else emptyList())
            variants.map { (surface, variant) ->
                val assertions = when (surface) {
                    Surface.HEADLESS -> native
                    Surface.WEB -> setOf("browser-workflow", "browser-authorization-denial")
                    Surface.ANDROID -> setOf("client-login", "client-workflow", "client-authorization-denial")
                }
                val commonRestore = setOf("source-oracle-readback", "restore-isolation", "bootstrap-not-replayed")
                if (target == "keykeeper") {
                    val readOnly = (assertions - setOf("cas-conflict", "kv-create-update")) +
                        setOf("native-oidc-mfa", "distinct-callers", "scoped-kv-read")
                    JourneyRequirement(JourneyKey(target, "workflow", surface, variant),
                        readOnly + setOf("cas-conflict", "kv-create-update"),
                        readOnly + commonRestore + "original-grant-readback")
                } else JourneyRequirement(JourneyKey(target, "workflow", surface, variant), assertions,
                    assertions + commonRestore)
            }
        }
        return CompletionRequirementSet(products = products, targets = outcomes.keys.toSet(), journeys = journeys,
            androidClassificationComplete = true)
    }
    fun encoded(): String = json.encodeToString(current())
    fun sha256(): String = MessageDigest.getInstance("SHA-256").digest(encoded().toByteArray())
        .joinToString("") { "%02x".format(it) }

    fun gaps(inventory: Inventory, manifest: CoverageManifest, nativeSourcesOnly: Boolean = false): List<String> {
        val requirements = current()
        val problems = mutableListOf<String>()
        if (inventory.ids != requirements.products) problems += "v2 inventory differs from the selected products"
        val keyed = manifest.cases.mapNotNull { case -> case.journeyKey()?.let { it to case } }
        if (keyed.size != manifest.cases.size) problems += "v2 cases require a journey and variant"
        if (keyed.map { it.first }.distinct().size != keyed.size) problems += "duplicate journey variant"
        val slug = Regex("[a-z][a-z0-9-]{0,23}")
        manifest.cases.forEach { case ->
            if (case.journey?.matches(slug) != true || case.journey?.contains("--") == true) problems += "invalid journey: ${case.serviceId}"
            val compatible = when (case.surface) {
                Surface.HEADLESS -> case.variant == CaseVariant.NATIVE
                Surface.WEB -> case.variant == CaseVariant.BROWSER
                Surface.ANDROID -> case.variant in setOf(CaseVariant.API34, CaseVariant.API36)
            }
            if (!compatible) problems += "incompatible surface variant: ${case.serviceId}"
            if (case.assertions.isEmpty() || case.restoreAssertions.isEmpty() ||
                (case.assertions + case.restoreAssertions).any { !it.matches(Regex("[a-z][a-z0-9-]{0,95}")) })
                problems += "phase-specific semantic assertions required: ${case.serviceId}"
        }
        val byKey = keyed.groupBy({ it.first }, { it.second })
        val journeys = requirements.journeys.filter { !nativeSourcesOnly || it.key.surface == Surface.HEADLESS }
        val requiredKeys = journeys.map { it.key }.toSet()
        problems += (byKey.keys - requiredKeys).sortedBy { it.id }.map { "unexpected journey: ${it.id}" }
        if (manifest.targets.map { it.serviceId }.toSet() != requirements.targets) problems += "v2 targets differ from required scope"
        journeys.forEach { required ->
            val case = byKey[required.key]?.singleOrNull()
            if (case == null) problems += "missing required journey: ${required.key.id}"
            else {
                if (!case.assertions.containsAll(required.installAssertions)) problems += "missing install assertions: ${required.key.id}"
                if (!case.restoreAssertions.containsAll(required.restoreAssertions)) problems += "missing restore assertions: ${required.key.id}"
            }
        }
        return problems
    }
}
