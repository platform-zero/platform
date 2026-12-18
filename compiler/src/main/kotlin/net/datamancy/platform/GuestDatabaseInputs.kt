package net.datamancy.platform

import java.util.Base64
import java.util.HexFormat

/** Offline templates only. P0SITE owns entropy, slot persistence and materialization. */
internal object GuestDatabaseInputs {
    private const val forgejoOrigin = "https://forgejo.p0.home.arpa/"

    fun forSelection(fragments: List<GraphFragment>): Map<String, String> {
        require(fragments.map { it.product }.distinct().size == fragments.size) { "Select one revision per product" }
        val admin = hex("postgres-admin")
        return buildMap {
            for (fragment in fragments) {
                val outputs = when (Triple(fragment.product, fragment.id, fragment.revision)) {
                    Triple("postgres", "postgres-timescale", 1) ->
                        FragmentRecipes.postgresDatabaseInputs(admin, postgresRoles(fragments))
                    Triple("forgejo", "forgejo-postgres", 4), Triple("forgejo", "forgejo-postgres", 5) ->
                        forgejo(fragment, admin)
                    Triple("mariadb", "shared-mariadb", 1) -> mapOf("mariadb-bootstrap.env" to
                        CanonicalMariaOfficeSource.bootstrapEnvironment(hex("mariadb-root")))
                    Triple("mariadb", "shared-mariadb", 2) -> CanonicalMariaOfficeSource.databaseInputs(
                        hex("mariadb-root"), hex("mariadb-health"), mariaPair("mariadb-seafile"),
                        mariaPair("mariadb-bookstack"), mariaPair("mariadb-erp"), hex("mariadb-erp-cutover"))
                    Triple("mariadb", "shared-mariadb", 3) -> CanonicalMariaOfficeSource.databaseInputs(
                        hex("mariadb-root"), hex("mariadb-health"), mariaPair("mariadb-seafile"),
                        null, mariaPair("mariadb-erp"), hex("mariadb-erp-cutover"))
                    Triple("wikijs", "private-wikijs", 1) -> if (GuestWikiV3.projected(fragment)) GuestWikiV3.inputs(fragment)
                        else GuestWiki.inputs(GuestWiki.native(fragment),GuestWiki.bound(fragment))
                    else -> emptyMap()
                }
                val owned = fragment.inputs.filter { it.owner == fragment.product }.map { it.name }.toSet()
                for ((name, text) in outputs) {
                    require(name in owned && !name.endsWith(".pem")) { "Undeclared database template: $name" }
                    require(put(name, text) == null) { "Duplicate database template: $name" }
                }
            }
        }
    }

    private fun hex(slot: String) = "{{p0:hex:$slot}}"
    private fun mariaPair(slot: String) = CanonicalMariaOfficeSource.GrantValues(hex("$slot-migration"), hex(slot))

    // Keep the reviewed shared HBA's order and ceiling. An application pair is
    // emitted only when its own selected fragment declares it. The baseline's
    // postgres admin rule is separate: db-admin one-shots also finalize app DBs.
    private val postgresAudit = listOf(
        Triple("forgejo", "forgejo", listOf("forgejo", "forgejo_migrate")),
        Triple("planka", "planka", listOf("planka", "planka_migrate")),
        Triple("keycloak", "keycloak", listOf("keycloak", "keycloak_migrate")),
        Triple("firefly-iii", "firefly", listOf("firefly_runtime", "firefly_migration")),
        Triple("synapse", "synapse", listOf("synapse")),
        Triple("matrix-authentication-service", "mas", listOf("mas")),
        Triple("mastodon", "mastodon", listOf("mastodon_runtime", "mastodon_migration")),
        Triple("sogo", "sogo", listOf("sogo")),
        Triple("wikijs", "wikijs", listOf("wikijs_migrate", "wikijs"))) + GuestPostgres.audit

    private fun postgresRoles(fragments: List<GraphFragment>): Map<String, List<String>> = buildMap {
        val selected = fragments.associateBy { it.product }
        for ((owner, database, roles) in postgresAudit) {
            val fragment = selected[owner] ?: continue
            val declared = (fragment.install.databaseAccess + fragment.restore.databaseAccess)
                .filter { it.provider == "postgres" && it.volume == "postgres" && it.database == database }
                .map { it.principal }.toSet()
            val allowed = roles.filter { it in declared }
            if (allowed.isNotEmpty()) put(database, allowed)
        }
    }

    private fun forgejo(fragment: GraphFragment, admin: String): Map<String, String> {
        val base = "/fragments/v2/forgejo/r${fragment.revision}/"
        val raw = requireNotNull(javaClass.getResourceAsStream(base + "fragment.yaml")).use { GraphFragment.lint(it.readAllBytes()) }
        val sso = GuestForgejoAuth.wired(fragment)
        require(fragment == (if (sso) GuestForgejoAuth.project(raw, GuestAuthGraph.Mode.sso) else raw)) { "Forgejo selection differs from its packaged source or reviewed projection" }
        return FragmentRecipes.forgejoDatabaseInputs(admin, hex("forgejo-migration"), hex("forgejo-runtime"), mapOf(
            "SECRET_KEY" to hex("forgejo-secret-key"),
            "INTERNAL_TOKEN" to hex("forgejo-internal-token"),
            "JWT_SECRET" to "{{p0:b64url:forgejo-jwt}}")) { file, markers ->
            val template = fragment.templates.single { it.output == file }
            val source = requireNotNull(javaClass.getResourceAsStream(base + template.resource)).use {
                it.readAllBytes().decodeToString(throwOnInvalidSequence = true) }
            // Keep the native renderer's typed validation intact. Render using
            // distinct non-secret stand-ins, then replace each exact occurrence.
            val standIns = template.parameters.entries.mapIndexed { i, (name, kind) ->
                val bytes = ByteArray(32) { (i + 1).toByte() }
                name to when (kind) {
                    FragmentValueKind.HEX64 -> HexFormat.of().formatHex(bytes)
                    FragmentValueKind.BASE64URL_32 -> Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
                    else -> error("Unsupported Forgejo guest parameter: $name")
                }
            }.toMap()
            var rendered = FragmentTemplates.render(template, source, standIns)
            require(markers.keys == standIns.keys)
            for ((name, standIn) in standIns) {
                require(standIn !in source && rendered.split(standIn).size == 2)
                rendered = rendered.replace(standIn, markers.getValue(name))
            }
            val old = "ROOT_URL = https://git.datamancy.net/"
            require(rendered.split(old).size == 2)
            rendered.replace(old, "ROOT_URL = $forgejoOrigin").let { if (sso) GuestForgejoAuth.settings(it) else it }
        }.let { files -> if (!sso) files else files + listOf("forgejo-migration.env", "forgejo-runtime.env").associateWith {
            files.getValue(it) + "SSL_CERT_FILE=/run/secrets/identity-ca.pem\n" } + (GuestForgejoAuth.secretFile to (GuestForgejoAuth.secret + "\n")) }
    }
}
