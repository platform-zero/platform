package net.datamancy.platform

import kotlinx.serialization.json.Json

/** Only site-independent output may go in the replaceable root. Never call full
 * site generators here (their maps include credentials, PKI and enrollment state). */
internal object GuestReleaseInputs {
    // These are secret-free env *templates*, not concrete environment files. Each
    // marker is a fresh independent value; never use this for shared provider grants.
    fun privateEnvironmentTemplates(ref: String): Map<String, String> = when (ref) {
        "v3/grafana/r2", "v3/grafana/r3" -> mapOf("grafana-runtime.env" to CanonicalLocalServiceInputs.grafanaEnvironment(
            "{{P0_NEW_HEX32}}", "{{P0_NEW_HEX32}}"))
        else -> emptyMap()
    }

    /** Resolve image-dependent content only after inspecting the staged archives. */
    fun forBundle(ref: String, fragment: GraphFragment, inventory: AcquiredInventory): Map<String, String> {
        val files = forFragment(ref, fragment)
        if (ref != "v3/firefly-iii/r5") return files
        val id = inventory.images.single { it.product == "firefly-importer" }.imageId
        val name = "finance-importer.php"
        return files + (name to GuestFireflyImporterWiring.importerConfig(files.getValue(name), id))
    }

    fun forFragment(ref: String, fragment: GraphFragment): Map<String, String> {
        val base = "/fragments/$ref/"
        val literals = fragment.templates.filter { it.format == FragmentTemplateFormat.LITERAL }
        // Some historical literal files embed an origin/issuer policy: they need
        // a site rendering, even though they take no parameters in the old ABI.
        val siteBound = javaClass.getResourceAsStream(base + "guest-site-templates.json")?.use {
            Json.decodeFromString<Set<String>>(it.readAllBytes().decodeToString())
        }.orEmpty()
        require(literals.map { it.output }.containsAll(siteBound)) { "Unknown site template in $ref" }
        return buildMap {
            fun addOutput(name: String, bytes: String) {
                require(fragment.inputs.any { it.name == name && it.owner == fragment.product }) {
                    "$ref does not own release input $name"
                }
                require(put(name, bytes) == null) { "Duplicate release producer for $name" }
            }
            for (template in literals.filterNot { it.output in siteBound }) {
                // Retain the digest-locked historical graph template, but never package
                // its local Recorder check in a PostgreSQL-backed guest.
                val resource = if (ref == "v3/homeassistant/r1" && template.output == "homeassistant-recovery-guard.py" &&
                    GuestPostgres.enabled(fragment)) "recovery-postgres.py" else template.resource
                val text = requireNotNull(javaClass.getResourceAsStream(base + resource)) {
                    "Missing template resource: $ref/$resource"
                }.use { it.readAllBytes().decodeToString(throwOnInvalidSequence = true) }
                val bytes = FragmentTemplates.render(template, text, emptyMap())
                addOutput(template.output, if (ref != "v3/firefly-iii/r5") bytes else when (template.output) {
                    "finance-bootstrap-app.php" -> GuestFireflyImporterWiring.bindLaravelKey(bytes)
                    "finance-importjobrepository.php" -> GuestFireflyImporterWiring.bindJobFile(bytes)
                    else -> bytes
                })
            }
            if (ref == "v3/wikijs/r1" && !GuestWikiV3.projected(fragment)) {
                // Upstream i18next interpolation is application data, not P0 template syntax.
                val bytes = requireNotNull(javaClass.getResourceAsStream(base + "wikijs-en.json")).use { it.readAllBytes() }
                require(ReleaseLocks.sha256(bytes) == "48c96b34a58126b7012a8731a7a654a837d4925a86d4bf2d1ba64da2a2f5463f")
                addOutput("wikijs-en.json", bytes.decodeToString(throwOnInvalidSequence = true))
            }
            if (ref == "v3/planka/r2") {
                addOutput("planka-database.js", CanonicalLocalServiceInputs.plankaDatabase)
                if (!GuestBoardAuth.wired(fragment)) addOutput("planka-enroll.js", PlankaRuntime.guestEnrollmentSource())
            }
            if (ref == "v3/donetick/r3") addOutput("donetick-actor-enroll.sh", DonetickRuntime.guestActorEnrollmentSource(fragment.inputs.any { it.name == GuestChoreAuth.leadSignup }))
            for ((name, bytes) in GuestPortalWiring.releaseInputs(fragment)) addOutput(name, bytes)
            for (provider in listOf(GuestStaticCore::inputs, GuestStaticApps::inputs, GuestStaticFederation::inputs)) {
                for ((name, bytes) in provider(fragment.product, fragment.revision)) {
                    if (GuestPostgres.enabled(fragment) && name in setOf("jupyterhub-hub.env", "searxng-searxng.env")) continue
                    addOutput(name, if (name == "mas-runtime.env" && GuestElementAuth.native(fragment)) "RUST_LOG=mas=warn\n" else bytes)
                }
            }
        }
    }
}
