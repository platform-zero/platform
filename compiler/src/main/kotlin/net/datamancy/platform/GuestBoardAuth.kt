package net.datamancy.platform

import kotlinx.serialization.json.*

/** Community board integration; the native session and terms paths stay application-owned. */
internal object GuestBoardAuth {
    const val clientId = "planka-web"
    const val origin = "https://planka.p0.home.arpa"
    const val callback = "/p0/board/callback"
    const val bindings = "planka-oidc-subjects.json"
    private const val init = "planka-init"
    private const val app = "planka"
    private const val hook = "planka-p0-oidc.js"
    private const val seed = "planka-commission-oidc.js"
    private const val disabled = "planka-native-disabled.js"
    private const val ca = "identity-ca.pem"
    private const val slot = "{{p0:hex:oidc-planka-web}}"
    private val roles = listOf("editor", "viewer", "outsider")
    fun wired(f: GraphFragment?) = f?.product == app && f.inputs.any { it.name == bindings }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, slot, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "planka-postgres" && f.revision == 2)
        if (mode == GuestAuthGraph.Mode.direct) return f
        val enroll = "planka-enroll"
        val enrollment = "planka-enrollment"
        return f.copy(providers = f.providers + "keycloak", networks = f.networks - enrollment,
            inputs = f.inputs.filterNot { it.consumers == listOf(enroll) } + listOf(
                FragmentInput(bindings, app, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
                FragmentInput(seed, app, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
                FragmentInput(hook, app, FragmentInputPurpose.RUNTIME, listOf(app)),
                FragmentInput(disabled, app, FragmentInputPurpose.RUNTIME, listOf(app)),
                FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, listOf(app))),
            processes = f.processes.filterNot { it.id == enroll }.map { p -> when (p.id) {
                init -> {
                    require(p.command == listOf("db/init.js"))
                    p.copy(command = listOf("/run/secrets/$seed"), files = p.files + listOf(
                        RuntimeFile(bindings, "/run/secrets/$bindings"), RuntimeFile(seed, "/run/secrets/$seed")))
                }
                "planka-db-finalize" -> p.copy(command = p.command.map { text ->
                    text.replace("ALTER ROLE planka_migrate NOLOGIN;", "REVOKE INSERT, UPDATE, DELETE ON p0_board_subject FROM planka;\nALTER ROLE planka_migrate NOLOGIN;")
                }.also { require(it != p.command) })
                app -> p.copy(networks = p.networks - enrollment, files = p.files + listOf(
                    RuntimeFile(hook, "/app/api/hooks/p0-oidc/index.js"),
                    RuntimeFile(disabled, "/app/api/controllers/access-tokens/create.js"), RuntimeFile(ca, "/run/secrets/$ca")))
                else -> p
            } }, install = f.install.copy(processes = f.install.processes - enroll, dependencies = f.install.dependencies - enroll)).validate()
    }
    private fun nativeRoles(projectLead: Boolean) = if (projectLead) roles + "lead" else roles
    private fun bindingFile(fixture: Boolean, projectLead: Boolean = false) = buildJsonObject {
        putJsonObject("owner") { put("email", "{{p0:policy:owner-email}}") ; put("subject", GuestIdentitySiteInputs.OWNER_SUBJECT) }
        putJsonArray("people") { if (fixture) for (role in nativeRoles(projectLead)) add(buildJsonObject {
            put("username", "board$role"); put("subject", "{{p0:uuid:board-$role-sub}}")
        }) }
    }.toString() + "\n"
    fun inputs(files: Map<String,String>, projectLead: Boolean = false): Map<String,String> {
        val env = "planka-runtime.env"
        return (files - "planka-enrollment.env") + mapOf(env to files.getValue(env) + "P0_BOARD_OIDC_SECRET=$slot\n",
            bindings to bindingFile(false)) + listOf(seed,hook,disabled).associateWith { name ->
                val text = requireNotNull(javaClass.getResource("/runtime/$name")).readText()
                if (name != seed || !projectLead) text else {
                    val marker = "\nconst PROJECT_LEAD = false;\n"
                    require(text.split(marker).size == 2)
                    text.replace(marker, "\nconst PROJECT_LEAD = true;\n")
                }
            }
    }
    fun operatorTemplates(files: Map<String,String>): Map<String,String> {
        val profile = Json.parseToJsonElement(files.getValue(bindings)).jsonObject
        require(profile==Json.parseToJsonElement(bindingFile(false)).jsonObject)
        val key = "planka-runtime.env"
        val env = files.getValue(key)
        require("P0_BOARD_SITE_MODE=" !in env && env.endsWith("\n"))
        return mapOf(bindings to JsonObject(profile + ("profile" to JsonPrimitive("operator-only-v1"))).toString(),
            key to (env + "P0_BOARD_SITE_MODE=operator-only-v1\n"))
    }

    fun roster(delivery: Map<String,String>, projectLead: Boolean = false): Map<String,String> {
        val people = (nativeRoles(projectLead) + "excluded").map { role -> val field = "board-$role"
            GuestRosterPrincipal(field, "board$role", "$field-issuer", "$field-mailbox", null) }
        val base = withConsoleVerification(guestRosterTemplates(delivery, clientId, people))
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val users = realm.getValue("users").jsonArray.map { u ->
            if (u.jsonObject["username"] != JsonPrimitive("{{p0:policy:board-editor}}")) u else JsonObject(u.jsonObject + ("clientRoles" to self))
        }
        return base + mapOf(key to JsonObject(realm + ("users" to JsonArray(users))).toString(), bindings to bindingFile(true, projectLead))
    }

    private fun site(fragment: GraphFragment, fullStack: Boolean): Map<String, String> {
        val runtime = RuntimeDatabaseAccess("planka", "postgres", "postgres", "planka", "planka",
            "planka-runtime.env", "planka-data")
        val migration = RuntimeDatabaseAccess("planka-init", "postgres", "postgres", "planka", "planka_migrate",
            "planka-migration.env", "planka-data")
        require(fragment.install.databaseAccess.size == 2 &&
            fragment.install.databaseAccess.toSet() == setOf(runtime, migration) &&
            fragment.restore.databaseAccess == listOf(runtime)) { "Unexpected Planka database access scope" }
        val base = PlankaRuntime.guestSiteInputs(origin)
        return if (GuestBoardAuth.wired(fragment)) GuestBoardAuth.inputs(base, fullStack) else base
    }

    val contribution = GuestApplicationInputs("planka-postgres", ::site,
        GuestRoster("board", GuestSelection::disposableBoardRoster, ::roster))
}
