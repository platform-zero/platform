package net.datamancy.platform

import kotlinx.serialization.json.*

internal object GuestMediaAuth {
    const val clientId = "jellyfin-quick-connect"
    const val origin = "https://jellyfin.${GuestIdentitySiteInputs.ZONE}"
    const val callback = "/p0/media/callback"
    const val subjects = "jellyfin-oidc-subjects.json"
    private const val secret = "jellyfin-oidc-secret"
    private const val ca = "identity-ca.pem"
    private const val initId = "jellyfin-media-init"
    private const val app = "jellyfin"
    private val slot = "{{p0:hex:oidc-$clientId}}"
    fun wired(f: GraphFragment?) = f?.id == "private-jellyfin" && f.inputs.any { it.name == subjects }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, slot, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))

    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-jellyfin" && f.revision == 1 && f.providers == listOf("caddy"))
        if (mode == GuestAuthGraph.Mode.direct) return f
        val init = f.processes.single { it.id == initId }
        require(init.oneShot && init.entrypoint == "/bin/sh" && init.command.size == 2 && init.command.first() == "-ec")
        val plugin = "/config/plugins/P0Media_1.0.0.0"
        val tone = init.command.last()
        require(tone.contains("exec /usr/lib/jellyfin-ffmpeg/ffmpeg"))
        val seed = "exec /jellyfin/jellyfin --mode SeedSystem --datadir /config --configdir /config/config --cachedir /cache --logdir /config/log --ffmpeg /usr/lib/jellyfin-ffmpeg/ffmpeg"
        return f.copy(providers = f.providers + "keycloak", inputs = f.inputs + listOf(
            FragmentInput(secret, app, FragmentInputPurpose.RUNTIME, listOf(app)),
            FragmentInput(subjects, app, FragmentInputPurpose.RUNTIME, listOf(app)),
            FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, listOf(app))),
            processes = f.processes.map { p -> when (p.id) {
                initId -> p.copy(memoryMiB = 2048, volumes = p.volumes + f.processes.single { it.id == app }.volumes.single { it.target == "/cache" },
                    command = listOf("-ec", "mkdir -p /config/plugins && test ! -e $plugin && cp -r /opt/p0/jellyfin/P0Media_1.0.0.0 $plugin && " +
                        tone.replace("exec /usr/lib/jellyfin-ffmpeg/ffmpeg", "/usr/lib/jellyfin-ffmpeg/ffmpeg") + " && $seed"))
                app -> p.copy(files = p.files + listOf(secret, subjects, ca).map { RuntimeFile(it, "/run/secrets/$it") })
                else -> error("Unexpected media process")
            } }).validate()
    }

    private fun subjectFile(disposable: Boolean) = buildJsonObject {
        put("owner", GuestIdentitySiteInputs.OWNER_SUBJECT)
        if (disposable) for (role in listOf("viewer","visitor")) put(role, "{{p0:uuid:media-$role-sub}}")
    }.toString() + "\n"

    fun inputs(source: Map<String,String>): Map<String,String> {
        val xml = "jellyfin-system.xml"
        val raw = source.getValue(xml)
        val before = "<IsStartupWizardCompleted>false</IsStartupWizardCompleted>"
        require(raw.split(before).size == 2)
        return source + mapOf(xml to raw.replace(before, "<IsStartupWizardCompleted>true</IsStartupWizardCompleted><EnableRemoteAccess>false</EnableRemoteAccess><EnableUPnP>false</EnableUPnP>"),
            subjects to subjectFile(false), secret to "$slot\n")
    }

    fun roster(delivery: Map<String,String>): Map<String,String> {
        val roles = listOf("viewer", "visitor", "excluded")
        val people = roles.map { role -> val field = "media-$role"
            GuestRosterPrincipal(field, "media$role", "$field-issuer", "$field-mailbox", null) }
        val base = withConsoleVerification(guestRosterTemplates(delivery, clientId, people))
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val names = roles.map { JsonPrimitive("{{p0:policy:media-$it}}") }.toSet()
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val users = realm.getValue("users").jsonArray
        require(users.count { it.jsonObject["username"] in names } == names.size)
        return base + mapOf(key to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] !in names) u else {
                require("clientRoles" !in u.jsonObject); JsonObject(u.jsonObject + ("clientRoles" to self))
            }
        }))).toString(), subjects to subjectFile(true))
    }
}
