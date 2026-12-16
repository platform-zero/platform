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
    private const val profile = "jellyfin-full-case-profile"
    private val casts = listOf("web", "phone")
    private val members = casts.flatMap { cast -> listOf("$cast-viewer", "$cast-visitor") }
    private const val app = "jellyfin"
    private val slot = "{{p0:hex:oidc-$clientId}}"
    fun wired(f: GraphFragment?) = f?.id == "private-jellyfin" && f.inputs.any { it.name == subjects }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, slot, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))

    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode, separateCases: Boolean = false): GraphFragment {
        require(!separateCases || mode == GuestAuthGraph.Mode.sso)
        require(f.id == "private-jellyfin" && f.revision == 1 && f.providers == listOf("caddy"))
        if (mode == GuestAuthGraph.Mode.direct) return f
        val init = f.processes.single { it.id == initId }
        require(init.oneShot && init.entrypoint == "/bin/sh" && init.command.size == 2 && init.command.first() == "-ec")
        val plugin = "/config/plugins/P0Media_1.0.0.0"
        val tone = init.command.last()
        require(tone.contains("exec /usr/lib/jellyfin-ffmpeg/ffmpeg"))
        val seed = "exec /jellyfin/jellyfin --mode SeedSystem --datadir /config --configdir /config/config --cachedir /cache --logdir /config/log --ffmpeg /usr/lib/jellyfin-ffmpeg/ffmpeg"
        val clips = if (!separateCases) "" else casts.mapIndexed { i, cast ->
            val file = "'/media/$cast-clips/Field Clock.mp4'"
            "mkdir -m 700 /media/$cast-clips && /usr/lib/jellyfin-ffmpeg/ffmpeg -nostdin -v error -n " +
                "-f lavfi -i color=c=red:size=320x180:rate=10:duration=420 " +
                "-f lavfi -i sine=frequency=${440 + 110 * i}:duration=420 " +
                "-vf \"drawbox=w=iw:h=ih:color=blue:t=fill:enable='between(t,90,255)'\" " +
                "-c:v libx264 -preset ultrafast -g 10 -pix_fmt yuv420p -c:a aac -movflags +faststart $file && "
        }.joinToString("")
        val runtimeFiles = listOf(secret, subjects, ca) + listOfNotNull(profile.takeIf { separateCases })
        val bootstrap = tone.replace("exec /usr/lib/jellyfin-ffmpeg/ffmpeg", "/usr/lib/jellyfin-ffmpeg/ffmpeg") + " && $clips$seed"
        val nativeOnly = tone.substringBefore("exec /usr/lib/jellyfin-ffmpeg/ffmpeg") + seed
        val installPlugin = "mkdir -p /config/plugins && test ! -e $plugin && cp -r /opt/p0/jellyfin/P0Media_1.0.0.0 $plugin && "
        val selectedBootstrap = if (!separateCases) installPlugin + bootstrap else
            "p0mode=\$(cat /run/secrets/$profile) && p0bytes=\$(wc -c < /run/secrets/$profile) && " +
            "case \"\$p0mode\" in " +
            "media-full-v1.0) test \"\$p0bytes\" -eq 16 && $installPlugin$bootstrap;; " +
            "media-owner-v1.0) test \"\$p0bytes\" -eq 17 && $installPlugin$nativeOnly;; *) exit 1;; esac"
        return f.copy(providers = f.providers + "keycloak", inputs = f.inputs + listOf(
            FragmentInput(secret, app, FragmentInputPurpose.RUNTIME, listOf(app)),
            FragmentInput(subjects, app, FragmentInputPurpose.RUNTIME, listOf(app)),
            FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, listOf(app))) +
            listOfNotNull(FragmentInput(profile, app, FragmentInputPurpose.RUNTIME, listOf(app, initId)).takeIf { separateCases }),
            processes = f.processes.map { p -> when (p.id) {
                initId -> p.copy(memoryMiB = 2048, volumes = p.volumes + f.processes.single { it.id == app }.volumes.single { it.target == "/cache" },
                    files = p.files + listOfNotNull(RuntimeFile(profile, "/run/secrets/$profile").takeIf { separateCases }),
                    command = listOf("-ec", selectedBootstrap))
                app -> p.copy(files = p.files + runtimeFiles.map { RuntimeFile(it, "/run/secrets/$it") })
                else -> error("Unexpected media process")
            } }).validate()
    }

    private fun subjectFile(disposable: Boolean, separateCases: Boolean = false) = buildJsonObject {
        put("owner", GuestIdentitySiteInputs.OWNER_SUBJECT)
        if (disposable) for (role in if (separateCases) members else listOf("viewer","visitor")) put(role, "{{p0:uuid:media-$role-sub}}")
    }.toString() + "\n"

    fun inputs(source: Map<String,String>, separateCases: Boolean = false): Map<String,String> {
        val xml = "jellyfin-system.xml"
        val raw = source.getValue(xml)
        val before = "<IsStartupWizardCompleted>false</IsStartupWizardCompleted>"
        require(raw.split(before).size == 2)
        return source + mapOf(xml to raw.replace(before, "<IsStartupWizardCompleted>true</IsStartupWizardCompleted><EnableRemoteAccess>false</EnableRemoteAccess><EnableUPnP>false</EnableUPnP>"),
            subjects to subjectFile(false), secret to "$slot\n") +
            (if (separateCases) mapOf(profile to "media-full-v1.0\n") else emptyMap())
    }

    fun operatorBootstrap(base: Map<String,String>): Map<String,String> {
        require(base.getValue(profile) == "media-full-v1.0\n" && base.getValue(subjects) == subjectFile(false))
        return mapOf(profile to "media-owner-v1.0\n")
    }

    fun roster(delivery: Map<String,String>, separateCases: Boolean = false): Map<String,String> {
        val roles = if (separateCases) members + casts.map { "$it-excluded" } else listOf("viewer", "visitor", "excluded")
        val people = roles.map { role -> val field = "media-$role"
            GuestRosterPrincipal(field, field.replace("-", ""), "$field-issuer", "$field-mailbox", null) }
        val base = withConsoleVerification(guestRosterTemplates(delivery, clientId, people))
        val key = "identity-realm.json"
        val realm = Json.parseToJsonElement(base.getValue(key)).jsonObject
        val consoleRoles = if (separateCases) listOf("web-viewer", "web-excluded") else roles
        val names = consoleRoles.map { JsonPrimitive("{{p0:policy:media-$it}}") }.toSet()
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        val users = realm.getValue("users").jsonArray
        require(users.count { it.jsonObject["username"] in names } == names.size)
        return base + mapOf(key to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] !in names) u else {
                require("clientRoles" !in u.jsonObject); JsonObject(u.jsonObject + ("clientRoles" to self))
            }
        }))).toString(), subjects to subjectFile(true, separateCases))
    }
}
