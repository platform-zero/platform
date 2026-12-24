package net.datamancy.platform

import kotlinx.serialization.json.*

/** Only the immutable fresh-site HUB policy selects these alternate templates. */
internal object GuestHubRoster {
    val database = GuestDatabaseRequest("jupyterhub", setOf("hub-controller")) { _ ->
        add("jupyterhub-hub.env", JupyterHubRuntime.controllerEnvironment().trimEnd('\n') + "\nP0_HUB_DB_URL=$url\n")
        replace("jupyterhub-hub-config.py", "'sqlite:////state/hub.sqlite'", "os.environ.pop('P0_HUB_DB_URL')")
    }

    const val clientId = "notebooks-hub"
    private const val ca = "identity-ca.pem"
    const val issuerNetwork = "hub-issuer"
    private const val secret = "{{p0:hex:oidc-notebooks-hub}}"
    fun oidc(f: GraphFragment?) = f?.product == "jupyterhub" && f.inputs.any { it.name == ca }
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, "https://notebooks.p0.home.arpa", secret, "/hub/p0-oidc/callback") +
        mapOf("defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    const val notebookUser = "notelab"
    const val notebookDenied = "notevisitor"

    fun project(raw: GraphFragment, mode: GuestAuthGraph.Mode, separateNotebook: Boolean = false): GraphFragment {
        require(raw.id == "private-jupyterhub" && raw.revision == 1 && raw.providers == listOf("caddy"))
        require(!separateNotebook || mode == GuestAuthGraph.Mode.sso)
        if (mode == GuestAuthGraph.Mode.direct) return raw
        val f = if (separateNotebook) notebookWorker(raw) else raw
        return f.copy(providers = f.providers + "keycloak", networks = f.networks + issuerNetwork,
            providerNetworks = f.providerNetworks + ("caddy" to (f.providerNetworks.getValue("caddy") + issuerNetwork)), inputs = f.inputs +
            FragmentInput(ca, "keycloak", FragmentInputPurpose.RUNTIME, listOf("hub-controller")),
            processes = f.processes.map { p -> if (p.id != "hub-controller") p else p.copy(
                networks = p.networks + issuerNetwork, files = p.files + RuntimeFile(ca,"/run/secrets/$ca")) }).validate()
    }
    private fun notebookWorker(f: GraphFragment): GraphFragment {
        val source = f.processes.single { it.id == "bob" }
        val volume = f.volumes.single { it.id == "bob" }
        val name = notebookUser
        fun rename(file: String) = file.replace("jupyterhub-bob-", "jupyterhub-$name-").replace("jupyterhub-bob.env", "jupyterhub-$name.env")
        val configured = f.inputs.filter { "bob" in it.consumers }.flatMap {
            if (it.consumers == listOf("bob")) {
                require(rename(it.name) != it.name)
                listOf(it.copy(name=rename(it.name), consumers=listOf(name)))
            } else emptyList()
        }
        val worker = source.copy(id=name, volumes=source.volumes.map { it.copy(volume=name) },
            environmentFile=rename(requireNotNull(source.environmentFile)),
            files=source.files.map { it.copy(file=rename(it.file)) },
            readiness=source.readiness.map { it.replace("https://bob:", "https://$name:") })
        fun phase(p: FragmentPhaseGraph): FragmentPhaseGraph = p.copy(processes=p.processes + name,
            dependencies=p.dependencies + (name to p.dependencies.getValue("bob")) +
                ("hub-controller" to (p.dependencies.getValue("hub-controller") + name)),
            processOverrides=p.processOverrides + listOfNotNull(p.processOverrides["bob"]?.let { name to it }))
        return f.copy(volumes=f.volumes + volume.copy(id=name), processes=f.processes + worker,
            inputs=f.inputs.map { if ("bob" in it.consumers && it.consumers.size > 1) it.copy(consumers=it.consumers + name) else it } + configured,
            install=phase(f.install), restore=phase(f.restore)).validate()
    }

    fun oidcInputs(files: Map<String,String>, separateNotebook: Boolean = false): Map<String,String> {
        val cfg = "jupyterhub-hub-config.py"
        val config = files.getValue(cfg)
        val raw = requireNotNull(javaClass.getResourceAsStream("/runtime/hub-oidc.py")).bufferedReader().use { it.readText() }
        val marker = "SEPARATE_NOTEBOOK = False"
        require(raw.split(marker).size == 2)
        val append = if (separateNotebook) raw.replace(marker,"SEPARATE_NOTEBOOK = True") else raw
        val configure = "    configure_people(c, settings)"
        val host = "'https://' + self.user.name + ':"
        require(config.split(configure).size == 2 &&
            config.split("'https://' + self.user.name + ':8444/'").size == 2 &&
            config.split("'https://' + self.user.name + ':8888'").size == 2)
        return files + (cfg to config.replace("def configure(c, settings):", "$append\n\ndef configure(c, settings):")
            .replace(configure,"    configure_oidc(c, settings, FixedContainerSpawner)")
            .replace(host, "'https://' + self.worker_hosts[self.user.name] + ':"))
    }

    // Public Hub username and fixed TLS-authenticated worker host are different
    // identifiers. The chosen empty worker is not allocated to any lab actor.
    const val operatorNotebook = "p0-notebook-owner"
    fun operatorTemplates(files: Map<String,String>): Map<String,String> {
        val cfg = "jupyterhub-hub-settings.json"
        val name = "jupyterhub-$notebookUser.env"
        val settings = Json.parseToJsonElement(files.getValue(cfg)).jsonObject
        val servers = settings.getValue("servers").jsonObject
        require(settings.keys == setOf("proxyToken", "passwords", "servers") &&
            settings.getValue("passwords").jsonObject.isEmpty() && servers.keys == setOf("alice", "bob", notebookUser))
        val assignment = servers.getValue(notebookUser).jsonObject
        require(assignment.keys == setOf("serverToken", "controlKey"))
        val binding = buildJsonObject {
            put("profile", "operator-one-notebook-v1")
            put("secret", secret)
            putJsonObject("subjects") { put(operatorNotebook, "{{p0:uuid:site-owner-sub}}") }
        }
        val worker = files.getValue(name)
        require(worker.lineSequence().count { it == "JUPYTERHUB_USER=$notebookUser" } == 1)
        // Leave intentionally private backend hostnames, tokens and certificate
        // names untouched while replacing only user-path and OAuth identifiers.
        val changed = worker.replace("JUPYTERHUB_USER=$notebookUser\n", "JUPYTERHUB_USER=$operatorNotebook\n")
            .replace("/users/$notebookUser/", "/users/$operatorNotebook/")
            .replace("/user/$notebookUser/", "/user/$operatorNotebook/")
            .replace("jupyterhub-user-$notebookUser", "jupyterhub-user-$operatorNotebook")
            .replace("servers!server=$notebookUser/", "servers!server=$operatorNotebook/")
            .replace("servers!user=$notebookUser\"", "servers!user=$operatorNotebook\"")
        return mapOf(cfg to JsonObject(settings + mapOf("servers" to buildJsonObject {
            put(operatorNotebook, assignment)
        }, "hubOidc" to binding)).toString(), name to changed)
    }

    fun oidcTemplates(delivery: Map<String,String>, files: Map<String,String>, separateNotebook: Boolean = false): Map<String,String> {
        val roles = listOf("alice","bob","outsider") + if (separateNotebook) listOf(notebookUser,notebookDenied) else emptyList()
        val servers = setOf("alice","bob") + listOfNotNull(notebookUser.takeIf { separateNotebook })
        val roster = roles.map { GuestRosterPrincipal("hub-$it", "hub$it", "hub-$it-issuer", "hub-$it-mailbox", null) }
        val cfg = "jupyterhub-hub-settings.json"
        val base = Json.parseToJsonElement(files.getValue(cfg)).jsonObject
        require(base.getValue("passwords").jsonObject.isEmpty() && base.getValue("servers").jsonObject.keys == servers)
        val settings = buildJsonObject {
            put("secret",secret)
            putJsonObject("subjects") { for (r in roles) put(r,"{{p0:uuid:hub-$r-sub}}") }
        }
        val alt = withConsoleVerification(guestRosterTemplates(delivery, clientId, roster))
        val realmKey = "identity-realm.json"
        val realm = Json.parseToJsonElement(alt.getValue(realmKey)).jsonObject
        val users = realm.getValue("users").jsonArray
        val alice = users.single { it.jsonObject["username"] == JsonPrimitive("{{p0:policy:hub-alice}}") }.jsonObject
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        require("clientRoles" !in alice)
        val consoleUsers = JsonArray(users.map { if (it == alice) JsonObject(alice + ("clientRoles" to self)) else it })
        return alt + mapOf(cfg to JsonObject(base + ("hubOidc" to settings)).toString(),
            realmKey to JsonObject(realm + ("users" to consoleUsers)).toString(), "caddy.json" to files.getValue("caddy.json"))
    }

    fun available(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        fs.any { it.id == "private-jupyterhub" && it.revision == 1 } &&
        fs.any { it.id == "private-caddy" && it.revision == 3 } &&
        fs.any { it.id == "private-keycloak-auth-gateway" && it.revision == 1 }

    fun directInputs(files: Map<String,String>): Map<String,String> {
        val settings = "jupyterhub-hub-settings.json"
        val cfg = "jupyterhub-hub-config.py"
        val base = Json.parseToJsonElement(files.getValue(settings)).jsonObject
        require(base.getValue("passwords").jsonObject.isEmpty() && base.getValue("servers").jsonObject.keys == setOf("alice","bob"))
        val people = buildJsonObject { for (r in listOf("alice","bob","outsider")) put(r, "{{p0:hex:hub-$r-native}}") }
        val configure = "    configure_people(c, settings)"
        val config = files.getValue(cfg); require(config.split(configure).size == 2)
        val native = """
            class NativeRosterAuthenticator(Authenticator):
                async def authenticate(self, handler, data):
                    user, password = data.get('username'), data.get('password')
                    if isinstance(user, str) and isinstance(password, str) and re.fullmatch('[a-f0-9]{64}', password):
                        expected = self.people.get(user)
                        if expected and hmac.compare_digest(password, expected):
                            return user
                    return None

            def configure_native(c, settings):
                people = settings['passwords']
                if set(people) != {'alice','bob','outsider'} or set(settings['servers']) != {'alice','bob'} or not all(re.fullmatch('[a-f0-9]{64}', p) for p in people.values()) or len(set(people.values())) != 3:
                    raise ValueError('Invalid commissioned Hub native roster')
                NativeRosterAuthenticator.people = people
                c.JupyterHub.authenticator_class = NativeRosterAuthenticator
                c.Authenticator.allowed_users = set(people)
                c.ConfigurableHTTPProxy.command = ['configurable-http-proxy', '--change-origin']
                c.JupyterHub.redirect_to_server = False
                c.JupyterHub.default_url = '/hub/home'
                c.Spawner.options_form = '<p>Start your assigned notebook server.</p>'
        """.trimIndent()
        return files + mapOf(settings to JsonObject(base + ("passwords" to people)).toString(),
            cfg to config.replace("def configure(c, settings):", "$native\n\ndef configure(c, settings):").replace(configure, "    configure_native(c, settings)"))
    }

    fun templates(delivery: Map<String,String>, files: Map<String,String>): Map<String,String> {
        val roles = listOf("alice", "bob", "outsider")
        val roster = roles.map { GuestRosterPrincipal("hub-$it", "hub$it", "hub-$it-issuer", "hub-$it-mailbox", "/notebooks-web") }
        val base = Json.parseToJsonElement(files.getValue("jupyterhub-hub-settings.json")).jsonObject
        require(base.keys == setOf("proxyToken", "passwords", "servers") && base.getValue("passwords").jsonObject.isEmpty() &&
            base.getValue("servers").jsonObject.keys == setOf("alice", "bob"))
        val people = buildJsonObject { for (r in roles) putJsonObject(r) {
            put("sub", "{{p0:uuid:hub-$r-sub}}"); put("password", "{{p0:hex:hub-$r-native}}")
        } }
        return guestRosterTemplates(delivery, "p0v3-edge", roster, "notebooks-web") + mapOf(
            "jupyterhub-hub-settings.json" to JsonObject(base + mapOf("hubPeople" to people, "edgeProof" to JsonPrimitive("{{p0:hex:hub-roster-edge-proof}}"))).toString(),
            "caddy.json" to GuestIngressInputs.hubRoster(files.getValue("caddy.json")))
    }
}
