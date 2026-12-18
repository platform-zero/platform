package net.datamancy.platform

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** Bounded native Hub spawning into separately confined, preallocated notebook containers. */
internal object JupyterHubRuntime {
    private val users = listOf("alice", "bob")
    private fun resource(name: String) = requireNotNull(javaClass.getResourceAsStream("/runtime/$name")).bufferedReader().use { it.readText() }

    fun controllerEnvironment(): String =
        "HOME=/tmp\nSSL_CERT_FILE=/run/secrets/trust.pem\nNODE_EXTRA_CA_CERTS=/run/secrets/trust.pem\n"

    fun webEnvironment(): String = "HOME=/tmp\nXDG_DATA_HOME=/tmp/data\nXDG_CONFIG_HOME=/tmp/config\n"

    fun workerNotebookConfig(): String = """
        c = get_config()
        c.ServerApp.ip = "0.0.0.0"
        c.ServerApp.port = 8888
        c.ServerApp.port_retries = 0
        c.ServerApp.root_dir = "/home/jovyan/work"
        c.ServerApp.open_browser = False
        c.ServerApp.certfile = "/run/secrets/web.pem"
        c.ServerApp.keyfile = "/run/secrets/web-key.pem"
        c.ServerApp.allow_unauthenticated_access = False
        c.ServerApp.disable_check_xsrf = False
        c.ServerApp.terminals_enabled = False
        c.ServerApp.log_level = "WARN"
        c.LabApp.extension_manager = "readonly"
    """.trimIndent() + "\n"

    private fun settings(proxyToken: String, tokens: Map<String, String>, keys: Map<String, String>,
        passwords: Map<String, String>): String = buildJsonObject {
        put("proxyToken", proxyToken)
        put("passwords", buildJsonObject { passwords.forEach { (user, password) -> put(user, password) } })
        put("servers", buildJsonObject { tokens.keys.forEach { user -> put(user, buildJsonObject {
            put("serverToken", tokens.getValue(user)); put("controlKey", keys.getValue(user))
        }) } })
    }.toString() + "\n"

    private fun workerEnvironment(user: String, token: String): String = """
                HOME=/home/jovyan
                SSL_CERT_FILE=/run/secrets/trust.pem
                REQUESTS_CA_BUNDLE=/run/secrets/trust.pem
                JUPYTERHUB_API_TOKEN=$token
                JUPYTERHUB_API_URL=https://hub:8443/hub/api
                JUPYTERHUB_ACTIVITY_URL=https://hub:8443/hub/api/users/$user/activity
                JUPYTERHUB_BASE_URL=/
                JUPYTERHUB_SERVICE_PREFIX=/user/$user/
                JUPYTERHUB_SERVICE_URL=https://$user:8888
                JUPYTERHUB_USER=$user
                JUPYTERHUB_SERVER_NAME=
                JUPYTERHUB_CLIENT_ID=jupyterhub-user-$user
                JUPYTERHUB_OAUTH_CALLBACK_URL=https://$user.hub:8443/user/$user/oauth_callback
                JUPYTERHUB_HOST=https://hub:8443
                JUPYTERHUB_PUBLIC_URL=https://$user.hub:8443/user/$user/
                JUPYTERHUB_PUBLIC_HUB_URL=https://hub:8443/hub/
                JUPYTERHUB_OAUTH_ACCESS_SCOPES=["access:servers!server=$user/","access:servers!user=$user"]
                JUPYTERHUB_OAUTH_CLIENT_ALLOWED_SCOPES=[]
                JUPYTERHUB_COOKIE_HOST_PREFIX_ENABLED=1
                JUPYTERHUB_ROOT_DIR=/home/jovyan/work
                JUPYTERHUB_DEFAULT_URL=/lab
                JUPYTERHUB_DISABLE_USER_CONFIG=1
            """.trimIndent() + "\n"

    private fun hubCaddyfile(): String = """
            {
              admin off
              auto_https off
              servers {
                strict_sni_host on
              }
            }
            :8080 {
              respond /healthz "ready" 200
            }
            https://hub:8443 {
              tls /run/secrets/web.pem /run/secrets/web-key.pem
              @foreignOrigin {
                header Origin *
                not header Origin https://hub:8443
              }
              respond @foreignOrigin "Forbidden" 403
              @notebooks path /user /user/*
              respond @notebooks "Use the isolated notebook origin" 403
              reverse_proxy controller:8081
            }
        """.trimIndent() + "\n"

    fun guestSiteInputs(notebooks: String, separateNotebook: Boolean = false, hex: (String) -> String): Map<String, String> {
        val workers = users + listOfNotNull(GuestHubRoster.notebookUser.takeIf { separateNotebook })
        val tokens = workers.associateWith { hex("jupyterhub-$it-server") }
        val keys = workers.associateWith { hex("jupyterhub-$it-control") }
        val source = resource("hub-config.py")
        val fixtureAuth = "class FixtureAuthenticator(Authenticator):"
        val spawner = "class FixedContainerSpawner(Spawner):"
        val proxyConfig = "    c.ConfigurableHTTPProxy.auth_token = settings['proxyToken']"
        require(fixtureAuth in source && spawner in source.substringAfter(fixtureAuth) && source.split(proxyConfig).size == 2)
        val config = "\"\"\"Native Hub with fixed worker endpoints and closed human authentication.\"\"\"\n" +
            source.substringAfter('\n').substringBefore(fixtureAuth).replace("import hmac\n", "") +
            "class ClosedAuthenticator(Authenticator):\n    async def authenticate(self, handler, data):\n        return None\n\n\n" +
            resource("hub-roster-auth.py") + "\n\n" + spawner + source.substringAfter(spawner)
                .replace(proxyConfig, "    configure_people(c, settings)\n$proxyConfig")
        return buildMap {
            put("jupyterhub-hub-config.py", canonicalHubConfig(config, notebooks)
                .replace("    FixtureAuthenticator.identities = settings['passwords']\n", "")
                .replace("= FixtureAuthenticator", "= ClosedAuthenticator")
                .replace("c.Authenticator.allowed_users = set(settings['passwords'])",
                    "c.Authenticator.allowed_users = set()\n    c.Authenticator.allow_all = False\n    c.Authenticator.allow_existing_users = False"))
            put("jupyterhub-hub-settings.json", settings(hex("jupyterhub-proxy"), tokens, keys, emptyMap()))
            put("jupyterhub-hub-agent.py", resource("hub-agent.py")
                .replace("socket.gethostbyname('controller')", "socket.gethostbyname('hub-controller')"))
            put("jupyterhub-caddyfile", canonicalCaddyfile(hubCaddyfile(), notebooks))
            for (worker in workers) {
                put("jupyterhub-$worker-control", keys.getValue(worker) + "\n")
                put("jupyterhub-$worker.env", canonicalWorkerEnvironment(workerEnvironment(worker, tokens.getValue(worker)), notebooks, workers)
                    .replace("JUPYTERHUB_HOST=https://hub:8443\n", "JUPYTERHUB_HOST=https://$notebooks\n"))
            }
        }
    }

    private fun canonicalCaddyfile(content: String, notebooks: String) = content
        .replace(Regex("(?m)^\\s*@notebooks path /user /user/\\*\\n\\s*respond @notebooks \\\"Use the isolated notebook origin\\\" 403\\n"), "")
        .replace("reverse_proxy controller:8081", "reverse_proxy hub-controller:8000 {\n" +
            "                header_up Host $notebooks\n" +
            "                header_up X-Forwarded-Host $notebooks\n" +
            "                header_up X-Forwarded-Proto https\n" +
            "              }")
        .replace("not header Origin https://hub:8443", "not header Origin https://$notebooks")

    private fun canonicalHubConfig(content: String, notebooks: String) = content
        .replace("c.JupyterHub.public_url = 'https://hub:8443/'", "c.JupyterHub.public_url = 'https://$notebooks/'")
        .replace("c.JupyterHub.subdomain_host = 'https://hub:8443'", "c.JupyterHub.subdomain_host = ''")

    private fun canonicalWorkerEnvironment(content: String, notebooks: String, workers: List<String> = users) = workers.fold(content) { env, worker ->
        // Native JupyterHub registers a relative callback when subdomains are off;
        // the OAuth validator compares redirect_uri to that value exactly.
        env.replace("JUPYTERHUB_OAUTH_CALLBACK_URL=https://$worker.hub:8443/user/$worker/oauth_callback\n",
            "JUPYTERHUB_OAUTH_CALLBACK_URL=/user/$worker/oauth_callback\n")
            .replace("https://$worker.hub:8443/", "https://$notebooks/")
    }.replace("JUPYTERHUB_PUBLIC_HUB_URL=https://hub:8443/hub/", "JUPYTERHUB_PUBLIC_HUB_URL=https://$notebooks/hub/")

}
