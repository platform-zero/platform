package net.datamancy.platform

/** A token-authenticated personal notebook container, not a substitute for isolated multi-user Hub spawning. */
internal object NotebookRuntime {

    fun notebookEnvironment(token: String): String = "HOME=/home/jovyan\nP0V3_NOTEBOOK_TOKEN=$token\n"

    fun serverConfig(): String = """
        import os
        c = get_config()
        c.ServerApp.ip = "0.0.0.0"
        c.ServerApp.port = 8888
        c.ServerApp.port_retries = 0
        c.ServerApp.root_dir = "/home/jovyan/work"
        c.ServerApp.open_browser = False
        c.ServerApp.allow_remote_access = True
        c.ServerApp.allow_unauthenticated_access = False
        c.ServerApp.allow_origin = ""
        c.ServerApp.disable_check_xsrf = False
        c.ServerApp.trust_xheaders = False
        c.ServerApp.terminals_enabled = False
        c.ServerApp.log_level = "WARN"
        c.IdentityProvider.token = os.environ["P0V3_NOTEBOOK_TOKEN"]
        c.LabApp.extension_manager = "readonly"
    """.trimIndent() + "\n"
}
