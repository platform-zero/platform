package net.datamancy.platform

/** Audited, site-independent inputs for the federation fragments selected by p0-canonical-full. */
internal object GuestStaticFederation {
    fun inputs(owner: String, revision: Int): Map<String, String> = when (owner to revision) {
        "element" to 2 -> mapOf("element-nginx.conf" to MatrixRuntime.canonicalNginxConfig())
        "jupyter-notebook" to 1 -> mapOf("jupyter-notebook-server.py" to NotebookRuntime.serverConfig())
        "jupyterhub" to 1 -> mapOf(
            "jupyterhub-hub.env" to JupyterHubRuntime.controllerEnvironment(),
            // CHP verifies each worker using its private Host; the browser's Origin is the public notebook site.
            // Permit that one exact origin on the guest workers only. Authentication and XSRF checks remain enabled.
            "jupyterhub-notebook.py" to JupyterHubRuntime.workerNotebookConfig() +
                "c.ServerApp.allow_origin = \"https://notebooks.p0.home.arpa\"\n",
            "jupyterhub-web.env" to JupyterHubRuntime.webEnvironment(),
        )
        "livekit" to 1 -> mapOf("rtc-nginx.conf" to LiveKitRuntime.canonicalNginxConfig())
        "mailserver" to 1 -> mapOf(
            "mail-store.json" to MailRuntime.storeConfig(),
            "mail.env" to MailRuntime.runtimeEnvironment(),
        )
        "mastodon" to 5 -> mapOf("mastodon-redis-bridge.py" to MastodonRedisBridgeSource.bridgeSource())
        "matrix-authentication-service" to 3 -> mapOf("mas-runtime.env" to MatrixIdentityRuntime.canonicalEnvironment())
        "sogo" to 2 -> mapOf("sogo-web.env" to SogoRuntime.webEnvironment())
        "synapse" to 1 -> mapOf("synapse-logging.yaml" to SynapseRuntime.loggingConfig())
        else -> emptyMap()
    }
}
