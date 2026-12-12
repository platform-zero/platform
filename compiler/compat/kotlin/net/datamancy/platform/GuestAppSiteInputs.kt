package net.datamancy.platform

/** Secret-free templates for selected guest applications. Site materialization owns all secrets and PKI. */
internal object GuestAppSiteInputs {
    private const val zone = "p0.home.arpa"
    private val slot = Regex("[a-z][a-z0-9]*(?:-[a-z0-9]+)*")

    private fun hex(name: String): String {
        require(slot.matches(name))
        return "{{p0:hex:$name}}"
    }

    fun forSelection(fragments: List<GraphFragment>, hubDirect: Boolean = false, fullStack: Boolean = false): Map<String, String> = buildMap {
        for (fragment in fragments.sortedBy { it.product }) {
            val files = when (fragment.product to fragment.revision) {
                "huly" to 1 -> HulyRuntime.guestSiteInputs("https://work.$zone", ::hex)
                "jupyterhub" to 1 -> JupyterHubRuntime.guestSiteInputs("notebooks.$zone", fullStack, ::hex).let {
                    when {
                        GuestHubRoster.oidc(fragment) -> GuestHubRoster.oidcInputs(it, fullStack)
                        hubDirect -> GuestHubRoster.directInputs(it)
                        else -> it
                    }
                }
                "jupyter-notebook" to 1 -> mapOf("jupyter-notebook-notebook.env" to
                    NotebookRuntime.notebookEnvironment(hex("jupyter-notebook-token")))
                "seafile" to 2 -> SeafileRuntime.guestSiteInputs("files.$zone", "office.$zone", ::hex).let {
                    if (GuestFilesAuth.wired(fragment)) GuestFilesAuth.inputs(it, fullStack) else it
                }
                "onlyoffice" to 1 -> OfficeRuntime.guestSiteInputs("files.$zone", ::hex)
                else -> continue
            }
            val owned = fragment.inputs.filter { it.owner == fragment.product }.map { it.name }.toSet()
            val ref = "v3/${fragment.product}/r${fragment.revision}"
            val sourced = GuestReleaseInputs.forFragment(ref, fragment).keys +
                GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
            for ((name, text) in files.toSortedMap()) {
                if (name !in owned || name in sourced) continue
                check(!name.endsWith(".pem")) { "PEM is not a guest application template: $name" }
                check(put(name, text) == null) { "Duplicate guest application template: $name" }
            }
        }
    }
}
