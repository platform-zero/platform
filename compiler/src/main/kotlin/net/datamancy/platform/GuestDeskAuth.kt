package net.datamancy.platform

import kotlinx.serialization.json.*

/** SSO-only Desk backend and dedicated egress to the private issuer through Caddy. */
internal object GuestDeskAuth {
    const val net = "erp-oidc"
    const val clientId = "erp-desk"
    private const val ca = "identity-ca.pem"
    private const val secret = "{{p0:hex:oidc-erp-desk}}"
    const val origin = "https://erp.${GuestIdentitySiteInputs.ZONE}"
    const val callback = "/api/method/frappe.integrations.p0_desk.finish"
    fun client() = JsonObject(IdentityRuntime.browserClient(clientId, origin, secret, callback) + mapOf(
        "defaultClientScopes" to JsonArray(emptyList()), "optionalClientScopes" to JsonArray(emptyList())))
    fun wired(f: GraphFragment?) = f?.product == "erpnext" && f.inputs.any { it.name == "erp-oidc.json" }
    fun config() = buildJsonObject { put("clientSecret",secret); put("flowKey","{{p0:hex:erp-flow-key}}") }.toString() + "\n"
    fun project(f: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(f.id == "private-erpnext" && f.revision == 1)
        if (mode == GuestAuthGraph.Mode.direct) return f
        val backend = f.processes.single { it.id == "backend" }
        val app = "/home/frappe/frappe-bench/apps/frappe/frappe"
        val mounts = listOf(RuntimeFile(ca,"/run/secrets/$ca"),RuntimeFile("erp-oidc.json","/run/secrets/erp-oidc.json"),
            RuntimeFile("desk-oidc.py","$app/integrations/p0_desk.py"),RuntimeFile("desk-login.html","$app/www/login.html"))
        return f.copy(providers = f.providers + "keycloak", networks = f.networks + net,
            providerNetworks = f.providerNetworks + ("caddy" to (f.providerNetworks.getValue("caddy") + net)),
            inputs = f.inputs + mounts.map { FragmentInput(it.file,if (it.file == ca) "keycloak" else f.product,
                FragmentInputPurpose.RUNTIME,listOf(backend.id)) },
            templates = f.templates + listOf("desk-oidc.py","desk-login.html").map { FragmentTemplateSpec(it,it,FragmentTemplateFormat.LITERAL,emptyMap()) },
            processes = f.processes.map { if (it != backend) it else it.copy(files = it.files + mounts, networks = it.networks + net) }).validate()
    }
}
