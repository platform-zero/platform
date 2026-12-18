package net.datamancy.platform

import java.net.URI
import kotlinx.serialization.json.*

/** Ordering is part of the deployed realm and Caddy unit, not registration order. */
internal data class GuestRealmClient(
    val id: String,
    val order: Int,
    val wired: (GraphFragment?) -> Boolean,
    val render: () -> JsonObject,
    val webLink: String? = null,
    val aliasOrder: Int = order,
)

internal class GuestRealm(bindings: List<GuestApplication>) {
    companion object {
        /** Check application callbacks before the issuer adds its own built-in account clients. */
        fun checkCallbacks(clients: JsonArray) {
            val callbacks = mutableSetOf<URI>()
            for (client in clients) for (redirect in client.jsonObject.getValue("redirectUris").jsonArray) {
                val value = redirect.jsonPrimitive.content
                val uri = URI.create(value)
                require(uri.scheme == "https" && uri.host?.endsWith(".${GuestIdentitySiteInputs.ZONE}") == true &&
                    uri.port == -1 && uri.userInfo == null && uri.fragment == null && uri.query == null &&
                    uri.rawPath == uri.path && uri.path.startsWith('/') && '*' !in value && uri.normalize() == uri &&
                    callbacks.add(uri)) { "Invalid or conflicting guest realm callback" }
            }
        }
    }

    private val clients = bindings.mapNotNull { app -> app.client?.let { app.ref to it } }.sortedBy { it.second.order }
    private val byId = clients.associate { it.second.id to it.second }

    init {
        require(clients.size == byId.size && clients.distinctBy { it.second.order }.size == clients.size)
        val links = clients.mapNotNull { it.second.takeIf { c -> c.webLink != null } }
        require(links.distinctBy { it.webLink }.size == links.size && links.distinctBy { it.aliasOrder }.size == links.size)
    }

    fun selected(products: Map<String, GraphFragment>) = clients.mapNotNull { (ref, client) ->
        val f = products[ref.split('/')[1]] ?: return@mapNotNull null
        if (!client.wired(f)) return@mapNotNull null
        require(ref.endsWith("/r${f.revision}")) { "Wrong realm client revision for $ref" }
        client
    }

    fun render(id: String): JsonObject = (byId[id] ?: error("Unsupported guest realm client: $id")).render().also {
        require(it.getValue("clientId").jsonPrimitive.content == id) { "Realm client identity changed: $id" }
    }
}
