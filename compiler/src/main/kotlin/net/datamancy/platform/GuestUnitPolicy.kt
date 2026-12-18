package net.datamancy.platform

/** Requests refer to an existing process and link; they never add an attachment. */
internal data class GuestUnitRequest(
    val proxy: ProxyLink? = null,
    val interfaces: Map<String, String> = emptyMap(),
    val restartStatus: Int? = null,
)

internal data class ProxyLink(val network: String, val proxy: String, val subnet: String, val address: String)

internal class GuestUnitPolicy(processes: List<RuntimeProcess>, requests: Map<String, GuestUnitRequest>) {
    private val links = mutableMapOf<String, ProxyLink>()
    private val units = requests.toMap()

    init {
        val byId = processes.associateBy { it.id }
        require(byId.size == processes.size)
        for ((id, request) in units) {
            val process = requireNotNull(byId[id])
            request.restartStatus?.let { require(!process.oneShot && it in 1..255) }
            require(process.networks.containsAll(request.interfaces.keys))
            require(request.interfaces.values.toSet().size == request.interfaces.size)
            require(request.interfaces.values.all { it.matches(Regex("[a-z][a-z0-9]{0,14}")) })
            request.proxy?.let { link ->
                require(!process.oneShot && id != link.proxy && byId[link.proxy]?.oneShot == false)
                require(processes.filter { link.network in it.networks }.map { it.id }.toSet() == setOf(id, link.proxy))
                require(links.put(link.network, link) == null)
                // Reserve a private /29 for a two-party link, with the last host assigned to the proxy.
                val prefix = link.subnet.substringBeforeLast('.')
                require(prefix.matches(Regex("172\\.(1[6-9]|2[0-9]|3[01])\\.(0|[1-9][0-9]{0,2})")) &&
                    prefix.substringAfterLast('.').toInt() <= 255 && link.subnet == "$prefix.0/29" && link.address == "$prefix.6")
            }
        }
        require(links.values.map { it.subnet }.distinct().size == links.size)
    }

    fun subnet(network: String) = links[network]?.subnet
    fun addresses(id: String) = links.filterValues { it.proxy == id }.mapValues { it.value.address }
    fun interfaces(id: String) = units[id]?.interfaces.orEmpty()
    fun restartStatus(id: String) = units[id]?.restartStatus
}
