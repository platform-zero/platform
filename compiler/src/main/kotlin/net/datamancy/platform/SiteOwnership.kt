package net.datamancy.platform

import kotlinx.serialization.Serializable

@Serializable internal data class SiteRouteOwner(val host: String, val product: String, val process: String, val port: Int)
