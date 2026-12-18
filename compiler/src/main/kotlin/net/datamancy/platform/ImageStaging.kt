package net.datamancy.platform

import kotlinx.serialization.Serializable

@Serializable data class AcquiredImage(val product: String, val source: String, val reference: String,
    val pinnedImage: String, val imageId: String, val repoDigests: List<String>,
    val selectedManifestDigest: String, val architecture: String, val os: String)
@Serializable data class AcquiredInventory(val schemaVersion: Int, val status: String, val images: List<AcquiredImage>)
