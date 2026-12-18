package net.datamancy.platform

import kotlinx.serialization.json.*

/** New, unadmitted source projection only. No HTTP, storage, issuance or actuation. */
internal object NativeBaoCandidate {
    const val RECIPE = "private-native-bao-v1"
    const val ORIGIN = "https://bao:8200"
    const val ISSUER = "https://auth.datamancy.net/realms/p0v3"
    const val UI = "$ORIGIN/ui/"
    const val HUMAN_MOUNT = "keykeeper-oidc"
    const val HUMAN_ROLE = "team-example"
    const val HUMAN_CLIENT = "keykeeper-bao-human"
    const val HUMAN_POLICY = "keykeeper-example-human"
    const val HUMAN_GROUP = "keepers-example"
    const val GROUP_CLAIM = "keykeeper_groups"
    const val UI_CALLBACK = "$UI" + "vault/auth/$HUMAN_MOUNT/oidc/callback"
    const val CLI_CALLBACK = "http://127.0.0.1:8250/oidc/callback"
    const val MACHINE_MOUNT = "keykeeper-jwt"
    const val MACHINE_ROLE = "automation-example"
    const val MACHINE_CLIENT = "keykeeper-bao-automation-example"
    const val MACHINE_POLICY = "keykeeper-example-machine"
    const val KV = "keykeeper-team-example"
    const val HUMAN_PATH = "demos/sample"
    const val MACHINE_PATH = "automation/example"
    const val LEGACY_ARTIFACT = "keykeeper-adapted"
    const val LEGACY_FRAGMENT = "private-keykeeper-bao-oidc"

    fun manifest(reviewedR10: CanonicalSharedManifest): CanonicalSharedManifest {
        require(reviewedR10.revision == 10 && reviewedR10.fragments.count { it.id == LEGACY_FRAGMENT } == 1)
        val old = requireNotNull(reviewedR10.integratedReference)
        require(old.modules.flatMap { it.privateRoutes }.none {
            it.host == "keykeeper.datamancy.net" || it.process in setOf("keeper", "bao") || it.network == "keeper-web"
        }) { "Cannot inherit an external or legacy vault route into the native Bao candidate" }
        require(reviewedR10.extraBindings.single { it.id == "keykeeper" }.nativeDaemons == listOf("keeper"))
        return reviewedR10.copy(fragments = reviewedR10.fragments.filterNot { it.id == LEGACY_FRAGMENT },
            extraBindings = reviewedR10.extraBindings.filterNot { it.id == "keykeeper" },
            integratedReference = old.copy(wiring = old.wiring.filterNot {
                it.source == "keykeeper" || it.target == "keykeeper"
            }))
    }

}
