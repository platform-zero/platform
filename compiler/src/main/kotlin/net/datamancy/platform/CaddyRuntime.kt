package net.datamancy.platform

/** Provider-less Caddy recipe. Enrollment is separate: boot opens only a container-loopback admin
 * endpoint, never public listeners or automatic issuance. Host publication needs the ingress owner.
 * Certificate/account state and autosaved configuration are separate durable volumes.
 */
internal object CaddyRuntime {

    fun runtimeEnv(): String = "XDG_DATA_HOME=/data\nXDG_CONFIG_HOME=/config\nHOME=/tmp\n"

}
