package net.datamancy.platform

import kotlinx.serialization.json.*

/** Opt-in private delegated MatrixRTC deployment. Never rewrites a previously sealed identity recipe.
 * HTTPS/DTLS protect transports; media E2EE keys remain a client responsibility, not an SFU secret.
 */
internal object MatrixRtcRuntime {
    const val SERVER = "matrix.private.invalid"
    const val RTC = "https://rtc:8443"

    internal fun registrationConfig(matrix: String, asToken: String, hsToken: String): String {
        val namespace = matrix.replace(".", "[.]")
        return """
            id: p0v3-matrix-rtc
            as_token: '$asToken'
            hs_token: '$hsToken'
            sender_localpart: _p0v3_rtc
            namespaces:
              users:
                - exclusive: false
                  regex: '^@[^:]+:$namespace${'$'}'
            url: null
            rate_limited: true
            io.element.msc4502.scopes: ['urn:matrix:client:io.element.msc4502:rooms:is_joined']
            io.element.msc4512.proxy_prefix: rtc/livekit
            io.element.msc4512.proxy_url: http://rtc-authorizer:8080
        """.trimIndent() + "\n"
    }

    internal fun delegatedAuthentication(matrixShared: String): String = """
        matrix_authentication_service:
          enabled: true
          endpoint: http://mas:8080/
          secret: '$matrixShared'
    """.trimIndent() + "\n"

    internal fun rtcTransport(rtcOrigin: String): String = """
            app_service_config_files: [/run/secrets/rtc-registration.yaml]
            experimental_features:
              msc4143_enabled: true
              msc4222_enabled: true
              msc4502_enabled: true
              msc4512_enabled: true
            max_event_delay_duration: 24h
            matrix_rtc:
              transports:
                - type: livekit
                  livekit_service_url: $rtcOrigin/livekit/jwt
        """.trimIndent() + "\n"

}
