package net.datamancy.platform

/** Shared native file content; the caller owns any site credential values. */
internal object CanonicalLocalServiceInputs {
    const val plankaDatabase = "module.exports = { datastores: { default: { ssl: { rejectUnauthorized: true, ca: require('fs').readFileSync('/run/secrets/postgres-ca.pem') } } } };\n"

    fun grafanaEnvironment(adminPassword: String, secretKey: String) =
        "GF_SECURITY_ADMIN_USER=p0v3_private_operator\n" +
            "GF_SECURITY_ADMIN_PASSWORD=$adminPassword\nGF_SECURITY_SECRET_KEY=$secretKey\n" +
            "GF_SERVER_HTTP_ADDR=0.0.0.0\nGF_SERVER_ROOT_URL=http://grafana:3000\n" +
            "GF_USERS_ALLOW_SIGN_UP=false\nGF_AUTH_ANONYMOUS_ENABLED=false\n" +
            "GF_ANALYTICS_REPORTING_ENABLED=false\nGF_ANALYTICS_CHECK_FOR_UPDATES=false\n" +
            "GF_PLUGINS_CHECK_FOR_UPDATES=false\nGF_PLUGINS_PREINSTALL_DISABLED=true\n"
}
