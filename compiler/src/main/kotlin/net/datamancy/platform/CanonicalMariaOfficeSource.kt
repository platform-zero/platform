package net.datamancy.platform

internal object CanonicalMariaOfficeSource {

    internal fun bootstrapEnvironment(root: String, health: String? = null): String =
        "MARIADB_ROOT_PASSWORD=$root\n" + (health?.let { "MARIADB_HEALTH_PASSWORD=$it\n" } ?: "")

    internal data class GrantValues(val migrationPassword: String, val runtimePassword: String)

    /** DB provider text projection only: values may be guest markers instead of concrete credentials. */
    internal fun databaseInputs(root: String, health: String, seafile: GrantValues,
        bookstack: GrantValues?, erp: GrantValues, cutover: String): Map<String, String> = mapOf(
        "mariadb-bootstrap.env" to bootstrapEnvironment(root, health),
        "mariadb-health.env" to "MARIADB_HEALTH_PASSWORD=$health\n",
        "mariadb-seafile-grants.env" to "SEAFILE_MIGRATION_PASSWORD=${seafile.migrationPassword}\n" +
            "SEAFILE_RUNTIME_PASSWORD=${seafile.runtimePassword}\n",
        "mariadb-erp-grants.env" to "ERP_MIGRATION_PASSWORD=${erp.migrationPassword}\n" +
            "ERP_RUNTIME_PASSWORD=${erp.runtimePassword}\nERP_CUTOVER_PASSWORD=$cutover\n") + (bookstack?.let { mapOf("mariadb-bookstack-grants.env" to
            "BOOKSTACK_MIGRATION_PASSWORD=${it.migrationPassword}\nBOOKSTACK_RUNTIME_PASSWORD=${it.runtimePassword}\n") }.orEmpty())
}
