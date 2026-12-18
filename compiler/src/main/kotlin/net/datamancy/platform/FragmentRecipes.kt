package net.datamancy.platform

/** Fixed packaged selection. YAML owns topology; Kotlin owns this reviewed input producer and admission. */
internal object FragmentRecipes {
    val postgresTls = ServerTlsInputs("postgres", "postgres-ca.pem", "postgres.pem", "postgres-key.pem")
    const val FORGEJO_POSTGRES = "forgejo-pg-v2"

    internal fun postgresDatabaseInputs(admin: String, databaseRoles: Map<String, List<String>>): Map<String, String> = mapOf(
        "postgres-bootstrap.env" to "POSTGRES_PASSWORD=$admin\n",
        "postgres-hba.conf" to buildString {
            append("local all postgres trust\nlocal all all reject\n")
            append("hostnossl all all 0.0.0.0/0 reject\nhostnossl all all ::/0 reject\n")
            append("hostssl all postgres 0.0.0.0/0 scram-sha-256\nhostssl all postgres ::/0 scram-sha-256\n")
            for ((database, roles) in databaseRoles) {
                require(database.matches(Regex("[a-z][a-z0-9_]*")) && roles.isNotEmpty() &&
                    roles.all { it.matches(Regex("[a-z][a-z0-9_]*")) && it !in setOf("all", "postgres") } && database != "all")
                val users = roles.joinToString(",")
                append("hostssl $database $users 0.0.0.0/0 scram-sha-256\n")
                append("hostssl $database $users ::/0 scram-sha-256\n")
            }
        })

    internal fun forgejoDatabaseInputs(admin: String, migration: String, runtime: String,
        shared: Map<String, String>, renderIni: (String, Map<String, String>) -> String): Map<String, String> {
        fun databaseEnv(database: String, user: String, password: String) =
            "PGHOST=postgres\nPGPORT=5432\nPGDATABASE=$database\nPGUSER=$user\nPGPASSWORD=$password\n" +
                "PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n"
        return mapOf(
            "forgejo-db-admin.env" to databaseEnv("postgres", "postgres", admin) +
                "FORGEJO_MIGRATION_PASSWORD=$migration\nFORGEJO_RUNTIME_PASSWORD=$runtime\n",
            "forgejo-migration.env" to "HOME=/data\nUSER=git\n" + databaseEnv("forgejo", "forgejo_migrate", migration),
            "forgejo-migration.ini" to renderIni("forgejo-migration.ini", shared + ("DATABASE_PASSWORD" to migration)),
            "forgejo-runtime.env" to "HOME=/data\nUSER=git\n" + databaseEnv("forgejo", "forgejo", runtime),
            "forgejo-runtime.ini" to renderIni("forgejo-runtime.ini", shared + ("DATABASE_PASSWORD" to runtime)))
    }

}
