package net.datamancy.platform

/** Fresh Mastodon, private bot feature and empty Redis DB1. No source SQL,
 * original upload volume, historical bot/owner ID, Redis dump or old token.
 * Installation jobs mint their own local numeric IDs and token
 * custody; only a separate controller adopts the sealed new token ledger.
 */
internal object CanonicalFreshMastodonSource {
    private fun environment(source: String, originalDb: String, originalRedis: String,
        role: String, secret: String, bridgePassword: String, social: String): String = source
        .replace("DB_USER=mastodon\n", "DB_USER=$role\n")
        .replace("DB_PASS=$originalDb\n", "DB_PASS=$secret\n")
        .replace("REDIS_PASSWORD=$originalRedis\n", "REDIS_USER=mastodon\nREDIS_PASSWORD=$bridgePassword\n")
        .replace("REDIS_HOST=valkey\n", "REDIS_HOST=mastodon-redis-bridge\n")
        .replace("LOCAL_DOMAIN=social\n", "LOCAL_DOMAIN=$social\n")
        .replace("WEB_DOMAIN=social:8443\n", "WEB_DOMAIN=$social\n")
        .replace("wss://social:8443\n", "wss://$social\n") +
        postgresTrust

    private fun databaseAdminEnvironment(admin: String, migration: String, runtime: String) =
        "PGPASSWORD=$admin\nMASTODON_MIGRATION_PASSWORD=$migration\nMASTODON_RUNTIME_PASSWORD=$runtime\n"

    private const val postgresTrust = "PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n"
    private const val nodeTrust = "NODE_EXTRA_CA_CERTS=/run/secrets/postgres-ca.pem\n"

    /** P0SITE supplies independent symmetric secrets and one native VAPID pair.
     * The owner job is separate from the selected RSS feature's bot/observer issuer. */
    fun guestTemplates(social: String, generation: String, postgresAdmin: String, migration: String, runtime: String,
        bridgePassword: String, railsSecrets: MastodonRuntime.RailsSecrets): Map<String, String> {
        require(social == "social.p0.home.arpa" && generation.matches(Regex("q-[a-f0-9]{12}")))
        val hexSlot = Regex("\\{\\{p0:hex:[a-z][a-z0-9]*(?:-[a-z0-9]+)*}}")
        val credentials = listOf(postgresAdmin, migration, runtime, bridgePassword, railsSecrets.secretKeyBase,
            railsSecrets.primaryKey, railsSecrets.deterministicKey, railsSecrets.keyDerivationSalt)
        require(credentials.all(hexSlot::matches) && credentials.distinct().size == credentials.size)
        fun connection(role: String, secret: String) = MastodonRuntime.connectionEnvironment(secret, bridgePassword,
            databaseRole = role, redisHost = "mastodon-redis-bridge", redisUser = "mastodon")
        fun rails(connection: String) = MastodonRuntime.railsEnvironment(connection, railsSecrets,
            vapidPrivate = "{{p0:vapid-private:mastodon}}", vapidPublic = "{{p0:vapid-public:mastodon}}",
            localDomain = social, webDomain = social) + postgresTrust +
            // The selected database.yml supplies sslmode explicitly (default: prefer),
            // and Sidekiq 8.1.6 uses DYNO in preference to the ephemeral hostname.
            "DB_SSLMODE=verify-full\nDYNO=p0v3-mastodon-$generation\n"
        val runtimeConnection = connection("mastodon_runtime", runtime)
        return mapOf(
            "mastodon-db-admin.env" to databaseAdminEnvironment(postgresAdmin, migration, runtime),
            "mastodon.env" to rails(runtimeConnection),
            "mastodon-migrate.env" to rails(connection("mastodon_migration", migration)) + "P0V3_GENERATION=$generation\n",
            "mastodon-streaming.env" to MastodonRuntime.streamingEnvironment(runtimeConnection) + postgresTrust + nodeTrust,
            "mastodon-nginx.conf" to MastodonRuntime.nginxConfig(social, guestRssEnrollment = true),
            "mastodon-fresh-users.rb" to requireNotNull(javaClass.getResource("/runtime/mastodon-commission-owner.rb")).readText(),
            "rss-accounts.json" to MastodonRuntime.rssAccountCatalog())
    }

    fun inputs(generation: String, postgresAdmin: String, bridgePassword: String,
        password: () -> String): Map<String, String> = inputs(generation,postgresAdmin,bridgePassword,null,password)

    fun inputs(generation: String, postgresAdmin: String, bridgePassword: String,
        routes: PortablePrivateRoutes?, password: () -> String,
        materializers: PortableGraphMaterializers? = null): Map<String, String> {
        require((routes == null) == (materializers == null))
        require(routes == null || routes.context.generation == generation)
        val social = routes?.host("social") ?: "social.datamancy.net"
        require(generation.matches(Regex("q-[a-f0-9]{12}")) &&
            listOf(postgresAdmin, bridgePassword).all { it.matches(Regex("[a-f0-9]{64}")) })
        val legacy = if (routes == null) MastodonRuntime.inputs()
            else MastodonRuntime.freshPrivateInputs(routes, requireNotNull(materializers))
        val original = legacy.getValue("mastodon.env")
        val originalDb = Regex("(?m)^DB_PASS=([a-f0-9]{64})$").find(original)?.groupValues?.get(1)
            ?: error("Fresh Mastodon database credential absent")
        val originalRedis = Regex("(?m)^REDIS_PASSWORD=([a-f0-9]{64})$").find(original)?.groupValues?.get(1)
            ?: error("Fresh Mastodon cache credential absent")
        val migration = password(); val runtime = password()
        require(listOf(migration, runtime).all { it.matches(Regex("[a-f0-9]{64}")) } &&
            setOf(migration, runtime, bridgePassword, postgresAdmin).size == 4)
        fun env(source: String, role: String, secret: String) =
            environment(source, originalDb, originalRedis, role, secret, bridgePassword, social)
        val migrationEnv = env(original, "mastodon_migration", migration) + "P0V3_GENERATION=$generation\n"
        val runtimeEnv = env(original, "mastodon_runtime", runtime)
        val stream = env(legacy.getValue("streaming.env"), "mastodon_runtime", runtime) + nodeTrust
        val certs = if (routes == null) PrivateWebPki.generate("social")
            else legacy.filterKeys { it in setOf("ca.pem", "web.pem", "web-key.pem") }
        require(certs.keys == setOf("ca.pem", "web.pem", "web-key.pem"))
        val users = """
            require 'json'
            require_relative '/opt/mastodon/lib/mastodon/cli/accounts'
            names = %w[owner reader]
            raise 'Fresh user selection changed' unless names.uniq.size == 2
            names.each do |name|
              raise 'Pre-existing local user is not fresh bootstrap' if Account.find_local(name)
              File.open('/bootstrap/' + name + '.txt', File::WRONLY | File::CREAT | File::EXCL, 0600) do |output|
                previous = ${'$'}stdout
                begin
                  ${'$'}stdout = output
                  Mastodon::CLI::Accounts.start(['create', name, '--email=' + name + '@localhost.invalid', '--confirmed', '--approve'])
                ensure
                  ${'$'}stdout = previous
                end
                output.flush; output.fsync
              end
              account = Account.find_local(name)
              raise 'Fresh local human missing' unless account&.user&.confirmed? && account.user.approved? && !account.bot?
              if name == 'owner'
                role = UserRole.find_by(name: 'Admin')
                raise 'Fresh realm administrator role absent' unless role
                account.user.update!(role: role)
              end
            end
            File.open('/bootstrap', File::RDONLY) { |directory| directory.fsync }
        """.trimIndent() + "\n"
        val enrollment = if (routes != null) emptyMap() else mapOf(
            "rss-accounts.json" to legacy.getValue("rss-accounts.json"),
            "rss-bootstrap.rb" to withObserver(legacy.getValue("rss-bootstrap.rb")))
        return mapOf(
            "mastodon-db-admin.env" to databaseAdminEnvironment(postgresAdmin, migration, runtime),
            "mastodon-migrate.env" to migrationEnv,
            "mastodon.env" to runtimeEnv,
            "mastodon-streaming.env" to stream,
            "mastodon-nginx.conf" to MastodonRuntime.nginxConfig(social),
            "mastodon-ca.pem" to certs.getValue("ca.pem"),
            "mastodon-web.pem" to certs.getValue("web.pem"),
            "mastodon-web-key.pem" to certs.getValue("web-key.pem"),
            "mastodon-fresh-users.rb" to users
        ) + enrollment
    }

    internal fun guestRssIssuer(): String = withObserver(MastodonRuntime.rssBootstrap("https://social.p0.home.arpa/rss-callback"))

    private fun withObserver(rss: String): String {
        val anchor = "File.open('/bootstrap/rss-tokens.json', File::WRONLY | File::CREAT | File::EXCL, 0600) do |output|"
        require(rss.split(anchor).size == 2 && "feeds.size == 47" in rss)
        val observer = """
            raise 'Existing RSS observer is not fresh' if Account.find_local('rss_observer')
            File.open('/bootstrap/rss_observer.txt', File::WRONLY | File::CREAT | File::EXCL, 0600) do |output|
              previous = ${'$'}stdout
              begin
                ${'$'}stdout = output
                Mastodon::CLI::Accounts.start(['create', 'rss_observer', '--email=rss_observer@localhost.invalid', '--confirmed', '--approve'])
              ensure
                ${'$'}stdout = previous
              end
              output.flush; output.fsync
            end
            observer = Account.find_local('rss_observer')
            raise 'Fresh read-only observer missing' unless observer&.user&.confirmed? && observer.user.approved? && !observer.bot?
            feeds.each do |feed|
              bot = Account.find_local(feed.fetch('account'))
              raise 'Fresh bot missing' unless bot&.bot?
              Follow.create!(account: observer, target_account: bot)
            end
            raise 'Observer failed local follow policy' unless observer.reload.following_count == feeds.size
            observer_token = Doorkeeper::AccessToken.create!(application: app, resource_owner_id: observer.user.id,
              scopes: 'read:accounts', expires_in: nil)
            tokens << { 'account' => 'rss_observer', 'accountId' => observer.id.to_s,
              'feedId' => 'observer', 'pack' => 'observer', 'token' => observer_token.token }
        """.trimIndent() + "\n"
        return rss.replace(anchor, observer + anchor)
    }
}
