package net.datamancy.platform

/** Fresh Mastodon, private bot feature and empty Redis DB1. No source SQL,
 * original upload volume, historical bot/owner ID, Redis dump or old token.
 * Installation jobs mint their own local numeric IDs and token
 * custody; only a separate controller adopts the sealed new token ledger.
 */
internal object CanonicalFreshMastodonSource {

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
        // Only the guest issuer gets the numeric diagnostic projection. No
        // exception message, inspected arguments, account or token on stderr.
        val start = """
            rss_stage = 1
            rss_ordinal = 0
            rss_event = lambda do |kind|
              STDERR.puts("P0_RSS #{rss_stage} #{rss_ordinal} #{kind}")
            rescue IOError, SystemCallError
              nil
            end
            begin
              rss_event.call(0)
        """.trimIndent()
        val finish = """
              rss_stage = 7
              rss_event.call(0)
            rescue StandardError, SystemExit, LoadError => failure
              classes = %w[SystemExit LoadError ArgumentError KeyError RuntimeError ActiveRecord::RecordInvalid ActiveRecord::RecordNotUnique ActiveRecord::StatementInvalid PG::ConnectionBad RedisClient::CannotConnectError RedisClient::CommandError Redis::CannotConnectError Redis::CommandError Errno::ENOSPC Errno::EACCES Timeout::Error]
              # 1 = unknown; 2..17 are the ordered names above.
              rss_event.call((classes.index(failure.class.name) || -1) + 2)
              exit 1
            end
        """.trimIndent()
        val instrumented = rss.replace("tokens = feeds.map do |feed|", """
            rss_stage = 2
            rss_event.call(0)
            tokens = feeds.map do |feed|
              rss_ordinal += 1
              rss_stage = 3
              rss_event.call(0)
        """.trimIndent()).replace("  account = Account.find_local(username)",
            "  rss_stage = 4\n  account = Account.find_local(username)")
            .replace(anchor, "rss_stage = 5\nrss_ordinal = 0\nrss_event.call(0)\n" + observer +
                "rss_stage = 6\nrss_event.call(0)\n" + anchor)
        require("rss_ordinal += 1" in instrumented && "rss_stage = 4" in instrumented)
        return start + "\n" + instrumented.prependIndent("  ") + "\n" + finish + "\n"
    }
}
