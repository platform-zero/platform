package net.datamancy.platform

import kotlinx.serialization.json.*

/** Closed, internal-only social fixture. Not federation activation, owner SSO or reviewed RSS publication. */
internal object MastodonRuntime {

    internal fun connectionEnvironment(database: String, redis: String, databaseRole: String = "mastodon",
        redisHost: String = "valkey", redisUser: String? = null): String =
        "DB_HOST=postgres\nDB_PORT=5432\nDB_NAME=mastodon\nDB_USER=$databaseRole\nDB_PASS=$database\n" +
            "REDIS_HOST=$redisHost\nREDIS_PORT=6379\n" +
            (redisUser?.let { "REDIS_USER=$it\n" } ?: "") + "REDIS_PASSWORD=$redis\n"

    internal data class RailsSecrets(val secretKeyBase: String, val primaryKey: String,
        val deterministicKey: String, val keyDerivationSalt: String)

    internal fun railsEnvironment(connection: String, secrets: RailsSecrets, vapidPrivate: String,
        vapidPublic: String, localDomain: String = "social", webDomain: String = "social:8443"): String =
        connection + "RAILS_ENV=production\nNODE_ENV=production\nLOCAL_DOMAIN=$localDomain\nWEB_DOMAIN=$webDomain\n" +
            "STREAMING_API_BASE_URL=wss://$webDomain\nLIMITED_FEDERATION_MODE=true\nEMAIL_DOMAIN_ALLOWLIST=localhost.invalid\n" +
            "AUTHORIZED_FETCH=true\nRAILS_LOG_TO_STDOUT=true\nRAILS_SERVE_STATIC_FILES=true\n" +
            "SECRET_KEY_BASE=${secrets.secretKeyBase}\nACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY=${secrets.primaryKey}\n" +
            "ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY=${secrets.deterministicKey}\n" +
            "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT=${secrets.keyDerivationSalt}\n" +
            "VAPID_PRIVATE_KEY=$vapidPrivate\nVAPID_PUBLIC_KEY=$vapidPublic\n" +
            // Keep SMTP local and non-delivering; no real sender or relay.
            "SMTP_SERVER=127.0.0.1\nSMTP_PORT=9\nSMTP_FROM_ADDRESS=fixture@localhost.invalid\n" +
            "WEB_CONCURRENCY=1\nMAX_THREADS=3\nDB_POOL=5\nPORT=3000\nBIND=0.0.0.0\nHOME=/tmp\n" +
            "MASTODON_SIDEKIQ_READY_FILENAME=sidekiq-ready\n"

    internal fun streamingEnvironment(connection: String): String =
        connection + "NODE_ENV=production\nPORT=4000\nBIND=0.0.0.0\nSTREAMING_CLUSTER_NUM=1\n"

    internal fun rssAccountCatalog(): String = JsonArray(RssPacks.load().map { reviewed -> buildJsonObject {
        put("account", reviewed.feed.account); put("feedId", reviewed.feed.id); put("pack", reviewed.pack)
        put("displayName", reviewed.feed.display_name); put("source", reviewed.feed.source); put("url", reviewed.feed.url)
    } }).toString() + "\n"

    internal fun rssBootstrap(callback: String = "https://social:8443/fixture-callback"): String {
        require(callback in setOf("https://social:8443/fixture-callback", "https://social.p0.home.arpa/rss-callback"))
        return """
                require 'json'
                require_relative '/opt/mastodon/lib/mastodon/cli/accounts'
                feeds = JSON.parse(File.read('/run/secrets/rss-accounts.json'))
                raise 'Unexpected feed selection' unless feeds.size == 47 && feeds.map { |f| f.fetch('account') }.uniq.size == 47
                raise 'RSS enrollment namespace already exists' if feeds.any? { |f| Account.find_local(f.fetch('account')) } || Account.find_local('rss_observer')
                app = Doorkeeper::Application.create!(name: 'Private RSS staging', redirect_uri: '$callback', scopes: 'read:accounts write:statuses', confidential: true)
                tokens = feeds.map do |feed|
                  username = feed.fetch('account')
                  raise 'Unsafe feed account' unless username.match?(/\Arss_[a-z0-9_]{1,23}\z/)
                  File.open('/bootstrap/' + username + '.txt', File::WRONLY | File::CREAT | File::EXCL, 0600) do |output|
                    original = ${'$'}stdout
                    begin
                      ${'$'}stdout = output
                      Mastodon::CLI::Accounts.start(['create', username, '--email=' + username + '@localhost.invalid', '--confirmed', '--approve'])
                    ensure
                      ${'$'}stdout = original
                    end
                    output.flush
                    output.fsync
                  end
                  account = Account.find_local(username)
                  raise 'Feed account not initialized' unless account&.user&.confirmed? && account.user.approved?
                  account.update!(bot: true, locked: true, discoverable: false, indexable: false, display_name: feed.fetch('displayName'),
                    note: 'Automated feed mirror for ' + feed.fetch('source') + '. Feed: ' + feed.fetch('url') + '. Unofficial; publication disabled pending independent review.')
                  token = Doorkeeper::AccessToken.create!(application: app, resource_owner_id: account.user.id, scopes: 'read:accounts write:statuses', expires_in: nil)
                  { 'account' => username, 'accountId' => account.id.to_s, 'feedId' => feed.fetch('feedId'), 'pack' => feed.fetch('pack'), 'token' => token.token }
                end
                File.open('/bootstrap/rss-tokens.json', File::WRONLY | File::CREAT | File::EXCL, 0600) do |output|
                  output.write(JSON.generate({ 'schemaVersion' => 1, 'publicationEnabled' => false, 'accounts' => tokens }))
                  output.flush
                  output.fsync
                end
                File.open('/bootstrap', File::RDONLY) { |directory| directory.fsync }
                puts '47 private RSS bot accounts provisioned; publication remains disabled'
            """.trimIndent() + "\n"
    }

    internal fun nginxConfig(host: String = "social", guestRssEnrollment: Boolean = false): String {
        require(!guestRssEnrollment || host == "social.p0.home.arpa")
        // The disabled publisher reaches this TLS backend on its private service alias.
        // Rails accepts only the canonical host; translate the one enrollment request,
        // preserving the supplied host for sign-in, streaming and all other routes.
        val upstreamHost = if (guestRssEnrollment) "\$mastodon_host" else "\$http_host"
        val enrollmentHost = if (guestRssEnrollment) """
                    map "${'$'}request_method:${'$'}http_host:${'$'}request_uri" ${'$'}mastodon_host {
                        default ${'$'}http_host;
                        "~^GET:social:8443:/api/v1/accounts/verify_credentials${'$'}" $host;
                    }""" else ""
        return """
                worker_processes 1;
                pid /tmp/nginx.pid;
                error_log /tmp/nginx-error.log warn;
                events { worker_connections 512; }
                http {
                    access_log off;
                    client_body_temp_path /tmp/client_body;
                    proxy_temp_path /tmp/proxy;
                    fastcgi_temp_path /tmp/fastcgi;
                    uwsgi_temp_path /tmp/uwsgi;
                    scgi_temp_path /tmp/scgi;
                    map ${'$'}http_upgrade ${'$'}connection_upgrade { default upgrade; '' close; }${enrollmentHost}
                    server { listen 8080; location = /healthz { return 200 'ready'; } location / { return 404; } }
                    server {
                        listen 8443 ssl;
                        server_name $host;
                        ssl_certificate /run/secrets/web.pem;
                        ssl_certificate_key /run/secrets/web-key.pem;
                        ssl_protocols TLSv1.2 TLSv1.3;
                        client_max_body_size 10m;
                        proxy_set_header Host $upstreamHost;
                        proxy_set_header X-Forwarded-Proto https;
                        proxy_set_header X-Forwarded-For ${'$'}remote_addr;
                        location /api/v1/streaming {
                            proxy_pass http://streaming:4000;
                            proxy_http_version 1.1;
                            proxy_set_header Upgrade ${'$'}http_upgrade;
                            proxy_set_header Connection ${'$'}connection_upgrade;
                            proxy_read_timeout 120s;
                        }
                        location / { proxy_pass http://mastodon:3000; proxy_http_version 1.1; }
                    }
                }
            """.trimIndent() + "\n"
    }
}
