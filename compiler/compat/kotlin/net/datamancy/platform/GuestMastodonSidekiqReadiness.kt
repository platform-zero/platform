package net.datamancy.platform

/** Pinned fresh-guest Sidekiq health: Mastodon's startup marker and this worker's native heartbeat. */
internal object GuestMastodonSidekiqReadiness {
    fun project(p: RuntimeProcess, refreshed: Boolean): RuntimeProcess {
        require(p.id == "sidekiq" && !p.oneShot && p.userId == 991 && p.readinessHttpPort == null &&
            p.entrypoint == "/usr/bin/tini" &&
            p.command == listOf("--", "/usr/local/bundle/bin/bundle", "exec", "sidekiq", "-c", "2") &&
            p.readiness == listOf("/bin/sh", "-ec", "test -f /opt/mastodon/tmp/sidekiq-ready"))
        val title = if (refreshed) "sidekiq 8.1.8 " else "sidekiq 8.1.6 "
        return p.copy(readiness = listOf(p.command[1], "exec", "/usr/local/bin/ruby", "-e", probe(title)))
    }

    // Use the same Redis client and frontend ACL as the worker. No Rails boot,
    // writes, connection retries, other processes' data, or exception output.
    private fun probe(title: String) = """
        begin
          exit 1 unless ENV['MASTODON_SIDEKIQ_READY_FILENAME'] == 'sidekiq-ready'
          marker = File.stat('/opt/mastodon/tmp/sidekiq-ready')
          exit 1 unless marker.file?
          require 'redis_client'
          require 'hiredis-client' unless ENV['REDIS_DRIVER'] == 'ruby'
          dyno = ENV.fetch('DYNO')
          exit 1 unless /\Ap0v3-mastodon-q-[a-f0-9]{12}\z/.match?(dyno)
          exit 1 if ENV.keys.any? { |key| key.start_with?('SIDEKIQ_REDIS_', 'REDIS_SENTINEL') } ||
            ENV.key?('REDIS_URL') || ENV.fetch('REDIS_DB', '0') != '0'
          host, port, user, password = ENV.values_at('REDIS_HOST', 'REDIS_PORT', 'REDIS_USER', 'REDIS_PASSWORD')
          exit 1 unless host == 'mastodon-redis-bridge' && port == '6379' && user == 'mastodon' &&
            /\A[a-zA-Z0-9_-]{32,128}\z/.match?(password)
          children = File.read('/proc/1/task/1/children', 256).split
          pids = children.select do |pid|
            next false unless /\A[1-9][0-9]*\z/.match?(pid)
            File.binread("/proc/#{pid}/cmdline", 64).start_with?('$title')
          rescue Errno::ENOENT, Errno::ESRCH
            false
          end
          exit 1 unless pids.size == 1
          pid = pids.first
          driver = ENV['REDIS_DRIVER'] == 'ruby' ? :ruby : :hiredis
          client = RedisClient.config(host: host, port: Integer(port), username: user, password: password,
            protocol: 3, driver: driver, timeout: 0.75, reconnect_attempts: 0).new_client
          cursor = '0'
          4.times do
            cursor, keys = client.call('SSCAN', 'processes', cursor, 'MATCH', "#{dyno}:#{pid}:*", 'COUNT', 64)
            keys.each do |key|
              next unless /\A#{dyno}:#{pid}:[a-f0-9]{12}\z/.match?(key)
              beat, quiet, concurrency = client.call('HMGET', key, 'beat', 'quiet', 'concurrency')
              next unless quiet == 'false' && concurrency == '2' && beat
              timestamp = Float(beat)
              age = Time.now.to_f - timestamp
              exit 0 if timestamp >= marker.mtime.to_f && age >= 0 && age <= 25 &&
                File.binread("/proc/#{pid}/cmdline", 64).start_with?('$title')
            end
            break if cursor == '0'
          end
        rescue StandardError, LoadError
        end
        exit 1
    """.trimIndent()
}
