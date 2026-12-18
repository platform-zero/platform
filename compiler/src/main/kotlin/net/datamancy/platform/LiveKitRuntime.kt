package net.datamancy.platform

/** Private authenticated SFU; ephemeral rooms, no public TURN, Matrix authorizer or recording. */
internal object LiveKitRuntime {

    /** The guest boots only the disabled config; the paired file is not an activation path. */
    internal fun serverConfig(rtc: String, apiKey: String, apiSecret: String, turnEnabled: Boolean = false,
        guestMedia: Boolean = false): String = """
                port: 7880
                bind_addresses: [0.0.0.0]
                development: false
                keys:
                  "$apiKey": "$apiSecret"
                rtc:${if (guestMedia) "\n                  interfaces:\n                    includes: [rtcice0]" else ""}
                  tcp_port: 7881
                  port_range_start: 50000
                  port_range_end: 50020
                  use_external_ip: false
                  use_ice_lite: false
                  stun_servers: []
                  turn_servers: []
                turn:
                  enabled: $turnEnabled
                  domain: $rtc
                  udp_port: 3478
                  tls_port: 5349
                  cert_file: /run/secrets/rtc-turn.pem
                  key_file: /run/secrets/rtc-turn-key.pem
                room:
                  auto_create: false
                  empty_timeout: 60
                  departure_timeout: 10
                  max_participants: 8
                  enable_remote_unmute: false
                webhook:
                  api_key: '$apiKey'
                  urls: ['http://rtc-authorizer:8080/sfu_webhook']
                logging:
                  level: warn
                  pion_level: error
            """.trimIndent() + "\n"

    internal fun authorizerEnvironment(matrix: String, livekitUrl: String, apiKey: String, apiSecret: String): String = """
                LIVEKIT_URL=$livekitUrl
                LIVEKIT_KEY=$apiKey
                LIVEKIT_SECRET=$apiSecret
                LIVEKIT_JWT_BIND=0.0.0.0:8080
                LIVEKIT_FULL_ACCESS_HOMESERVERS=$matrix
                LIVEKIT_HS_SERVER_NAME=$matrix
                LIVEKIT_AS_REGISTRATION_FILE=/run/secrets/rtc-registration.yaml
                LIVEKIT_CS_API_URL_OVERRIDES=$matrix=http://synapse:8008
                LIVEKIT_LOG_LEVEL=warn
                LIVEKIT_SANITY_CHECK_INTERVAL_SECONDS=15
            """.trimIndent() + "\n"

    fun canonicalNginxConfig(): String = """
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
          map ${'$'}http_upgrade ${'$'}connection_upgrade { default upgrade; '' close; }
          server {
            listen 8080;
            location = /healthz { return 200 'ready'; }
            location = /fixture { default_type text/html; return 200 '<!doctype html><title>RTC test harness</title>'; }
            location = /livekit/jwt/sfu/get { proxy_pass http://rtc-authorizer:8080/sfu/get; }
            location = /livekit/jwt/get_token { proxy_pass http://rtc-authorizer:8080/get_token; }
            location = /livekit/jwt/delegate_delayed_leave { proxy_pass http://rtc-authorizer:8080/delegate_delayed_leave; }
            location /livekit/sfu/ {
              proxy_pass http://livekit:7880/;
              proxy_http_version 1.1;
              proxy_set_header Host ${'$'}http_host;
              proxy_set_header Upgrade ${'$'}http_upgrade;
              proxy_set_header Connection ${'$'}connection_upgrade;
              proxy_buffering off;
              proxy_read_timeout 120s;
            }
            location / { return 404; }
          }
        }
    """.trimIndent() + "\n"

}
