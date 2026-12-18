package net.datamancy.platform

/** Private HTTPS Element/Synapse integration. Internal PKI, not public ACME, MAS or RTC acceptance. */
internal object MatrixRuntime {

    internal fun elementConfig(matrix: String, mas: String, rtc: String, chat: String): String = """
                {"default_server_config":{"m.homeserver":{"base_url":"https://$matrix","server_name":"$matrix"},"org.matrix.msc2965.authentication":{"issuer":"$mas/","account":"$mas/account/"},"org.matrix.msc4143.rtc_foci":[{"type":"livekit","livekit_service_url":"$rtc/livekit/jwt"}]},"oidc_static_clients":{"$mas/":{"client_id":"${MatrixIdentityRuntime.ELEMENT_CLIENT}"}},"enable_client_well_known_lookups":true,"disable_custom_urls":true,"disable_guests":true,"disable_3pid_login":true,"brand":"Platform Zero $chat","features":{"feature_group_calls":true,"feature_element_call_video_rooms":true},"integrations_ui_url":"","integrations_rest_url":"","integrations_widgets_urls":[],"bug_report_endpoint_url":null,"default_federate":false}
            """.trimIndent() + "\n"

    fun canonicalNginxConfig(): String = """
        worker_processes 1;
        pid /tmp/nginx.pid;
        error_log /tmp/nginx-error.log warn;
        events { worker_connections 512; }
        http {
          include /etc/nginx/mime.types;
          access_log off;
          client_body_temp_path /tmp/client_body;
          proxy_temp_path /tmp/proxy;
          fastcgi_temp_path /tmp/fastcgi;
          uwsgi_temp_path /tmp/uwsgi;
          scgi_temp_path /tmp/scgi;
          server {
            listen 8080;
            root /app;
            client_max_body_size 10m;
            location = /config.element.json { return 404; }
            # The optional bundled widget config must never fall back to SPA HTML.
            location = /widgets/element-call/config.json { try_files ${'$'}uri =404; }
            location = /config.json {
              alias /run/secrets/element.json;
              default_type application/json;
              add_header Cache-Control no-store;
            }
            location /_matrix/ {
              proxy_pass http://synapse:8008;
              proxy_http_version 1.1;
              proxy_buffering off;
              proxy_set_header Host ${'$'}http_host;
              proxy_set_header X-Forwarded-Proto https;
            }
            location / { try_files ${'$'}uri ${'$'}uri/ /index.html; }
          }
        }
    """.trimIndent() + "\n"

}
