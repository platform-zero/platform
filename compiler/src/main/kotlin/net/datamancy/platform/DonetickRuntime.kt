package net.datamancy.platform

import kotlinx.serialization.json.*

/** Private chore-management fixture. Signup is local to this isolated network, not public onboarding. */
internal object DonetickRuntime {

    fun canonicalInputs(secret: () -> String): Map<String, String> =
        canonicalInputsAt("https://donetick.datamancy.net",secret)

    private fun canonicalInputsAt(origin: String, secret: () -> String): Map<String, String> {
        val signingKey = secret()
        require(signingKey.matches(Regex("[a-f0-9]{64}")))
        return servingInputs(origin, signingKey)
    }

    fun guestSiteInputs(origin: String, androidClient: Boolean = false): Map<String, String> {
        fun config(android: Boolean) = servingInputs(origin, "{{p0:hex:donetick-jwt}}", android, postgres = true).getValue("selfhosted.yaml")
        val environment = "DT_ENV=selfhosted\n"
        val signup = buildJsonObject {
            put("username", "{{p0:policy:owner-login}}")
            put("email", "{{p0:policy:owner-email}}")
            put("displayName", "{{p0:policy:owner-login}}")
            put("password", "{{p0:hex:donetick-owner}}")
        }
        return mapOf(
            "donetick-runtime.env" to environment,
            // Only the serving app on the opt-in CHORE1 image needs Capacitor's Android origin.
            // Leave the signup initializer, realtime origins and ordinary guests unchanged.
            "donetick-selfhosted.yaml" to config(androidClient),
            "donetick-actor-enroll.env" to environment + "P0V3_GENERATION=q-{{p0:hex12:site-generation}}\n",
            "donetick-actor-enroll.yaml" to config(false).replace("is_user_creation_disabled: true\n", "is_user_creation_disabled: false\n"),
            "donetick-owner-signup.json" to "$signup\n",
            // Keep the graph's two historical mounts. An array cannot bind to Donetick's
            // signup object; these are disabled inputs, not alternative actor grants.
            "donetick-outsider-signup.json" to "[]\n",
            "donetick-app-nonmember-signup.json" to "[]\n")
    }

    /** Release script for the commissioned site only. The historical fixture
     * runner above is a different authorization contract. */
    fun guestActorEnrollmentSource(separateLead: Boolean = false): String = """
        #!/bin/sh
        set -eu
        umask 077
        stage=guard
        fail() { printf 'Donetick site-owner enrollment stopped at stage %s; inspect original state before recovery\n' "${'$'}stage" >&2; exit 1; }
        case "${'$'}{P0V3_GENERATION:-}" in
            q-????????????) case "${'$'}{P0V3_GENERATION#q-}" in *[!a-f0-9]*) fail;; esac ;;
            *) fail;;
        esac
        root=/donetick-data
        owner=/run/secrets/donetick-owner-signup.json
        test -d "${'$'}root" && test ! -L "${'$'}root" && test -s "${'$'}owner" || fail
        set -- "${'$'}owner"${if (separateLead) "\n        case \"\${P0_CHORE_ROSTER:-off}\" in four-private-circles-v1|owner-only-v1) ;; *) fail;; esac" else ""}
        for peer in /run/secrets/donetick-outsider-signup.json /run/secrets/donetick-app-nonmember-signup.json${if (separateLead) " /run/secrets/donetick-circle-lead-signup.json" else ""}; do
            case ${'$'}{P0_CHORE_ROSTER:-off} in
                ${if (separateLead) "owner-only-v1" else "off"}) test "${'$'}(busybox cat "${'$'}peer")" = '[]' || fail;;
                ${if (separateLead) "four-private-circles-v1" else "three-private-circles-v1"}) test -s "${'$'}peer" && test "${'$'}(busybox head -c 1 "${'$'}peer")" = '{' || fail; set -- "${'$'}@" "${'$'}peer";;
                *) fail;;
            esac
        done
        for db in "${'$'}root"/donetick.db "${'$'}root"/donetick.db-wal "${'$'}root"/donetick.db-shm "${'$'}root"/donetick.db-journal; do
            test ! -e "${'$'}db" && test ! -L "${'$'}db" || fail
        done
        # An attempted-effect fence, never a completion receipt. No retry across generations.
        mkdir "${'$'}root/.site-owner-enrollment-attempted" || fail
        sync
        stage=ready
        /donetick >/dev/null 2>&1 & server=${'$'}!
        trap 'kill "${'$'}server" 2>/dev/null || :; wait "${'$'}server" 2>/dev/null || :' EXIT
        trap 'exit 1' HUP INT TERM
        api=http://127.0.0.1:2021/api/v1
        # Allow first-use schema migrations to finish on a fresh writable site. Only
        # poll readiness; never repeat signup or restart a partially initialized DB.
        ready=0
        for n in ${'$'}(busybox seq 300); do
            kill -0 "${'$'}server" 2>/dev/null || fail
            if busybox wget -q -Y off -T 2 -O /dev/null "${'$'}api/health"; then ready=1; break; fi
            sleep 1
        done
        test "${'$'}ready" -eq 1 || fail
        post() {
            # The native binder ignores signup-only fields at login. Neither the
            # password nor the returned JWT goes through argv, env or the journal.
            busybox wget -q -Y off -T 15 --header='Content-Type: application/json' \
                --post-file="${'$'}actor" -O "${'$'}1" "${'$'}api/${'$'}2"
        }
        for actor do
            stage=signup; post /dev/null auth/ || fail
            stage=login; reply=${'$'}(post - auth/login) || fail
            stage=reply
            printf '%s' "${'$'}reply" | busybox grep -Eq '"(token|access_token)":[[:space:]]*"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"' || fail
            unset reply
        done
        stage=stop; kill "${'$'}server" || fail
        status=0
        wait "${'$'}server" || status=${'$'}?
        trap - EXIT HUP INT TERM
        case ${'$'}status in 0|143) ;; *) fail;; esac
        stage=persist; test ! -e "${'$'}root/donetick.db" && test ! -L "${'$'}root/donetick.db" || fail
        sync
    """.trimIndent() + "\n"

    private fun servingInputs(origin: String, signingKey: String, androidClient: Boolean = false, postgres: Boolean = false): Map<String, String> =
        mapOf("donetick-runtime.env" to if (postgres) "DT_ENV=selfhosted\n" else "DT_ENV=selfhosted\nDT_SQLITE_PATH=/donetick-data/donetick.db\n",
            "selfhosted.yaml" to """
                name: selfhosted
                is_done_tick_dot_com: false
                is_user_creation_disabled: true
                database:
                  type: ${if (postgres) "postgres" else "sqlite"}
                  migration: true
                jwt:
                  secret: $signingKey
                  session_time: 24h
                  max_refresh: 168h
                server:
                  port: 2021
                  read_timeout: 10s
                  write_timeout: 10s
                  rate_period: 60s
                  rate_limit: 300
                  cors_allow_origins: ['$origin'${if (androidClient) ", 'https://localhost'" else ""}]
                  serve_frontend: true
                  serve_swagger: false
                  public_host: $origin
                logging:
                  level: info
                  encoding: json
                  development: false
                email:
                  log_raw_url: false
                storage:
                  storage_type: local
                  base_path: /donetick-data/uploads
                bridge:
                  enabled: false
                realtime:
                  enabled: true
                  sse_enabled: true
                  allowed_origins: ['$origin']
            """.trimIndent() + "\n")

}
